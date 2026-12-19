"""HTTP API for the Network Scanner: create, watch, cancel and read authorized scans.

Every query is filtered by the caller's organization, and an id that belongs to another organization
answers 404, the same as an id that does not exist. In production a bearer token and an
``X-Organization-ID`` header are required. In development the bundled app has no login, so scans belong
to a single local organization unless a token is sent.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.control_plane import identity
from backend.network_scanner import engine, security, worker
from backend.network_scanner.models import (
    PORT_STATES, SCAN_STATUSES, DiscoveredHost, NetworkScan, NetworkScanTarget, PortObservation, ScanAuditLog, transition, utcnow)

router = APIRouter(prefix="/api/network", tags=["network-scanner"])

LOCAL_ORG = "local"
WRITE_ROLES = ("owner", "admin", "analyst")
DELETE_ROLES = ("owner", "admin")


@dataclass(frozen=True)
class Context:
    organization_id: str
    user_id: str | None
    role: str
    source_ip: str | None

    def require(self, *roles: str) -> None:
        if self.role not in roles:
            raise HTTPException(403, "Your role cannot do this in this organization.")


def context(request: Request, credentials=Depends(identity.bearer), db: Session = Depends(identity.get_db)) -> Context:
    worker.ensure_started()
    source = request.client.host if request.client else None
    if credentials is not None:
        user = identity.current_user(credentials, db)
        org = request.headers.get("x-organization-id", "").strip()
        if not org:
            raise HTTPException(400, "The X-Organization-ID header is required.")
        member = identity.active_membership(user, org, db)
        return Context(org, user.id, member.role, source)
    if identity.is_production():
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
    return Context(LOCAL_ORG, None, "owner", source)


class AuthorizationBody(BaseModel):
    confirmed: bool
    authorized_by: str = Field(min_length=1, max_length=120)
    reference: str | None = Field(default=None, max_length=200)


class ValidateBody(BaseModel):
    targets: list[str] = Field(min_length=1, max_length=security.MAX_TARGETS_PER_SCAN)
    ports: str = Field(default="top", max_length=400)
    discovery: Literal["auto", "skip"] = "auto"


class ScanBody(ValidateBody):
    name: str = Field(min_length=1, max_length=120)
    timeout: float = Field(default=1.0, ge=0.2, le=5.0)
    rate: int = Field(default=200, ge=1, le=1000)
    concurrency: int = Field(default=64, ge=1, le=128)
    store_closed: bool = False
    authorization: AuthorizationBody


def _scope(body: ValidateBody) -> tuple[list[security.ResolvedTarget], list[int], int]:
    policy = security.load_policy()
    targets = security.resolve_targets([t for t in body.targets], policy)
    ports = security.parse_ports(body.ports)
    addresses = security.unique_addresses(targets)
    probes = security.check_workload(len(addresses), len(ports), body.discovery == "auto")
    return targets, ports, probes


def _aware(value):
    """SQLite returns naive datetimes and PostgreSQL returns aware ones. Everything stored here is UTC."""
    return value if value is None or value.tzinfo else value.replace(tzinfo=timezone.utc)


def _scan_out(scan: NetworkScan, targets: list[str] | None = None) -> dict:
    end = _aware(scan.finished_at) or utcnow()
    elapsed = round((end - _aware(scan.started_at)).total_seconds(), 1) if scan.started_at else 0.0
    out = {
        "id": scan.id, "name": scan.name, "status": scan.status, "phase": scan.phase, "ports": scan.ports_spec,
        "config": scan.config, "authorization": scan.authorization, "error": scan.error,
        "progress": {"addresses_total": scan.addresses_total, "hosts_up": scan.hosts_up, "units_total": scan.units_total,
                     "units_done": scan.units_done, "ports_checked": scan.ports_checked, "open_ports": scan.open_ports},
        "created_at": _aware(scan.created_at), "started_at": _aware(scan.started_at),
        "finished_at": _aware(scan.finished_at), "expires_at": _aware(scan.expires_at), "elapsed_seconds": elapsed,
        "can_cancel": scan.status in {"queued", "running"},
    }
    if targets is not None:
        out["targets"] = targets
    return out


def _own_scan(db: Session, ctx: Context, scan_id: str) -> NetworkScan:
    scan = db.scalar(select(NetworkScan).where(NetworkScan.id == scan_id, NetworkScan.organization_id == ctx.organization_id))
    if scan is None:
        raise HTTPException(404, "Scan not found")
    return scan


def _denied(db: Session, ctx: Context, reason: str) -> None:
    worker.audit(db, ctx.organization_id, "scan.denied", actor=ctx.user_id, detail=reason, source_ip=ctx.source_ip)
    db.commit()


@router.get("/policy")
def policy(ctx: Context = Depends(context)) -> dict:
    try:
        description = security.load_policy().describe()
    except security.ScopeError as exc:
        description = {"mode": "misconfigured", "error": str(exc)}
    return {**description, "limits": security.limits_description(), "authorization_statement": security.AUTHORIZATION_STATEMENT,
            "your_role": ctx.role, "can_scan": ctx.role in WRITE_ROLES}


@router.post("/targets/validate")
async def validate_targets(body: ValidateBody, ctx: Context = Depends(context)) -> dict:
    try:
        targets, ports, probes = await run_in_threadpool(_scope, body)
    except security.ScopeError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "targets": [{"raw": t.raw, "kind": t.kind, "normalized": t.normalized, "addresses": t.host_count} for t in targets],
            "addresses": len(security.unique_addresses(targets)), "ports": len(ports), "max_connection_attempts": probes}


@router.post("/scans", status_code=201)
async def create_scan(body: ScanBody, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    ctx.require(*WRITE_ROLES)
    if not body.authorization.confirmed:
        await run_in_threadpool(_denied, db, ctx, "authorization not confirmed")
        raise HTTPException(400, "Confirm that you are authorized to scan these targets.")
    try:
        policy_now = security.load_policy()
        targets, ports, _ = await run_in_threadpool(_scope, body)
    except security.ScopeError as exc:
        await run_in_threadpool(_denied, db, ctx, f"{exc} | targets={[t[:60] for t in body.targets][:8]}")
        raise HTTPException(400, str(exc)) from exc
    if worker.active_count(db, ctx.organization_id) >= security.MAX_ACTIVE_SCANS_PER_ORG:
        raise HTTPException(429, f"This organization already has {security.MAX_ACTIVE_SCANS_PER_ORG} scans running or waiting. Wait for one to finish or cancel it.")
    if worker.recent_count(db, ctx.organization_id) >= security.MAX_SCANS_PER_HOUR_PER_ORG:
        raise HTTPException(429, f"This organization has started {security.MAX_SCANS_PER_HOUR_PER_ORG} scans in the last hour. Try again later.")

    addresses = security.unique_addresses(targets)
    now = utcnow()
    scan = NetworkScan(
        organization_id=ctx.organization_id, created_by=ctx.user_id, name=body.name.strip(), ports_spec=body.ports.strip() or "top",
        config={"timeout": body.timeout, "timeout_used": engine.effective_timeout(body.timeout), "rate": body.rate, "concurrency": body.concurrency, "discovery": body.discovery,
                "store_closed": body.store_closed, "port_count": len(ports), "scope_mode": policy_now.mode},
        authorization={"confirmed": True, "authorized_by": body.authorization.authorized_by.strip(),
                       "reference": (body.authorization.reference or "").strip() or None,
                       "statement": security.AUTHORIZATION_STATEMENT, "confirmed_at": now.isoformat()},
        addresses_total=len(addresses), expires_at=now + timedelta(days=policy_now.retention_days))
    db.add(scan)
    db.flush()
    for target in targets:
        db.add(NetworkScanTarget(scan_id=scan.id, organization_id=ctx.organization_id, raw=target.raw[:253], kind=target.kind,
                                 normalized=target.normalized[:253], addresses=list(target.addresses), host_count=target.host_count))
    worker.audit(db, ctx.organization_id, "scan.created", scan_id=scan.id, actor=ctx.user_id, source_ip=ctx.source_ip,
                 detail=f"{len(addresses)} addresses, {len(ports)} ports, authorized by {body.authorization.authorized_by.strip()[:80]}")
    db.commit()
    worker.submit(scan.id)
    db.refresh(scan)
    return _scan_out(scan, [t.raw for t in targets])


@router.get("/scans")
def list_scans(status: str | None = Query(default=None), limit: int = Query(default=25, ge=1, le=200),
               offset: int = Query(default=0, ge=0), ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    if status is not None and status not in SCAN_STATUSES:
        raise HTTPException(422, "Unknown status")
    where = [NetworkScan.organization_id == ctx.organization_id] + ([NetworkScan.status == status] if status else [])
    total = db.scalar(select(func.count()).select_from(NetworkScan).where(*where)) or 0
    rows = list(db.scalars(select(NetworkScan).where(*where).order_by(NetworkScan.created_at.desc()).limit(limit).offset(offset)))
    ids = [r.id for r in rows]
    raw: dict[str, list[str]] = {i: [] for i in ids}
    if ids:
        for scan_id, text in db.execute(select(NetworkScanTarget.scan_id, NetworkScanTarget.raw).where(NetworkScanTarget.scan_id.in_(ids))):
            raw[scan_id].append(text)
    return {"total": total, "items": [_scan_out(r, raw[r.id]) for r in rows]}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    scan = _own_scan(db, ctx, scan_id)
    targets = list(db.scalars(select(NetworkScanTarget.raw).where(NetworkScanTarget.scan_id == scan.id)))
    return _scan_out(scan, targets)


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str, request: Request, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    ctx.require(*WRITE_ROLES)
    scan = _own_scan(db, ctx, scan_id)
    if scan.status not in {"queued", "running"}:
        raise HTTPException(409, f"This scan is already {scan.status}.")
    scan.cancel_requested = True
    if scan.status == "queued":
        transition(scan, "cancelled")
        scan.phase, scan.finished_at = "cancelled", utcnow()
    worker.audit(db, ctx.organization_id, "scan.cancel_requested", scan_id=scan.id, actor=ctx.user_id, source_ip=ctx.source_ip)
    db.commit()
    worker.request_cancel(scan.id)
    return _scan_out(scan)


@router.delete("/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: str, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> None:
    ctx.require(*DELETE_ROLES)
    scan = _own_scan(db, ctx, scan_id)
    if scan.status in {"queued", "running"}:
        raise HTTPException(409, "Cancel the scan before deleting it.")
    worker.delete_scan_rows(db, [scan.id])
    worker.audit(db, ctx.organization_id, "scan.deleted", scan_id=scan_id, actor=ctx.user_id, source_ip=ctx.source_ip)
    db.commit()


@router.get("/scans/{scan_id}/hosts")
def scan_hosts(scan_id: str, limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
               ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    scan = _own_scan(db, ctx, scan_id)
    where = [DiscoveredHost.scan_id == scan.id]
    total = db.scalar(select(func.count()).select_from(DiscoveredHost).where(*where)) or 0
    rows = db.scalars(select(DiscoveredHost).where(*where).order_by(DiscoveredHost.ip_sort).limit(limit).offset(offset))
    return {"total": total, "items": [{
        "ip": h.ip, "hostname": h.hostname, "mac": h.mac, "status": h.status, "discovery_method": h.discovery_method,
        "observed_at": h.observed_at, "services": h.open_count,
        "ports": {"open": h.open_count, "closed": h.closed_count, "filtered": h.filtered_count, "unknown": h.unknown_count,
                  "unreachable": h.unreachable_count}} for h in rows]}


@router.get("/scans/{scan_id}/ports")
def scan_ports(scan_id: str, state: str | None = Query(default=None), ip: str | None = Query(default=None, max_length=45),
               port: int | None = Query(default=None, ge=1, le=65535), service: str | None = Query(default=None, max_length=40),
               limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
               ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    scan = _own_scan(db, ctx, scan_id)
    where = [PortObservation.scan_id == scan.id]
    if state is not None:
        if state not in PORT_STATES:
            raise HTTPException(422, "Unknown port state")
        where.append(PortObservation.state == state)
    if ip is not None:
        try:
            where.append(PortObservation.ip == str(ipaddress.ip_address(ip.strip())))
        except ValueError as exc:
            raise HTTPException(422, "Not a valid IP address") from exc
    if port is not None:
        where.append(PortObservation.port == port)
    if service:
        where.append(PortObservation.service == service.strip().lower())
    total = db.scalar(select(func.count()).select_from(PortObservation).where(*where)) or 0
    query = (select(PortObservation, DiscoveredHost.ip_sort).join(DiscoveredHost, DiscoveredHost.id == PortObservation.host_id)
             .where(*where).order_by(DiscoveredHost.ip_sort, PortObservation.port).limit(limit).offset(offset))
    return {"total": total, "items": [{
        "ip": p.ip, "port": p.port, "protocol": p.protocol, "state": p.state, "service": p.service,
        "service_confidence": p.service_confidence, "identification_method": p.identification_method,
        "banner": p.banner, "evidence": _evidence(p), "rtt_ms": p.rtt_ms, "observed_at": p.observed_at}
        for p, _ in db.execute(query)]}


def _evidence(p: PortObservation) -> str:
    base = {"open": "The TCP connection completed.", "closed": "The host refused the connection.",
            "filtered": "No answer before the timeout. A firewall may be dropping the packets, or the host may be down.",
            "unreachable": "The network reported the host or network as unreachable.",
            "unknown": f"The connection failed with error code {p.error_code}."}[p.state]
    if p.banner:
        base += " The service announced a banner (observed text, not a verified version)."
    return base


@router.get("/scans/{scan_id}/audit")
def scan_audit(scan_id: str, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    ctx.require(*DELETE_ROLES)
    _own_scan(db, ctx, scan_id)
    rows = db.scalars(select(ScanAuditLog).where(ScanAuditLog.scan_id == scan_id, ScanAuditLog.organization_id == ctx.organization_id)
                      .order_by(ScanAuditLog.created_at))
    return {"items": [{"action": r.action, "detail": r.detail, "actor": r.actor_user_id, "at": r.created_at} for r in rows]}
