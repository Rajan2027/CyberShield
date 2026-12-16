"""Bounded TCP connect scans and the passive web check. Active service probes stay disabled."""
from __future__ import annotations

import ipaddress
from dataclasses import asdict

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

import backend.routes  # noqa: F401  (vendor sys.path)
from backend import webcheck
from netscan.checks import run_checks
from netscan.cli import TOP_PORTS
from netscan.scanner import scan
from netscan.targets import Target, TargetError, check_authorization, parse_port_spec, resolve_target

router = APIRouter(prefix="/api", tags=["network"])

MAX_SCAN_PORTS = 1024
MAX_SCAN_HOSTS = 16
MAX_WORKERS = 96
MIN_TIMEOUT, MAX_TIMEOUT = 0.1, 3.0
RULES_NOTICE = "Only scan hosts you own or have explicit written permission to test."


class ScanBody(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    ports: str = "top"
    authorized: bool = False
    timeout: float = 1.0
    workers: int = 64
    grab_banners: bool = True


class BatchBody(BaseModel):
    hosts: list[str] = Field(min_length=1, max_length=MAX_SCAN_HOSTS)
    ports: str = "top"
    authorized: bool = False
    timeout: float = 1.0
    workers: int = 64
    grab_banners: bool = True


def _ports(spec: str) -> list[int]:
    spec = (spec or "top").strip()
    ports = parse_port_spec(TOP_PORTS if spec.lower() == "top" else spec)
    if len(ports) > MAX_SCAN_PORTS:
        raise TargetError(f"too many ports requested ({len(ports)}); the web scanner allows at most {MAX_SCAN_PORTS}")
    return ports


def _resolve(host: str) -> Target:
    host = host.strip()
    if not host or len(host) > 253 or any(c.isspace() for c in host):
        raise TargetError(f"invalid host: {host[:60]!r}")
    target = resolve_target(host)
    ip = ipaddress.ip_address(target.ip)
    if ip.is_unspecified or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        raise TargetError(f"{host} resolves to a special-purpose address that cannot be scanned")
    return target


def _scan_one(target: Target, ports: list[int], body) -> dict:
    timeout = min(max(body.timeout, MIN_TIMEOUT), MAX_TIMEOUT)
    workers = min(max(body.workers, 1), MAX_WORKERS)
    result = scan(target.host, target.ip, ports, timeout=timeout, max_workers=workers, grab_banners=body.grab_banners)
    findings = run_checks(target.ip, result.ports, timeout=timeout, active_probes=False)
    return {
        "host": result.host, "ip": result.ip, "private_or_loopback": target.is_private_or_loopback,
        "scanned_ports": len(ports), "open_count": len(result.open_ports),
        "open_ports": [asdict(p) for p in result.open_ports],
        "findings": [asdict(f) for f in findings],
        "duration_seconds": round(result.duration_seconds, 2),
        "active_probes": False, "notice": RULES_NOTICE,
    }


def _authorize(targets: list[Target], authorized: bool) -> None:
    try:
        check_authorization(targets, authorized)
    except TargetError as exc:
        raise HTTPException(403, str(exc)) from exc


@router.post("/netscan")
def netscan_one(body: ScanBody):
    try:
        ports = _ports(body.ports)
        target = _resolve(body.host)
    except TargetError as exc:
        raise HTTPException(400, str(exc)) from exc
    _authorize([target], body.authorized)
    return _scan_one(target, ports, body)


@router.post("/netscan/batch")
def netscan_batch(body: BatchBody):
    try:
        ports = _ports(body.ports)
        seen: dict[str, Target] = {}
        for host in body.hosts:
            seen.setdefault(host.strip().lower(), _resolve(host))
    except TargetError as exc:
        raise HTTPException(400, str(exc)) from exc
    targets = list(seen.values())
    _authorize(targets, body.authorized)
    results = [_scan_one(t, ports, body) for t in targets]
    return {"target_count": len(results), "scanned_ports": len(ports), "results": results,
            "open_total": sum(r["open_count"] for r in results), "notice": RULES_NOTICE}


class WebCheckBody(BaseModel):
    url: str = ""
    authorized: bool = False


@router.post("/webcheck")
def web_check(body: WebCheckBody):
    url = body.url.strip()
    if not url:
        raise HTTPException(400, "Enter a URL such as https://example.com/")
    try:
        return webcheck.check_url(url, authorized=body.authorized)
    except webcheck.WebCheckError as exc:
        raise HTTPException(400, str(exc)) from exc
    except TargetError as exc:
        raise HTTPException(400, str(exc)) from exc
