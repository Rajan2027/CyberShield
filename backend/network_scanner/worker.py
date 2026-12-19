"""Runs scans in the background and saves what they find.

Two scans run at once at most. A scan that is waiting shows as "queued". Progress is copied to the
database about once a second, and the same loop reads the cancel flag, so a cancel works even when the
request that asked for it was handled by another process.
"""
from __future__ import annotations

import ipaddress
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from sqlalchemy import delete, func, select, update

from backend.control_plane import identity
from backend.network_scanner import engine, security
from backend.network_scanner.models import (
    DiscoveredHost, NetworkScan, NetworkScanTarget, PortObservation, ScanAuditLog, ip_sort_key, transition, utcnow)

log = logging.getLogger("cybershield.netscan")

MAX_PARALLEL_SCANS = 2
FLUSH_SECONDS = 1.0
MAX_STORED_PORTS_PER_SCAN = 50_000

_executor: ThreadPoolExecutor | None = None
_events: dict[str, threading.Event] = {}
_lock = threading.Lock()
_started = False


def audit(db, organization_id: str, action: str, *, scan_id: str | None = None, actor: str | None = None,
          detail: str | None = None, source_ip: str | None = None) -> None:
    db.add(ScanAuditLog(organization_id=organization_id, scan_id=scan_id, actor_user_id=actor, action=action,
                        detail=(detail or "")[:1000] or None, source_ip=source_ip))


def ensure_started() -> None:
    """Once per process: fail scans that a restart interrupted, and delete scans past their retention."""
    global _started
    with _lock:
        if _started:
            return
        _started = True
    with identity.SessionLocal() as db:
        recover_interrupted(db)
        purge_expired(db)


def reset_for_tests() -> None:
    global _started
    with _lock:
        _started = False
        _events.clear()


def recover_interrupted(db) -> int:
    """A scan that is queued or running when the server starts lost its worker. Mark it failed."""
    stale = list(db.scalars(select(NetworkScan).where(NetworkScan.status.in_(("queued", "running")))))
    for scan in stale:
        if scan.id in _events:
            continue
        transition(scan, "failed")
        scan.error = "The server restarted while this scan was running. Start it again."
        scan.finished_at = utcnow()
        audit(db, scan.organization_id, "scan.interrupted", scan_id=scan.id)
    db.commit()
    return len(stale)


def delete_scan_rows(db, scan_ids: list[str]) -> None:
    if not scan_ids:
        return
    db.execute(delete(PortObservation).where(PortObservation.scan_id.in_(scan_ids)))
    db.execute(delete(DiscoveredHost).where(DiscoveredHost.scan_id.in_(scan_ids)))
    db.execute(delete(NetworkScanTarget).where(NetworkScanTarget.scan_id.in_(scan_ids)))
    db.execute(delete(NetworkScan).where(NetworkScan.id.in_(scan_ids)))


def purge_expired(db) -> int:
    ids = list(db.scalars(select(NetworkScan.id).where(NetworkScan.expires_at.is_not(None), NetworkScan.expires_at < utcnow(),
                                                      NetworkScan.status.in_(("completed", "failed", "cancelled")))))
    delete_scan_rows(db, ids)
    db.commit()
    return len(ids)


def submit(scan_id: str) -> None:
    """Queue a scan. Tests replace this with a function that runs the scan inline."""
    global _executor
    with _lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(max_workers=MAX_PARALLEL_SCANS, thread_name_prefix="netscan")
        _events[scan_id] = threading.Event()
        _executor.submit(_guarded, scan_id)


def request_cancel(scan_id: str) -> None:
    event = _events.get(scan_id)
    if event is not None:
        event.set()


def _guarded(scan_id: str) -> None:
    try:
        run_scan(scan_id)
    except Exception:  # noqa: BLE001 - last line of defence; the scan row is updated below
        log.exception("network scan %s crashed", scan_id)
        _fail(scan_id, "The scan stopped because of an internal error.")
    finally:
        _events.pop(scan_id, None)


def _fail(scan_id: str, message: str) -> None:
    with identity.SessionLocal() as db:
        scan = db.get(NetworkScan, scan_id)
        if scan is not None and scan.status in {"queued", "running"}:
            transition(scan, "failed")
            scan.error, scan.finished_at = message[:300], utcnow()
            audit(db, scan.organization_id, "scan.failed", scan_id=scan_id, detail=message)
            db.commit()


def _flush(scan_id: str, progress: engine.Progress, stop: threading.Event, done: threading.Event) -> None:
    """Copy progress to the database and watch the cancel flag, until the scan ends."""
    while not done.wait(FLUSH_SECONDS):
        try:
            with identity.SessionLocal() as db:
                db.execute(update(NetworkScan).where(NetworkScan.id == scan_id).values(**progress.snapshot()))
                flagged = db.scalar(select(NetworkScan.cancel_requested).where(NetworkScan.id == scan_id))
                db.commit()
            if flagged:
                stop.set()
        except Exception:  # noqa: BLE001 - a failed progress write must not stop the scan
            log.warning("could not save progress for scan %s", scan_id, exc_info=True)


def run_scan(scan_id: str) -> None:
    with identity.SessionLocal() as db:
        scan = db.get(NetworkScan, scan_id)
        if scan is None or scan.status != "queued":
            return  # cancelled while it waited, or already handled
        org = scan.organization_id
        config = dict(scan.config)
        targets = list(db.scalars(select(NetworkScanTarget).where(NetworkScanTarget.scan_id == scan_id)))
        addresses = security.unique_addresses([security.ResolvedTarget(t.raw, t.kind, t.normalized, tuple(t.addresses), t.host_count)
                                               for t in targets])
        ports = security.parse_ports(scan.ports_spec)
        transition(scan, "running")
        scan.started_at, scan.phase = utcnow(), "starting"
        audit(db, org, "scan.started", scan_id=scan_id)
        db.commit()

    # Check scope again at run time, so a change to the policy since the scan was queued is honoured.
    try:
        policy = security.load_policy()
        for address in addresses:
            policy.check_address(ipaddress.ip_address(address))
    except security.ScopeError as exc:
        _fail(scan_id, f"Scan stopped before it began: {exc}")
        return

    stop = _events.get(scan_id) or threading.Event()
    progress, results, done = engine.Progress(), engine.Results(), threading.Event()
    flusher = threading.Thread(target=_flush, args=(scan_id, progress, stop, done), daemon=True, name="netscan-flush")
    flusher.start()
    deadline = time.monotonic() + policy.max_seconds
    try:
        engine.run(addresses, ports, timeout=float(config["timeout"]), rate=int(config["rate"]),
                   concurrency=int(config["concurrency"]), discovery=config.get("discovery", "auto") == "auto",
                   store_closed=bool(config.get("store_closed")), deadline=deadline, stop=stop, progress=progress, results=results)
    finally:
        done.set()
        flusher.join(timeout=5)

    with identity.SessionLocal() as db:
        scan = db.get(NetworkScan, scan_id)
        if scan is None:
            return  # the scan was removed while it ran, so there is nothing to save to
        _save_results(db, scan, results, keep_unknown=len(addresses) == 1)
        for name, value in progress.snapshot().items():
            setattr(scan, name, value)
        scan.finished_at = utcnow()
        if progress.stop_reason == "cancelled":  # a cancel that arrives after the last probe leaves the scan completed
            transition(scan, "cancelled")
            scan.phase = "cancelled"
            audit(db, org, "scan.cancelled", scan_id=scan_id, detail="partial results kept")
        elif progress.stop_reason == "timeout":
            transition(scan, "failed")
            scan.phase, scan.error = "stopped", f"The scan reached its time limit of {policy.max_seconds} seconds. Partial results are kept."
            audit(db, org, "scan.failed", scan_id=scan_id, detail="time limit")
        else:
            transition(scan, "completed")
            scan.phase = "done"
            audit(db, org, "scan.completed", scan_id=scan_id)
        db.commit()


def _save_results(db, scan: NetworkScan, results: engine.Results, keep_unknown: bool) -> None:
    stored_ports = 0
    for host in sorted(results.hosts.values(), key=lambda h: ip_sort_key(h.ip)):
        if host.status != "up" and not keep_unknown:
            continue  # a silent address in a large range is not a host. Single targets are always recorded.
        row = DiscoveredHost(
            scan_id=scan.id, organization_id=scan.organization_id, ip=host.ip, ip_sort=ip_sort_key(host.ip), hostname=host.hostname,
            mac=host.mac, status=host.status, discovery_method=host.method, observed_at=host.observed_at,
            open_count=host.counts.get("open", 0), closed_count=host.counts.get("closed", 0), filtered_count=host.counts.get("filtered", 0),
            unknown_count=host.counts.get("unknown", 0), unreachable_count=host.counts.get("unreachable", 0))
        db.add(row)
        db.flush()
        for record in sorted(host.ports, key=lambda r: r.port):
            if stored_ports >= MAX_STORED_PORTS_PER_SCAN:
                break
            stored_ports += 1
            db.add(PortObservation(
                scan_id=scan.id, host_id=row.id, organization_id=scan.organization_id, ip=host.ip, port=record.port, protocol="tcp",
                state=record.state, service=record.service, service_confidence=record.confidence,
                identification_method=record.method, banner=record.banner or None, error_code=record.errno,
                rtt_ms=record.rtt_ms, observed_at=record.observed_at))


def active_count(db, organization_id: str) -> int:
    return db.scalar(select(func.count()).select_from(NetworkScan).where(
        NetworkScan.organization_id == organization_id, NetworkScan.status.in_(("queued", "running")))) or 0


def recent_count(db, organization_id: str, hours: int = 1) -> int:
    return db.scalar(select(func.count()).select_from(NetworkScan).where(
        NetworkScan.organization_id == organization_id, NetworkScan.created_at > utcnow() - timedelta(hours=hours))) or 0
