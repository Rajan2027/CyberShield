"""Runs analyses in the background and saves what they find.

Two analyses run at once at most. Each one decrypts the stored file in memory, hands the bytes to an isolated
process and saves the result. Cancel works across processes by reading a flag from the database.
"""
from __future__ import annotations

import logging
import os
import threading
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import delete, select, update

from backend.control_plane import identity
from backend.stego_forensics import isolation, storage
from backend.stego_forensics.models import EmbeddedItem, ForensicAudit, ForensicFile, ForensicFinding, utcnow

log = logging.getLogger("cybershield.forensics")

MAX_PARALLEL = 2
_executor: ThreadPoolExecutor | None = None
_events: dict[str, threading.Event] = {}
_lock = threading.Lock()
_started = False


def retention_days() -> int:
    try:
        days = int(os.environ.get("CYBERSHIELD_FORENSICS_RETENTION_DAYS", "30"))
    except ValueError:
        days = 30
    return max(1, min(days, 365))


def analysis_seconds() -> float:
    try:
        seconds = float(os.environ.get("CYBERSHIELD_FORENSICS_TIMEOUT_SECONDS", "60"))
    except ValueError:
        seconds = 60.0
    return max(5.0, min(seconds, 600.0))


def audit(db, organization_id: str, action: str, *, file_id: str | None = None, actor: str | None = None,
          detail: str | None = None, source_ip: str | None = None) -> None:
    db.add(ForensicAudit(organization_id=organization_id, file_id=file_id, actor_user_id=actor, action=action,
                         detail=(detail or "")[:1000] or None, source_ip=source_ip))


def ensure_started() -> None:
    global _started
    with _lock:
        if _started:
            return
        _started = True
    with identity.SessionLocal() as db:
        recover_interrupted(db)
        purge_expired(db)


def reset_for_tests() -> None:
    global _started, _executor
    with _lock:
        _started = False
        _events.clear()
        if _executor is not None:
            _executor.shutdown(wait=False, cancel_futures=True)
            _executor = None


def recover_interrupted(db) -> int:
    rows = db.scalars(select(ForensicFile).where(ForensicFile.status.in_(("queued", "analyzing")))).all()
    for row in rows:
        row.status, row.error = "failed", "The server restarted before this analysis finished. Run it again."
    db.commit()
    return len(rows)


def purge_expired(db) -> int:
    rows = db.scalars(select(ForensicFile).where(ForensicFile.expires_at < utcnow())).all()
    for row in rows:
        remove_file(db, row)
    db.commit()
    return len(rows)


def remove_file(db, row: ForensicFile) -> None:
    storage.delete(row.organization_id, row.id)
    db.execute(delete(ForensicFinding).where(ForensicFinding.file_id == row.id))
    db.execute(delete(EmbeddedItem).where(EmbeddedItem.file_id == row.id))
    db.delete(row)


def submit(file_id: str) -> None:
    global _executor
    with _lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(max_workers=MAX_PARALLEL, thread_name_prefix="forensics")
        _events[file_id] = threading.Event()
        _executor.submit(_guarded, file_id)


def request_cancel(file_id: str) -> None:
    event = _events.get(file_id)
    if event:
        event.set()


def _guarded(file_id: str) -> None:
    try:
        run_analysis(file_id)
    except Exception:  # noqa: BLE001 - a background job must record its failure, not die silently
        log.exception("analysis crashed for %s", file_id)
        with identity.SessionLocal() as db:
            db.execute(update(ForensicFile).where(ForensicFile.id == file_id, ForensicFile.status.in_(("queued", "analyzing")))
                       .values(status="failed", error="The analysis stopped unexpectedly."))
            db.commit()
    finally:
        _events.pop(file_id, None)


def run_analysis(file_id: str) -> None:
    with identity.SessionLocal() as db:
        row = db.get(ForensicFile, file_id)
        if row is None or row.status != "queued":
            return
        org, name = row.organization_id, row.original_name
        row.status = "analyzing"
        db.commit()
    cancel = _events.get(file_id)
    try:
        data = storage.get(org, file_id)
        result = isolation.run_isolated(data, name, analysis_seconds(), cancel)
        outcome, error = "analyzed", None
    except isolation.AnalysisCancelled:
        result, outcome, error = None, "cancelled", "Cancelled."
    except TimeoutError as exc:
        result, outcome, error = None, "failed", str(exc)
    except (RuntimeError, storage.StorageCorrupt, storage.StorageUnavailable) as exc:
        result, outcome, error = None, "failed", str(exc)[:290]
    with identity.SessionLocal() as db:
        row = db.get(ForensicFile, file_id)
        if row is None:
            return
        db.execute(delete(ForensicFinding).where(ForensicFinding.file_id == file_id))
        db.execute(delete(EmbeddedItem).where(EmbeddedItem.file_id == file_id))
        row.status, row.error = outcome, error
        if result is not None:
            row.analyzed_at = utcnow()
            row.engine_version = result["engine_version"]
            row.risk_class, row.risk_score = result["risk"]["class"], result["risk"]["score"]
            row.risk_explanation = result["risk"]["explanation"][:1000]
            row.analysis = {k: result[k] for k in ("metadata", "regions", "warnings", "entropy_profile", "risk", "detected",
                                                   "parse_failed", "truncated", "completed", "timed_out")}
            for position, f in enumerate(result["findings"]):
                db.add(ForensicFinding(organization_id=org, file_id=file_id, position=position, code=f["code"], category=f["category"],
                                       name=f["name"][:160], severity=f["severity"], confidence=f["confidence"],
                                       method=f["method"][:80], offset=f["offset"], length=f["length"], evidence=f["evidence"],
                                       explanation=f["explanation"], limitations=f["limitations"], recommendation=f["recommendation"]))
            for e in result["embedded"]:
                db.add(EmbeddedItem(organization_id=org, file_id=file_id, kind=e["kind"], offset=e["offset"], size=e["size"],
                                    size_known=e["size_known"], sha256=e["sha256"], confidence=e["confidence"],
                                    location=e["location"][:160], validation=e["validation"][:400],
                                    extraction_status=e["extraction_status"]))
        audit(db, org, f"analysis.{outcome}", file_id=file_id, detail=error)
        db.commit()
