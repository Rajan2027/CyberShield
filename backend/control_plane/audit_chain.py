"""Tamper-evident audit log: every event stores the SHA-256 of itself plus the hash of the event before it.

Editing, deleting or re-ordering a row in the middle breaks the chain and verify() reports where.
Limits, stated plainly: someone who controls the database can rewrite the whole chain, and deleting the
newest rows leaves a shorter but valid chain. Record the head hash somewhere else (verify accepts
expected_head) to catch both. On PostgreSQL, writers take an advisory lock until their transaction ends, so
several API processes cannot fork the chain. SQLite has no such lock here: use a single process with SQLite.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from sqlalchemy import Integer, String, select, text
from sqlalchemy.orm import Mapped, Session, mapped_column

from backend.control_plane import identity as _identity
from backend.control_plane.identity import Base, User, get_db, require_role

GENESIS = "0" * 64
FIELDS = ("event_id", "organization_id", "actor_user_id", "action", "resource_type",
          "resource_id", "source_ip", "detail", "ts")
CLIENT_ACTIONS = {"report.export.html", "report.export.md", "report.export.csv", "report.print"}


class ChainEvent(Base):
    __tablename__ = "cs_audit_chain"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(36), unique=True)
    organization_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(100), index=True)
    resource_type: Mapped[str] = mapped_column(String(80))
    resource_id: Mapped[str | None] = mapped_column(String(200), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detail: Mapped[str] = mapped_column(String(300), default="")
    ts: Mapped[str] = mapped_column(String(32))
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


def _digest(values: dict, prev_hash: str) -> str:
    body = json.dumps({k: values[k] for k in FIELDS}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256((prev_hash + "\n" + body).encode()).hexdigest()


_CHAIN_LOCK_KEY = 7_315_204_911  # arbitrary constant shared by every writer


def _lock_chain(db: Session) -> None:
    """Make concurrent writers queue on PostgreSQL; released when the transaction commits or rolls back."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _CHAIN_LOCK_KEY})


def _head(db: Session) -> str:
    pending = [o for o in db.new if isinstance(o, ChainEvent)]
    if pending:
        return pending[-1].hash
    last = db.scalar(select(ChainEvent.hash).order_by(ChainEvent.seq.desc()).limit(1))
    return last or GENESIS


def append(db: Session, *, action: str, actor: str | None, org: str | None, resource_type: str,
           resource_id: str | None = None, ip: str | None = None, detail: str = "") -> ChainEvent:
    """Add an event to the session; it is written when the caller commits."""
    values = {"event_id": str(uuid.uuid4()), "organization_id": org, "actor_user_id": actor, "action": action[:100],
              "resource_type": resource_type[:80], "resource_id": (resource_id or None) and resource_id[:200],
              "source_ip": ip, "detail": detail[:300],
              "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}
    _lock_chain(db)
    prev = _head(db)
    event = ChainEvent(**values, prev_hash=prev, hash=_digest(values, prev))
    db.add(event)
    return event


def record(action: str, *, actor: str | None = None, org: str | None = None, resource_type: str = "system",
           resource_id: str | None = None, ip: str | None = None, detail: str = "") -> None:
    """Write one event in its own transaction (for code that has no open session)."""
    with _identity.SessionLocal() as db:
        append(db, action=action, actor=actor, org=org, resource_type=resource_type,
               resource_id=resource_id, ip=ip, detail=detail)
        db.commit()


def verify(db: Session, expected_head: str | None = None) -> dict:
    prev, count, bad = GENESIS, 0, None
    for row in db.scalars(select(ChainEvent).order_by(ChainEvent.seq)):
        count += 1
        values = {k: getattr(row, k) for k in FIELDS}
        if row.prev_hash != prev:
            bad = {"seq": row.seq, "reason": "link to the previous event does not match (an event was removed, inserted or reordered)"}
            break
        if _digest(values, row.prev_hash) != row.hash:
            bad = {"seq": row.seq, "reason": "event contents do not match their hash (the row was edited)"}
            break
        prev = row.hash
    result = {"ok": bad is None, "events_checked": count, "head": prev, "first_problem": bad}
    if bad is None and expected_head is not None and expected_head.strip().lower() != prev:
        result.update(ok=False, first_problem={"seq": None, "reason": "head hash differs from the expected one (newest events were removed or added)"})
    return result


router = APIRouter(prefix="/api", tags=["audit"])


@router.get("/organizations/{organization_id}/audit")
def list_audit(limit: int = 100, ctx=Depends(require_role("owner", "admin")), db: Session = Depends(get_db)):
    _user, org, _membership = ctx
    limit = max(1, min(int(limit), 500))
    rows = db.scalars(select(ChainEvent).where(ChainEvent.organization_id == org.id)
                      .order_by(ChainEvent.seq.desc()).limit(limit)).all()
    return {"events": [{"seq": r.seq, "ts": r.ts, "action": r.action, "actor": r.actor_user_id,
                        "resource": f"{r.resource_type}:{r.resource_id or ''}", "ip": r.source_ip, "detail": r.detail,
                        "hash": r.hash[:16]} for r in rows]}


@router.get("/organizations/{organization_id}/audit/verify")
def verify_audit(expected_head: str | None = None, ctx=Depends(require_role("owner", "admin")),
                 db: Session = Depends(get_db)):
    return verify(db, expected_head)


@router.post("/audit/client-event", status_code=202)
def client_event(data: dict, request: Request):
    """Lets the UI log actions that happen only in the browser, such as exporting a report."""
    from backend.control_plane import identity

    action = str(data.get("action", ""))
    if action not in CLIENT_ACTIONS:
        from fastapi import HTTPException
        raise HTTPException(400, "Unknown audit action")
    actor, org = identity.actor_from_request(request)
    record(action, actor=actor, org=org, resource_type="report", ip=request.client.host if request.client else None,
           detail=str(data.get("detail", ""))[:200])
    return {"status": "recorded"}


__all__ = ["ChainEvent", "append", "record", "verify", "router", "User"]
