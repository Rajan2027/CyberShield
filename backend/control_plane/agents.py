"""Agent enrollment, cryptographic identity and signed-job control-plane APIs."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import DateTime, ForeignKey, String, Text, UniqueConstraint, select, update
from sqlalchemy.orm import Mapped, Session, mapped_column

from backend.agent.policy import ENABLED_CAPABILITIES, validate_capability_payload
from backend.agent.protocol import b64d, b64e, canonical_json, verify_agent_payload
from backend.control_plane.identity import (
    Base, get_db, require_role, _audit,
)


class Agent(Base):
    __tablename__ = "cs_agents"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = mapped_column(ForeignKey("cs_organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    public_key: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(20), default="active", nullable=False, index=True)
    agent_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AgentEnrollmentToken(Base):
    __tablename__ = "cs_agent_enrollment_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = mapped_column(ForeignKey("cs_organizations.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("cs_users.id", ondelete="RESTRICT"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class AgentRequestNonce(Base):
    __tablename__ = "cs_agent_request_nonces"
    __table_args__ = (UniqueConstraint("agent_id", "nonce", name="uq_cs_agent_nonce"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("cs_agents.id", ondelete="CASCADE"), index=True)
    nonce: Mapped[str] = mapped_column(String(96))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class AgentJob(Base):
    __tablename__ = "cs_agent_jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = mapped_column(ForeignKey("cs_organizations.id", ondelete="CASCADE"), index=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("cs_agents.id", ondelete="CASCADE"), index=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("cs_users.id", ondelete="RESTRICT"))
    capability: Mapped[str] = mapped_column(String(80), index=True)
    signed_envelope: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="issued", nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_signature: Mapped[str | None] = mapped_column(String(128), nullable=True)


RESULT_GRACE_SECONDS = 300


def _aware(value: datetime) -> datetime:
    """SQLite returns naive datetimes; treat them as UTC (see DB-01)."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _control_signing_key() -> Ed25519PrivateKey:
    configured = os.getenv("CYBERSHIELD_AGENT_SIGNING_KEY", "")
    if configured:
        try:
            raw = base64.urlsafe_b64decode(configured + "=" * (-len(configured) % 4))
            if len(raw) != 32:
                raise ValueError
            return Ed25519PrivateKey.from_private_bytes(raw)
        except Exception as exc:
            raise RuntimeError("CYBERSHIELD_AGENT_SIGNING_KEY must be base64url-encoded 32-byte Ed25519 private key material") from exc
    from backend.control_plane import identity
    if identity.is_production():
        raise RuntimeError("CYBERSHIELD_AGENT_SIGNING_KEY is required in production")
    return _dev_signing_key()


_DEV_KEY_CACHE: Ed25519PrivateKey | None = None


def _dev_signing_key() -> Ed25519PrivateKey:
    """Development-only key: random, generated once and stored with owner-only permissions.

    It is deliberately NOT derived from any configured or default secret, so knowing the source
    code (or the default auth secret) does not let anyone forge signed jobs (audit AR-04).
    """
    global _DEV_KEY_CACHE
    if _DEV_KEY_CACHE is not None:
        return _DEV_KEY_CACHE
    from backend.control_plane.identity import PROJECT_ROOT
    path = Path(os.getenv("CYBERSHIELD_DEV_SIGNING_KEY_FILE", PROJECT_ROOT / "data" / "agent-signing-dev.key"))
    if path.is_file():
        raw = base64.urlsafe_b64decode(path.read_text().strip() + "==")
    else:
        raw = secrets.token_bytes(32)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(b64e(raw))
    if len(raw) != 32:
        raise RuntimeError(f"Invalid development signing key file: {path}")
    _DEV_KEY_CACHE = Ed25519PrivateKey.from_private_bytes(raw)
    return _DEV_KEY_CACHE


def control_plane_public_key() -> str:
    raw = _control_signing_key().public_key().public_bytes(serialization.Encoding.Raw,
                                                          serialization.PublicFormat.Raw)
    return b64e(raw)


def sign_job(unsigned: dict[str, Any]) -> dict[str, Any]:
    key = _control_signing_key()
    signature = b64e(key.sign(canonical_json(unsigned)))
    return {**unsigned, "signature": signature}


class EnrollmentTokenBody(BaseModel):
    expires_in_minutes: int = Field(default=15, ge=5, le=60)


class EnrollAgentBody(BaseModel):
    token: str = Field(min_length=32, max_length=128)
    name: str = Field(min_length=1, max_length=120)
    public_key: str = Field(min_length=40, max_length=128)

    @field_validator("public_key")
    @classmethod
    def valid_ed25519_key(cls, value: str) -> str:
        try:
            if len(b64d(value)) != 32:
                raise ValueError
        except Exception as exc:
            raise ValueError("public_key must be a base64url-encoded Ed25519 public key") from exc
        return value


class HeartbeatBody(BaseModel):
    nonce: str = Field(min_length=32, max_length=96)
    timestamp: int
    agent_version: str = Field(min_length=1, max_length=40)
    signature: str = Field(min_length=80, max_length=128)


class JobBody(BaseModel):
    capability: str = Field(min_length=3, max_length=80)
    payload: dict[str, Any]
    expires_in_seconds: int = Field(default=300, ge=30, le=3600)


router = APIRouter(prefix="/api", tags=["customer agents"])


@router.get("/agents/signing-key")
def get_signing_key():
    return {"algorithm": "Ed25519", "public_key": control_plane_public_key(),
            "key_usage": "verify signed CyberShield agent job envelopes"}


@router.post("/organizations/{organization_id}/agents/enrollment-tokens", status_code=201)
def create_enrollment_token(organization_id: str, body: EnrollmentTokenBody, request: Request,
                            context=Depends(require_role("owner", "admin")), db: Session = Depends(get_db)):
    user, org, _ = context
    raw_token = secrets.token_urlsafe(36)
    now = datetime.now(timezone.utc)
    row = AgentEnrollmentToken(id=str(uuid.uuid4()), organization_id=org.id,
                               token_hash=_hash_token(raw_token),
                               expires_at=now + timedelta(minutes=body.expires_in_minutes), created_by=user.id)
    db.add(row)
    _audit(db, "agent.enrollment_token_created", user.id, org.id, request, "agent_enrollment_token", row.id)
    db.commit()
    # The raw token is returned exactly once; only its hash is persisted.
    return {"token": raw_token, "expires_at": row.expires_at.isoformat(), "token_id": row.id}


@router.post("/agents/enroll", status_code=201)
def enroll_agent(body: EnrollAgentBody, request: Request, db: Session = Depends(get_db)):
    token_hash = _hash_token(body.token)
    token_row = db.scalar(select(AgentEnrollmentToken).where(AgentEnrollmentToken.token_hash == token_hash))
    now = datetime.now(timezone.utc)
    expiry = token_row.expires_at if token_row else None
    if expiry is not None and expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)  # SQLite may return naive datetimes.
    if not token_row or token_row.used_at is not None or expiry is None or expiry <= now:
        raise HTTPException(401, "Enrollment token is invalid, expired or already used")
    agent_id = str(uuid.uuid4())
    # Atomic consume prevents two workers from enrolling the same one-time token.
    result = db.execute(update(AgentEnrollmentToken).where(
        AgentEnrollmentToken.id == token_row.id,
        AgentEnrollmentToken.used_at.is_(None),
        AgentEnrollmentToken.expires_at > now,
    ).values(used_at=now).execution_options(synchronize_session=False))
    if getattr(result, "rowcount", 0) != 1:
        db.rollback()
        raise HTTPException(409, "Enrollment token has already been consumed") from None
    agent = Agent(id=agent_id, organization_id=token_row.organization_id,
                  name=body.name.strip(), public_key=body.public_key)
    db.add(agent)
    _audit(db, "agent.enrolled", None, token_row.organization_id, request, "agent", agent_id)
    db.commit()
    return {"agent_id": agent.id, "organization_id": agent.organization_id,
            "status": agent.status, "signing_key_url": "/api/agents/signing-key"}


@router.get("/organizations/{organization_id}/agents")
def list_agents(organization_id: str, context=Depends(require_role("owner", "admin", "analyst")),
                db: Session = Depends(get_db)):
    _, org, _ = context
    agents = db.scalars(select(Agent).where(Agent.organization_id == org.id).order_by(Agent.created_at.desc())).all()
    return {"agents": [{"id": a.id, "name": a.name, "status": a.status,
                        "agent_version": a.agent_version,
                        "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
                        "created_at": a.created_at.isoformat()} for a in agents]}


def _job_view(job: AgentJob, include_result: bool = False) -> dict[str, Any]:
    view = {"id": job.id, "agent_id": job.agent_id, "capability": job.capability, "status": job.status,
            "created_at": job.created_at.isoformat(),
            "expires_at": job.expires_at.isoformat() if job.expires_at else None,
            "claimed_at": job.claimed_at.isoformat() if job.claimed_at else None,
            "completed_at": job.completed_at.isoformat() if job.completed_at else None}
    if include_result:
        view["result"] = json.loads(job.result_json) if job.result_json else None
        view["result_signature"] = job.result_signature
    return view


@router.get("/organizations/{organization_id}/agents/{agent_id}/jobs")
def list_agent_jobs(organization_id: str, agent_id: str, limit: int = 50, status: str | None = None,
                    context=Depends(require_role("owner", "admin", "analyst")), db: Session = Depends(get_db)):
    """Job history for one agent (audit FA-02). Results are not included in the list view."""
    _, org, _ = context
    query = select(AgentJob).where(AgentJob.organization_id == org.id, AgentJob.agent_id == agent_id)
    if status:
        query = query.where(AgentJob.status == status)
    jobs = db.scalars(query.order_by(AgentJob.created_at.desc()).limit(max(1, min(limit, 200)))).all()
    return {"jobs": [_job_view(j) for j in jobs]}


@router.get("/organizations/{organization_id}/jobs/{job_id}")
def get_job(organization_id: str, job_id: str,
            context=Depends(require_role("owner", "admin", "analyst")), db: Session = Depends(get_db)):
    """One job including its signed result, scoped to the caller's organization (audit FA-02)."""
    _, org, _ = context
    job = db.scalar(select(AgentJob).where(AgentJob.id == job_id, AgentJob.organization_id == org.id))
    if job is None:
        raise HTTPException(404, "Job not found")
    return _job_view(job, include_result=True)


@router.post("/agents/{agent_id}/heartbeat")
def agent_heartbeat(agent_id: str, body: HeartbeatBody, request: Request, db: Session = Depends(get_db)):
    agent = db.get(Agent, agent_id)
    if not agent or agent.status != "active":
        raise HTTPException(404, "Agent not found")
    now_epoch = int(time.time())
    if abs(now_epoch - body.timestamp) > 60:
        raise HTTPException(401, "Heartbeat timestamp is outside the permitted window")
    signed = {"agent_id": agent.id, "nonce": body.nonce,
              "timestamp": body.timestamp, "agent_version": body.agent_version}
    if not verify_agent_payload(agent.public_key, signed, body.signature):
        raise HTTPException(401, "Invalid agent signature")
    nonce_row = AgentRequestNonce(id=str(uuid.uuid4()), agent_id=agent.id, nonce=body.nonce)
    db.add(nonce_row)
    try:
        db.flush()
    except Exception as exc:
        db.rollback()
        # Unique(agent_id, nonce) is the replay barrier.
        from sqlalchemy.exc import IntegrityError
        if isinstance(exc, IntegrityError):
            raise HTTPException(409, "Replayed agent request") from None
        raise
    agent.last_seen_at = datetime.now(timezone.utc)
    agent.agent_version = body.agent_version
    db.commit()
    return {"status": "accepted", "agent_id": agent.id, "server_time": int(time.time())}


@router.post("/organizations/{organization_id}/agents/{agent_id}/revoke")
def revoke_agent(organization_id: str, agent_id: str, request: Request,
                 context=Depends(require_role("owner", "admin")), db: Session = Depends(get_db)):
    user, org, _ = context
    agent = db.scalar(select(Agent).where(Agent.id == agent_id, Agent.organization_id == org.id))
    if not agent:
        raise HTTPException(404, "Agent not found")
    if agent.status != "revoked":
        agent.status = "revoked"
        agent.revoked_at = datetime.now(timezone.utc)
        _audit(db, "agent.revoked", user.id, org.id, request, "agent", agent.id)
        db.commit()
    return {"agent_id": agent.id, "status": agent.status}


@router.post("/organizations/{organization_id}/agents/{agent_id}/jobs", status_code=201)
def issue_agent_job(organization_id: str, agent_id: str, body: JobBody, request: Request,
                    context=Depends(require_role("owner", "admin", "analyst")), db: Session = Depends(get_db)):
    user, org, _ = context
    agent = db.scalar(select(Agent).where(Agent.id == agent_id, Agent.organization_id == org.id,
                                         Agent.status == "active"))
    if not agent:
        raise HTTPException(404, "Agent not found")
    try:
        if body.capability not in ENABLED_CAPABILITIES:
            raise ValueError("Capability is not enabled in the current agent build")
        validate_capability_payload(body.capability, body.payload)
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, str(exc)) from exc
    issued = int(time.time())
    job_id = str(uuid.uuid4())
    unsigned = {"job_id": job_id, "agent_id": agent.id, "organization_id": org.id,
                "capability": body.capability, "payload": body.payload,
                "issued_at": issued, "expires_at": issued + body.expires_in_seconds,
                "nonce": secrets.token_urlsafe(24)}
    envelope = sign_job(unsigned)
    row = AgentJob(id=job_id, organization_id=org.id, agent_id=agent.id,
                   created_by=user.id, capability=body.capability,
                   expires_at=datetime.fromtimestamp(unsigned["expires_at"], timezone.utc),
                   signed_envelope=json.dumps(envelope, sort_keys=True, separators=(",", ":")))
    db.add(row)
    _audit(db, "agent.job_issued", user.id, org.id, request, "agent_job", job_id)
    db.commit()
    return {"job": envelope, "status": row.status,
            "verification_key": "/api/agents/signing-key"}


class AgentRequestAuth(BaseModel):
    nonce: str = Field(min_length=32, max_length=96)
    timestamp: int
    signature: str = Field(min_length=80, max_length=128)


class AgentJobResult(BaseModel):
    job_id: str = Field(min_length=36, max_length=36)
    status: str = Field(pattern=r"^(succeeded|failed)$")
    output: dict[str, Any] = Field(default_factory=dict)
    nonce: str = Field(min_length=32, max_length=96)
    timestamp: int
    signature: str = Field(min_length=80, max_length=128)


def _verify_agent_request(agent: Agent, body: AgentRequestAuth, db: Session) -> None:
    if abs(int(time.time()) - body.timestamp) > 60:
        raise HTTPException(401, "Agent request timestamp is outside the permitted window")
    signed = {"agent_id": agent.id, "nonce": body.nonce, "timestamp": body.timestamp}
    if not verify_agent_payload(agent.public_key, signed, body.signature):
        raise HTTPException(401, "Invalid agent request signature")
    db.add(AgentRequestNonce(id=str(uuid.uuid4()), agent_id=agent.id, nonce=body.nonce))
    try:
        db.flush()
    except Exception as exc:
        db.rollback()
        from sqlalchemy.exc import IntegrityError
        if isinstance(exc, IntegrityError):
            raise HTTPException(409, "Replayed agent request") from None
        raise


@router.post("/agents/{agent_id}/jobs/next")
def claim_next_job(agent_id: str, body: AgentRequestAuth, db: Session = Depends(get_db)):
    agent = db.get(Agent, agent_id)
    if not agent or agent.status != "active":
        raise HTTPException(404, "Agent not found")
    _verify_agent_request(agent, body, db)
    now = datetime.now(timezone.utc)
    # Expired unclaimed jobs are terminal. A claim is serialized by conditional UPDATE.
    db.execute(update(AgentJob).where(AgentJob.agent_id == agent.id, AgentJob.status == "issued",
                                      AgentJob.expires_at.is_not(None), AgentJob.expires_at <= now)
               .values(status="expired"))
    candidates = db.scalars(select(AgentJob).where(AgentJob.agent_id == agent.id, AgentJob.status == "issued").order_by(AgentJob.created_at).limit(10)).all()
    for job in candidates:
        try:
            envelope = json.loads(job.signed_envelope)
            if int(envelope.get("expires_at", 0)) <= int(time.time()):
                job.status = "expired"
                continue
        except Exception:
            job.status = "failed"
            continue
        changed = db.execute(update(AgentJob).where(AgentJob.id == job.id, AgentJob.status == "issued").values(status="claimed", claimed_at=now))
        if getattr(changed, "rowcount", 0) == 1:
            db.commit()
            agent.last_seen_at = now
            return {"job": envelope, "status": "claimed"}
    db.commit()
    return {"job": None, "status": "idle"}


@router.post("/agents/{agent_id}/jobs/result")
def submit_job_result(agent_id: str, body: AgentJobResult, db: Session = Depends(get_db)):
    agent = db.get(Agent, agent_id)
    if not agent or agent.status != "active":
        raise HTTPException(404, "Agent not found")
    if abs(int(time.time()) - body.timestamp) > 60:
        raise HTTPException(401, "Result timestamp is outside the permitted window")
    if len(canonical_json(body.output)) > 65536:
        raise HTTPException(413, "Result payload exceeds 64 KiB")
    signed = {"agent_id": agent.id, "job_id": body.job_id, "status": body.status,
              "output": body.output, "nonce": body.nonce, "timestamp": body.timestamp}
    if not verify_agent_payload(agent.public_key, signed, body.signature):
        raise HTTPException(401, "Invalid result signature")
    db.add(AgentRequestNonce(id=str(uuid.uuid4()), agent_id=agent.id, nonce=body.nonce))
    job = db.scalar(select(AgentJob).where(AgentJob.id == body.job_id, AgentJob.agent_id == agent.id))
    if not job or job.status != "claimed":
        db.rollback()
        raise HTTPException(409, "Job is unknown or not in claimed state") from None
    if job.expires_at is not None and _aware(job.expires_at) + timedelta(seconds=RESULT_GRACE_SECONDS) < datetime.now(timezone.utc):
        job.status = "expired"
        db.commit()
        raise HTTPException(409, "Job expired before a result was submitted")
    job.status = body.status
    job.completed_at = datetime.now(timezone.utc)
    job.result_json = json.dumps(body.output, sort_keys=True, separators=(",", ":"))
    job.result_signature = body.signature
    agent.last_seen_at = datetime.now(timezone.utc)
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        from sqlalchemy.exc import IntegrityError
        if isinstance(exc, IntegrityError):
            raise HTTPException(409, "Replayed result request") from None
        raise
    return {"job_id": job.id, "status": job.status}
