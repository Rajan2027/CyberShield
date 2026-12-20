"""Tables for the steganography analyzer. Every row carries the organization that owns it."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, BigInteger, CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.control_plane.identity import Base

FILE_STATUSES = ("uploaded", "queued", "analyzing", "analyzed", "failed", "cancelled")
RISK_CLASSES = ("informational", "low", "medium", "high", "critical", "inconclusive")


def new_id() -> str:
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ForensicCase(Base):
    __tablename__ = "cs_fx_cases"
    __table_args__ = (Index("ix_fx_case_org_created", "organization_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    status: Mapped[str] = mapped_column(String(10), default="open")
    created_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CaseNote(Base):
    __tablename__ = "cs_fx_notes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    case_id: Mapped[str] = mapped_column(String(36), ForeignKey("cs_fx_cases.id", ondelete="CASCADE"), index=True)
    author_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    text: Mapped[str] = mapped_column(String(4000))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ForensicFile(Base):
    __tablename__ = "cs_fx_files"
    __table_args__ = (
        CheckConstraint("status IN ('uploaded','queued','analyzing','analyzed','failed','cancelled')", name="ck_fx_file_status"),
        Index("ix_fx_file_org_uploaded", "organization_id", "uploaded_at"),
        Index("ix_fx_file_org_sha", "organization_id", "sha256"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    case_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("cs_fx_cases.id", ondelete="SET NULL"), nullable=True, index=True)
    uploaded_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    original_name: Mapped[str] = mapped_column(String(255))
    size: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64))
    detected_type: Mapped[str] = mapped_column(String(16))
    category: Mapped[str] = mapped_column(String(8))
    mime: Mapped[str] = mapped_column(String(60))
    supported: Mapped[bool] = mapped_column(default=True)
    status: Mapped[str] = mapped_column(String(10), default="uploaded")
    error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    storage_key: Mapped[str] = mapped_column(String(120))
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    analyzed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    engine_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    analysis: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    risk_class: Mapped[str | None] = mapped_column(String(14), nullable=True)
    risk_score: Mapped[float | None] = mapped_column(nullable=True)
    risk_explanation: Mapped[str | None] = mapped_column(String(1000), nullable=True)


class ForensicFinding(Base):
    __tablename__ = "cs_fx_findings"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    file_id: Mapped[str] = mapped_column(String(36), ForeignKey("cs_fx_files.id", ondelete="CASCADE"), index=True)
    code: Mapped[str] = mapped_column(String(60))
    category: Mapped[str] = mapped_column(String(24))
    name: Mapped[str] = mapped_column(String(160))
    severity: Mapped[str] = mapped_column(String(8))
    confidence: Mapped[str] = mapped_column(String(8))
    method: Mapped[str] = mapped_column(String(80))
    offset: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    length: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    explanation: Mapped[str] = mapped_column(Text)
    limitations: Mapped[str] = mapped_column(Text)
    recommendation: Mapped[str] = mapped_column(Text)
    position: Mapped[int] = mapped_column(Integer, default=0)


class EmbeddedItem(Base):
    __tablename__ = "cs_fx_embedded"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    file_id: Mapped[str] = mapped_column(String(36), ForeignKey("cs_fx_files.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(10))
    offset: Mapped[int] = mapped_column(BigInteger)
    size: Mapped[int] = mapped_column(BigInteger)
    size_known: Mapped[bool] = mapped_column(default=False)
    sha256: Mapped[str] = mapped_column(String(64))
    confidence: Mapped[str] = mapped_column(String(8))
    location: Mapped[str] = mapped_column(String(160))
    validation: Mapped[str] = mapped_column(String(400))
    extraction_status: Mapped[str] = mapped_column(String(14), default="not_extracted")


class ForensicAudit(Base):
    __tablename__ = "cs_fx_audit"
    __table_args__ = (Index("ix_fx_audit_org_created", "organization_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    file_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(40))
    detail: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
