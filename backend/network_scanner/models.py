"""Tables for the network scanner. Every row carries the organization that owns it."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from backend.control_plane.identity import Base

SCAN_STATUSES = ("queued", "running", "completed", "failed", "cancelled")
PORT_STATES = ("open", "closed", "filtered", "unknown", "unreachable")

# A scan may only move forward along these edges. Finished scans never change again.
TRANSITIONS = {
    "queued": {"running", "cancelled", "failed"},
    "running": {"completed", "failed", "cancelled"},
    "completed": set(), "failed": set(), "cancelled": set(),
}


def new_id() -> str:
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def transition(scan: "NetworkScan", new_status: str) -> None:
    if new_status not in TRANSITIONS.get(scan.status, set()):
        raise ValueError(f"A scan cannot change from {scan.status} to {new_status}.")
    scan.status = new_status


def ip_sort_key(ip: str) -> str:
    """A fixed-width number as text, so addresses sort in numeric order in any database."""
    import ipaddress
    return str(int(ipaddress.ip_address(ip))).zfill(39)


class NetworkScan(Base):
    __tablename__ = "cs_ns_scans"
    __table_args__ = (CheckConstraint("status IN ('queued','running','completed','failed','cancelled')", name="ck_ns_scan_status"),
                      Index("ix_ns_scan_org_created", "organization_id", "created_at"))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    created_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    name: Mapped[str] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(12), default="queued")
    phase: Mapped[str] = mapped_column(String(20), default="queued")
    ports_spec: Mapped[str] = mapped_column(String(400), default="top")
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    authorization: Mapped[dict] = mapped_column(JSON, default=dict)
    addresses_total: Mapped[int] = mapped_column(Integer, default=0)
    hosts_up: Mapped[int] = mapped_column(Integer, default=0)
    units_total: Mapped[int] = mapped_column(Integer, default=0)
    units_done: Mapped[int] = mapped_column(Integer, default=0)
    ports_checked: Mapped[int] = mapped_column(Integer, default=0)
    open_ports: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)


class NetworkScanTarget(Base):
    __tablename__ = "cs_ns_targets"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("cs_ns_scans.id", ondelete="CASCADE"), index=True)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    raw: Mapped[str] = mapped_column(String(253))
    kind: Mapped[str] = mapped_column(String(8))
    normalized: Mapped[str] = mapped_column(String(253))
    addresses: Mapped[list] = mapped_column(JSON, default=list)
    host_count: Mapped[int] = mapped_column(Integer, default=0)


class DiscoveredHost(Base):
    __tablename__ = "cs_ns_hosts"
    __table_args__ = (UniqueConstraint("scan_id", "ip", name="uq_ns_host_scan_ip"),
                      Index("ix_ns_host_org_ip", "organization_id", "ip"))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("cs_ns_scans.id", ondelete="CASCADE"), index=True)
    organization_id: Mapped[str] = mapped_column(String(36))
    ip: Mapped[str] = mapped_column(String(45))
    ip_sort: Mapped[str] = mapped_column(String(40))
    hostname: Mapped[str | None] = mapped_column(String(253), nullable=True)
    mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    status: Mapped[str] = mapped_column(String(10), default="unknown")
    discovery_method: Mapped[str] = mapped_column(String(40), default="none")
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    open_count: Mapped[int] = mapped_column(Integer, default=0)
    closed_count: Mapped[int] = mapped_column(Integer, default=0)
    filtered_count: Mapped[int] = mapped_column(Integer, default=0)
    unknown_count: Mapped[int] = mapped_column(Integer, default=0)
    unreachable_count: Mapped[int] = mapped_column(Integer, default=0)


class PortObservation(Base):
    __tablename__ = "cs_ns_ports"
    __table_args__ = (CheckConstraint("state IN ('open','closed','filtered','unknown','unreachable')", name="ck_ns_port_state"),
                      Index("ix_ns_port_scan_state", "scan_id", "state"))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("cs_ns_scans.id", ondelete="CASCADE"), index=True)
    host_id: Mapped[str] = mapped_column(ForeignKey("cs_ns_hosts.id", ondelete="CASCADE"), index=True)
    organization_id: Mapped[str] = mapped_column(String(36))
    ip: Mapped[str] = mapped_column(String(45))
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(4), default="tcp")
    state: Mapped[str] = mapped_column(String(12))
    service: Mapped[str | None] = mapped_column(String(40), nullable=True)
    service_confidence: Mapped[str] = mapped_column(String(8), default="none")
    identification_method: Mapped[str] = mapped_column(String(16), default="none")
    banner: Mapped[str | None] = mapped_column(String(200), nullable=True)
    error_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rtt_ms: Mapped[float | None] = mapped_column(nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScanAuditLog(Base):
    """Who did what. It has no foreign key to the scan, so the record outlives a deleted scan."""
    __tablename__ = "cs_ns_audit"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    scan_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(40))
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
