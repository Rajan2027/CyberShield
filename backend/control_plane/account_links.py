"""Invitations and password reset by one-time link.

A link carries a random 256-bit token. Only its SHA-256 is stored, it works once, and it expires (invitations after
72 hours, resets after one hour). The token is placed after '#' in the link, so it is not sent to the server until
the page posts it, and it stays out of access logs. Email is optional: without SMTP settings the person who issues
a link receives it on screen and passes it on themselves. Resetting a password never switches off two-factor sign-in.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import DateTime, String, delete, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from backend import mailer
from backend.control_plane import identity as ident
from backend.control_plane.identity import Base, Membership, User, get_db, require_role

INVITE_HOURS = 72
RESET_MINUTES = 60
_INVALID = "This link is invalid or has expired. Ask for a new one."
_EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")


class LinkToken(Base):
    __tablename__ = "cs_link_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    purpose: Mapped[str] = mapped_column(String(10))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(320), index=True)
    organization_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    role: Mapped[str | None] = mapped_column(String(20), nullable=True)
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _issue(db: Session, purpose: str, email: str, ttl: timedelta, *, org: str | None = None, role: str | None = None,
           user_id: str | None = None, created_by: str | None = None) -> str:
    """Create a token and return the raw value (shown once). Older unused tokens for the same purpose and person die."""
    stale = select(LinkToken).where(LinkToken.purpose == purpose, LinkToken.email == email, LinkToken.used_at.is_(None))
    if purpose == "invite":
        stale = stale.where(LinkToken.organization_id == org)
    for row in db.scalars(stale):
        row.used_at = _now()
    raw = secrets.token_urlsafe(32)
    db.add(LinkToken(purpose=purpose, token_hash=_hash(raw), email=email, organization_id=org, role=role,
                     user_id=user_id, created_by=created_by, expires_at=_now() + ttl))
    return raw


def _redeem(db: Session, request: Request, raw: str, purpose: str) -> LinkToken:
    """Find a live token or fail the same way for every bad case. Repeated failures from one address are throttled."""
    keys = ident._throttle_keys("link:" + purpose, request)[1:]  # per-address only
    if ident._throttle_blocked(db, keys):
        raise HTTPException(429, "Too many attempts. Try again later.")
    row = db.scalar(select(LinkToken).where(LinkToken.token_hash == _hash(raw or ""), LinkToken.purpose == purpose))
    if row is None or row.used_at is not None or ident._as_utc(row.expires_at) <= _now():
        ident._throttle_record_failure(db, keys)
        db.commit()
        raise HTTPException(400, _INVALID)
    return row


def _clean_email(value: str) -> str:
    value = value.strip().lower()
    if not _EMAIL.fullmatch(value):
        raise ValueError("A valid email address is required")
    return value


router = APIRouter(prefix="/api", tags=["account-links"])


# ---- invitations -----------------------------------------------------------------------------
class InviteBody(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    role: str = Field(default="viewer", pattern=r"^(admin|analyst|viewer)$")
    _norm = field_validator("email")(lambda cls, v: _clean_email(v))


@router.post("/organizations/{organization_id}/invitations", status_code=201)
def invite(organization_id: str, body: InviteBody, request: Request,
           context=Depends(require_role("owner", "admin")), db: Session = Depends(get_db)):
    actor, org, membership = context
    if body.role == "admin" and membership.role != "owner":
        raise HTTPException(403, "Only an owner can invite administrators")
    if db.scalar(select(User).where(User.email == body.email)):
        raise HTTPException(409, "An account with this email already exists")
    raw = _issue(db, "invite", body.email, timedelta(hours=INVITE_HOURS), org=org.id, role=body.role, created_by=actor.id)
    url = mailer.link("invite=" + raw)
    sent = mailer.send(body.email, f"You are invited to {org.name} on CyberShield",
                       f"{actor.display_name} invited you to {org.name} as {body.role}.\n\nSet your password here "
                       f"(the link works once and expires in {INVITE_HOURS} hours):\n{url}\n")
    ident._audit(db, "identity.invitation_created", actor.id, org.id, request, "invitation", body.email)
    db.commit()
    out = {"email": body.email, "role": body.role, "expires_in_hours": INVITE_HOURS, "emailed": sent}
    if not sent:
        out["link"] = url  # shown once; only the hash is kept
    return out


@router.get("/organizations/{organization_id}/invitations")
def list_invitations(organization_id: str, context=Depends(require_role("owner", "admin")), db: Session = Depends(get_db)):
    _actor, org, _m = context
    rows = db.scalars(select(LinkToken).where(LinkToken.purpose == "invite", LinkToken.organization_id == org.id,
                                              LinkToken.used_at.is_(None), LinkToken.expires_at > _now())
                      .order_by(LinkToken.created_at.desc()))
    return {"invitations": [{"id": r.id, "email": r.email, "role": r.role, "expires_at": r.expires_at.isoformat()} for r in rows]}


@router.delete("/organizations/{organization_id}/invitations/{invitation_id}")
def revoke_invitation(organization_id: str, invitation_id: str, request: Request,
                      context=Depends(require_role("owner", "admin")), db: Session = Depends(get_db)):
    actor, org, _m = context
    row = db.scalar(select(LinkToken).where(LinkToken.id == invitation_id, LinkToken.purpose == "invite",
                                            LinkToken.organization_id == org.id, LinkToken.used_at.is_(None)))
    if row is None:
        raise HTTPException(404, "Invitation not found")
    row.used_at = _now()
    ident._audit(db, "identity.invitation_revoked", actor.id, org.id, request, "invitation", row.email)
    db.commit()
    return {"status": "revoked"}


class AcceptBody(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    display_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=12, max_length=256)


@router.post("/auth/accept-invite", status_code=201)
def accept_invite(body: AcceptBody, request: Request, db: Session = Depends(get_db)):
    row = _redeem(db, request, body.token, "invite")
    if db.scalar(select(User).where(User.email == row.email)):
        row.used_at = _now()
        db.commit()
        raise HTTPException(409, "An account with this email already exists. Sign in instead.")
    user = User(email=row.email, password_hash=ident.hash_password(body.password), display_name=body.display_name.strip())
    db.add(user)
    db.flush()
    db.add(Membership(user_id=user.id, organization_id=row.organization_id, role=row.role or "viewer"))
    row.used_at = _now()
    ident._audit(db, "identity.invitation_accepted", user.id, row.organization_id, request, "user", user.id)
    db.commit()
    return {"status": "accepted", "email": user.email}


# ---- password reset --------------------------------------------------------------------------
class ForgotBody(BaseModel):
    email: str = Field(min_length=3, max_length=320)


@router.post("/auth/forgot-password", status_code=202)
def forgot_password(body: ForgotBody, request: Request, background: BackgroundTasks, db: Session = Depends(get_db)):
    """Always answers the same way, so it cannot be used to find out which emails have accounts."""
    email = body.email.strip().lower()
    keys = ident._throttle_keys("forgot:" + email, request)
    if ident._throttle_blocked(db, keys):
        raise HTTPException(429, "Too many requests. Try again later.")
    ident._throttle_record_failure(db, keys)  # every request counts, whether or not the account exists
    user = db.scalar(select(User).where(User.email == email))
    if user is not None and user.is_active and mailer.configured():
        raw = _issue(db, "reset", user.email, timedelta(minutes=RESET_MINUTES), user_id=user.id)
        # Sent after the response, so a slow mail server does not make real accounts answer more slowly than unknown ones.
        background.add_task(mailer.send, user.email, "Reset your CyberShield password",
                            f"Someone asked to reset the password for this account. If it was you, open this link "
                            f"(it works once and expires in {RESET_MINUTES} minutes):\n{mailer.link('reset=' + raw)}\n\n"
                            "If it was not you, ignore this email; your password has not changed.\n")
        ident._audit(db, "identity.password_reset_requested", user.id, None, request, "user", user.id)
    db.commit()
    return {"status": "If that account exists and email is set up on this server, a reset link is on its way. "
                      "Otherwise ask an owner of your organization for a reset link."}


class ResetBody(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    new_password: str = Field(min_length=12, max_length=256)


@router.post("/auth/reset-password")
def reset_password(body: ResetBody, request: Request, db: Session = Depends(get_db)):
    row = _redeem(db, request, body.token, "reset")
    user = db.get(User, row.user_id) if row.user_id else None
    if user is None or not user.is_active:
        row.used_at = _now()
        db.commit()
        raise HTTPException(400, _INVALID)
    user.password_hash = ident.hash_password(body.new_password)
    row.used_at = _now()
    ident._revoke_sessions(db, user.id)
    first_org = db.scalar(select(Membership.organization_id).where(Membership.user_id == user.id)
                          .order_by(Membership.created_at).limit(1))
    ident._audit(db, "identity.password_reset_completed", user.id, first_org, request, "user", user.id)
    db.commit()
    return {"status": "password changed", "two_factor_still_required": True}


@router.post("/organizations/{organization_id}/members/{user_id}/reset-link")
def reset_link_for_member(organization_id: str, user_id: str, request: Request,
                          context=Depends(require_role("owner")), db: Session = Depends(get_db)):
    """An owner issues a one-hour reset link for a member, instead of choosing the member's password."""
    actor, org, _m = context
    target = ident._recoverable_member(db, org, actor, user_id)
    raw = _issue(db, "reset", target.email, timedelta(minutes=RESET_MINUTES), user_id=target.id, created_by=actor.id)
    url = mailer.link("reset=" + raw)
    sent = mailer.send(target.email, "Reset your CyberShield password",
                       f"An owner of {org.name} sent you a password reset link (works once, expires in "
                       f"{RESET_MINUTES} minutes):\n{url}\n")
    ident._audit(db, "identity.reset_link_issued", actor.id, org.id, request, "user", target.id)
    db.commit()
    out = {"user_id": target.id, "emailed": sent, "expires_in_minutes": RESET_MINUTES}
    if not sent:
        out["link"] = url
    return out


def purge_expired(db: Session) -> None:
    db.execute(delete(LinkToken).where(LinkToken.expires_at < _now() - timedelta(days=7)))
