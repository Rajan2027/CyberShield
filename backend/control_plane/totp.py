"""Time-based one-time passwords (RFC 6238) as a second sign-in factor, with one-time recovery codes.

Secrets are stored encrypted with a key derived from the server's auth secret. A code can be used once
(its time step is remembered) and a wrong code counts as a failed sign-in for throttling.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, DateTime, Integer, String, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from backend.control_plane import identity as ident
from backend.control_plane.identity import Base, User, current_user, get_db

STEP = 30
DIGITS = 6
WINDOW = 1  # accept one step either side for clock drift
RECOVERY_CODES = 8


class UserTotp(Base):
    __tablename__ = "cs_user_totp"
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    secret_enc: Mapped[str] = mapped_column(String(300))
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    last_step: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class RecoveryCode(Base):
    __tablename__ = "cs_user_recovery"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))


def _fernet() -> Fernet:
    key = hashlib.sha256(b"cybershield-totp-v1|" + ident.SECRET.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def code_at(secret: bytes, step: int, digits: int = DIGITS) -> str:
    mac = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()  # noqa: S324 - RFC 6238 specifies HMAC-SHA1
    offset = mac[-1] & 0x0F
    number = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(number).zfill(digits)


def match_step(secret: bytes, code: str, now: float | None = None, after: int = 0) -> int | None:
    """Return the matching time step (greater than `after`) or None. Constant-time comparison."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == DIGITS):
        return None
    current = int((now if now is not None else time.time()) // STEP)
    found = None
    for step in range(current - WINDOW, current + WINDOW + 1):
        if hmac.compare_digest(code_at(secret, step), code) and step > after:
            found = step
    return found


def _normalize_recovery(code: str) -> str:
    return (code or "").strip().lower().replace("-", "").replace(" ", "")


def _recovery_hash(code: str) -> str:
    return hashlib.sha256(("cybershield-recovery|" + _normalize_recovery(code)).encode()).hexdigest()


def is_enabled(db: Session, user_id: str) -> bool:
    row = db.get(UserTotp, user_id)
    return bool(row and row.enabled)


def _secret_of(row: UserTotp) -> bytes:
    try:
        return base64.b32decode(_fernet().decrypt(row.secret_enc.encode()))
    except (InvalidToken, ValueError) as exc:
        raise HTTPException(500, "Two-factor secret cannot be read; ask an owner to reset it") from exc


def check_login(db: Session, user: User, otp: str | None) -> str:
    """'ok' when no second factor is needed or the code is good, 'required' when none was supplied, 'invalid' otherwise."""
    row = db.get(UserTotp, user.id)
    if not row or not row.enabled:
        return "ok"
    if not otp or not otp.strip():
        return "required"
    step = match_step(_secret_of(row), otp, after=row.last_step)
    if step is not None:
        row.last_step = step
        return "ok"
    candidate = _recovery_hash(otp)
    if len(_normalize_recovery(otp)) == 10:
        for rec in db.scalars(select(RecoveryCode).where(RecoveryCode.user_id == user.id)):
            if hmac.compare_digest(rec.code_hash, candidate):
                db.delete(rec)
                return "ok"
    return "invalid"


router = APIRouter(prefix="/api/auth/2fa", tags=["two-factor"])


class CodeBody(BaseModel):
    code: str = Field(min_length=1, max_length=32)


class DisableBody(CodeBody):
    password: str = Field(min_length=1, max_length=256)


@router.get("/status")
def status(user: User = Depends(current_user), db: Session = Depends(get_db)):
    count = len(db.scalars(select(RecoveryCode.id).where(RecoveryCode.user_id == user.id)).all())
    return {"enabled": is_enabled(db, user.id), "recovery_codes_left": count}


def _qr_rows(uri: str) -> list[str] | None:
    """The QR code as rows of 0 and 1 characters; the page draws it on a canvas. None if the optional segno package is missing."""
    try:
        import segno
    except ImportError:
        return None
    return ["".join("1" if cell else "0" for cell in row) for row in segno.make(uri, error="m", micro=False).matrix]


@router.post("/setup")
def setup(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if is_enabled(db, user.id):
        raise HTTPException(409, "Two-factor sign-in is already on. Turn it off first to set it up again.")
    raw = secrets.token_bytes(20)
    encoded = base64.b32encode(raw).decode()
    row = db.get(UserTotp, user.id)
    token = _fernet().encrypt(encoded.encode()).decode()
    if row:
        row.secret_enc, row.last_step = token, 0
    else:
        db.add(UserTotp(user_id=user.id, secret_enc=token, enabled=False))
    db.commit()
    label = quote(f"CyberShield:{user.email}")
    uri = f"otpauth://totp/{label}?secret={encoded}&issuer=CyberShield&digits={DIGITS}&period={STEP}"
    return {"secret": encoded, "otpauth_uri": uri, "qr_matrix": _qr_rows(uri),
            "note": "Add this to an authenticator app (enter the secret manually), then confirm with a code."}


@router.post("/enable")
def enable(body: CodeBody, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.get(UserTotp, user.id)
    if not row or row.enabled:
        raise HTTPException(409, "Start the setup first")
    step = match_step(_secret_of(row), body.code, after=0)
    if step is None:
        raise HTTPException(400, "That code is not right. Check the time on your phone and try the next code.")
    row.enabled, row.last_step = True, step
    for old in db.scalars(select(RecoveryCode).where(RecoveryCode.user_id == user.id)):
        db.delete(old)
    codes = []
    for _ in range(RECOVERY_CODES):
        raw = secrets.token_hex(5)
        codes.append(f"{raw[:5]}-{raw[5:]}")
        db.add(RecoveryCode(user_id=user.id, code_hash=_recovery_hash(raw)))
    first_org = db.scalar(select(ident.Membership.organization_id).where(ident.Membership.user_id == user.id).limit(1))
    ident._audit(db, "identity.2fa_enabled", user.id, first_org, request, "user", user.id)
    db.commit()
    return {"enabled": True, "recovery_codes": codes,
            "note": "Save these recovery codes now. Each works once if you lose your phone. They are not shown again."}


@router.post("/disable")
def disable(body: DisableBody, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.get(UserTotp, user.id)
    if not row or not row.enabled:
        raise HTTPException(409, "Two-factor sign-in is not on")
    if not ident.verify_password(body.password, user.password_hash) or check_login(db, user, body.code) != "ok":
        ident._audit(db, "identity.2fa_disable_failed", user.id, None, request, "user", user.id)
        db.commit()
        raise HTTPException(403, "Password or code is incorrect")
    db.delete(row)
    for rec in db.scalars(select(RecoveryCode).where(RecoveryCode.user_id == user.id)):
        db.delete(rec)
    first_org = db.scalar(select(ident.Membership.organization_id).where(ident.Membership.user_id == user.id).limit(1))
    ident._audit(db, "identity.2fa_disabled", user.id, first_org, request, "user", user.id)
    db.commit()
    return {"enabled": False}
