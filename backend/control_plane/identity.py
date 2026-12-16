"""Identity and tenant primitives for the CyberShield control plane.

Security notes:
- Bootstrap is one-time and disabled after the first user exists.
- There is no public self-registration endpoint.
- Bearer tokens are short-lived and backed by revocable server-side sessions.
- Passwords use PBKDF2-HMAC-SHA256 with per-password random salts.
- Every organization operation checks an explicit membership.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Generator

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, field_validator
from dotenv import load_dotenv
from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, String, UniqueConstraint, create_engine, delete, event, select, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "cs_users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    display_name: Mapped[str] = mapped_column(String(120))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Organization(Base):
    __tablename__ = "cs_organizations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(160), index=True)
    slug: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Membership(Base):
    __tablename__ = "cs_memberships"
    __table_args__ = (UniqueConstraint("user_id", "organization_id", name="uq_cs_membership_user_org"),
                      CheckConstraint("role IN ('owner','admin','analyst','viewer')", name="ck_cs_membership_role"))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("cs_users.id", ondelete="CASCADE"), index=True)
    organization_id: Mapped[str] = mapped_column(ForeignKey("cs_organizations.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(20), default="viewer", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class SetupState(Base):
    __tablename__ = "cs_setup_state"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class AuthSession(Base):
    __tablename__ = "cs_auth_sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("cs_users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class AuditEvent(Base):
    __tablename__ = "cs_audit_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    actor_user_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    action: Mapped[str] = mapped_column(String(100), index=True)
    resource_type: Mapped[str] = mapped_column(String(80))
    resource_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


load_dotenv()
ENVIRONMENT = os.getenv("CYBERSHIELD_ENV", "development").strip().lower()
# Fail closed: only an explicit, known development value relaxes production controls.
# A typo such as "Prod " or "productoin" is treated as production, never as development.
_DEV_ENVIRONMENTS = {"development", "dev", "local", "test", "testing"}


def is_production() -> bool:
    """Evaluated at call time (tests and operators may change ENVIRONMENT)."""
    live = os.getenv("CYBERSHIELD_ENV", "development")
    # Either source saying "not an explicit dev value" means production (fail closed).
    return any(v.strip().lower() not in _DEV_ENVIRONMENTS for v in (ENVIRONMENT, live))


IS_PRODUCTION = is_production()
_DEV_SECRET = "development-only-change-this-secret-before-deployment"
SECRET = os.getenv("CYBERSHIELD_AUTH_SECRET", _DEV_SECRET)
if IS_PRODUCTION and (SECRET == _DEV_SECRET or len(SECRET) < 32):
    raise RuntimeError("CYBERSHIELD_AUTH_SECRET must be a random secret of at least 32 characters in production")

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def resolve_database_url(url: str) -> str:
    """Anchor a relative SQLite path at the project root so the CLI, uvicorn and Alembic all use
    the same file regardless of the current working directory (audit DB-03)."""
    if url.startswith("sqlite:///") and not url.startswith("sqlite:////"):
        raw = url.removeprefix("sqlite:///")
        if raw and raw != ":memory:" and not raw.startswith("file:"):
            return "sqlite:///" + (PROJECT_ROOT / raw).resolve().as_posix()
    return url


DATABASE_URL = resolve_database_url(os.getenv("CYBERSHIELD_DATABASE_URL", "sqlite:///./data/cybershield.db"))
if DATABASE_URL.startswith("sqlite:"):
    db_path = DATABASE_URL.removeprefix("sqlite:///")
    if db_path and db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False, "timeout": 5}, pool_pre_ping=True)

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _record):  # audit DB-02
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=5000")
        if db_path and db_path != ":memory:":
            cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()
else:
    engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_recycle=300)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
def ensure_dev_schema() -> None:
    """Create tables for local development. Must run after every model module is imported (main.py does
    this), otherwise tables declared later, such as agents and login failures, would silently be missing."""
    if not IS_PRODUCTION and os.getenv("CYBERSHIELD_AUTO_CREATE_SCHEMA", "1") == "1":
        Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


PBKDF2_ITERATIONS = 600_000
TOKEN_TTL_SECONDS = 15 * 60
ISSUER = "cybershield-control-plane"
AUDIENCE = "cybershield-api"
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def hash_password(password: str) -> str:
    if len(password) < 12 or len(password) > 256:
        raise ValueError("Password must contain 12 to 256 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, rounds, salt, expected = encoded.split("$", 3)
        if scheme != "pbkdf2_sha256" or int(rounds) < 100_000 or int(rounds) > 2_000_000:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), _unb64(salt), int(rounds))
        return hmac.compare_digest(actual, _unb64(expected))
    except (ValueError, TypeError):
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_token(user_id: str, session_id: str, now: int | None = None) -> tuple[str, int]:
    issued = int(time.time() if now is None else now)
    expires = issued + TOKEN_TTL_SECONDS
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64(json.dumps({"iss": ISSUER, "aud": AUDIENCE, "sub": user_id, "jti": session_id,
                              "iat": issued, "exp": expires}, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}"
    signature = _b64(hmac.new(SECRET.encode(), signing_input.encode(), hashlib.sha256).digest())
    return f"{signing_input}.{signature}", expires


def decode_token(token: str) -> dict:
    try:
        head, body, signature = token.split(".")
        expected = _b64(hmac.new(SECRET.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            raise ValueError
        header, claims = json.loads(_unb64(head)), json.loads(_unb64(body))
        now = int(time.time())
        if header != {"alg": "HS256", "typ": "JWT"}:
            raise ValueError
        if claims.get("iss") != ISSUER or claims.get("aud") != AUDIENCE:
            raise ValueError
        if not isinstance(claims.get("exp"), int) or claims["exp"] <= now:
            raise ValueError
        if not isinstance(claims.get("iat"), int) or claims["iat"] > now + 60:
            raise ValueError
        if not all(isinstance(claims.get(k), str) and claims[k] for k in ("sub", "jti")):
            raise ValueError
        return claims
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired access token",
                            headers={"WWW-Authenticate": "Bearer"}) from None


class BootstrapBody(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=12, max_length=256)
    display_name: str = Field(min_length=1, max_length=120)
    organization_name: str = Field(min_length=2, max_length=160)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        value = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("A valid email address is required")
        return value


class LoginBody(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=1, max_length=256)
    otp: str | None = Field(default=None, max_length=32)


class OrganizationBody(BaseModel):
    name: str = Field(min_length=2, max_length=160)


bearer = HTTPBearer(auto_error=False)
router = APIRouter(prefix="/api", tags=["identity-and-organizations"])


def _audit(db: Session, action: str, actor: str | None, org: str | None, request: Request,
           resource_type: str, resource_id: str | None = None) -> None:
    # Never trust X-Forwarded-For here; proxy trust must be explicitly configured later.
    ip = request.client.host if request.client else None
    db.add(AuditEvent(organization_id=org, actor_user_id=actor, action=action,
                      resource_type=resource_type, resource_id=resource_id, source_ip=ip))
    from backend.control_plane import audit_chain  # lazy: audit_chain imports this module
    audit_chain.append(db, action=action, actor=actor, org=org, resource_type=resource_type,
                       resource_id=resource_id, ip=ip)


# --- login throttling (audit SEC-03) -------------------------------------------------------
LOGIN_MAX_FAILURES = int(os.getenv("CYBERSHIELD_LOGIN_MAX_FAILURES", "5"))
LOGIN_WINDOW_SECONDS = int(os.getenv("CYBERSHIELD_LOGIN_WINDOW_SECONDS", "900"))


class LoginFailure(Base):
    """One failed sign-in. Stored in the database so the throttle survives restarts and is shared
    by every worker. The key is a SHA-256 of "email:<address>" or "ip:<address>", never plaintext."""
    __tablename__ = "cs_login_failures"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    key_hash: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


def _throttle_keys(email: str, request: Request) -> list[str]:
    ip = request.client.host if request.client else "unknown"
    return [hashlib.sha256(f"email:{email}".encode()).hexdigest(), hashlib.sha256(f"ip:{ip}".encode()).hexdigest()]


def _throttle_blocked(db: Session, keys: list[str]) -> bool:
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=LOGIN_WINDOW_SECONDS)
    for key in keys:
        count = db.scalar(select(func.count()).select_from(LoginFailure)
                          .where(LoginFailure.key_hash == key, LoginFailure.created_at > cutoff))
        if (count or 0) >= LOGIN_MAX_FAILURES:
            return True
    return False


def _throttle_record_failure(db: Session, keys: list[str]) -> None:
    for key in keys:
        db.add(LoginFailure(key_hash=key))


def _throttle_reset(db: Session, keys: list[str]) -> None:
    db.execute(delete(LoginFailure).where(LoginFailure.key_hash == keys[0]))  # per-account counter only
    # opportunistic cleanup keeps the table bounded
    db.execute(delete(LoginFailure).where(LoginFailure.created_at < datetime.now(timezone.utc) - timedelta(seconds=LOGIN_WINDOW_SECONDS * 4)))


def _as_utc(value: datetime) -> datetime:
    """SQLite returns naive datetimes even for timezone-aware columns; they were stored as UTC.

    Interpreting a naive value as local time (what datetime.timestamp() does) skews session
    expiry by the host's UTC offset, so naive values are pinned to UTC explicitly.
    """
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
                  db: Session = Depends(get_db)) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
    claims = decode_token(credentials.credentials)
    session = db.get(AuthSession, claims["jti"])
    user = db.get(User, claims["sub"])
    if (not session or not hmac.compare_digest(session.token_hash, _token_hash(credentials.credentials))
            or session.revoked_at is not None or _as_utc(session.expires_at).timestamp() <= time.time()):
        raise HTTPException(401, "Session is revoked or expired", headers={"WWW-Authenticate": "Bearer"})
    if not user or not user.is_active or session.user_id != user.id:
        raise HTTPException(401, "User is inactive or unavailable")
    return user


def actor_from_request(request: Request) -> tuple[str | None, str | None]:
    """Best-effort (user id, organization id) from a bearer token, for logging only. Never grants access."""
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        return None, None
    token = header.split(" ", 1)[1].strip()
    try:
        claims = decode_token(token)
        with SessionLocal() as db:
            session = db.get(AuthSession, claims["jti"])
            if (not session or session.revoked_at is not None or session.user_id != claims["sub"]
                    or _as_utc(session.expires_at).timestamp() <= time.time()
                    or not hmac.compare_digest(session.token_hash, _token_hash(token))):
                return None, None
            org = request.headers.get("x-organization-id", "")
            member = db.scalar(select(Membership).where(Membership.user_id == claims["sub"],
                                                        Membership.organization_id == org)) if org else None
            return claims["sub"], (org if member else None)
    except Exception:  # noqa: BLE001 - logging must never break a request
        return None, None


def active_membership(user: User, organization_id: str, db: Session) -> Membership:
    membership = db.scalar(select(Membership).where(Membership.user_id == user.id,
                                                    Membership.organization_id == organization_id))
    if not membership:
        # Same response for nonexistent and unauthorized tenant IDs avoids enumeration.
        raise HTTPException(404, "Organization not found")
    return membership


def require_role(*allowed: str):
    def dependency(organization_id: str, user: User = Depends(current_user),
                   db: Session = Depends(get_db)) -> tuple[User, Organization, Membership]:
        membership = active_membership(user, organization_id, db)
        org = db.get(Organization, organization_id)
        if not org:
            raise HTTPException(404, "Organization not found")
        if membership.role not in allowed:
            raise HTTPException(403, "Insufficient organization permissions")
        return user, org, membership
    return dependency


def production_tenant_guard(request: Request):
    """Fail-closed tenant gate for legacy tool endpoints in production deployments.

    Identity/organization routes enforce their own finer-grained dependencies. Local
    development remains loopback-oriented and does not force login on the desktop UI.
    """
    if not is_production():
        return None
    from fastapi.responses import JSONResponse
    path = request.url.path
    public_paths = {"/api/health", "/api/dashboard", "/health", "/docs", "/openapi.json"}
    identity_prefixes = ("/api/setup/", "/api/auth/", "/api/organizations/")
    if (path in public_paths or path == "/api/organizations" or path.startswith(identity_prefixes)
            or path in {"/api/agents/enroll", "/api/agents/signing-key"}
            or (path.startswith("/api/agents/") and path.endswith(("/heartbeat", "/jobs/next", "/jobs/result")))):
        # Agent enrollment and heartbeat use one-time enrollment tokens and Ed25519
        # signatures respectively; they do not use interactive user bearer tokens.
        return None
    if not path.startswith("/api/"):
        return None
    authorization = request.headers.get("authorization", "")
    if not authorization.lower().startswith("bearer "):
        return JSONResponse({"detail": "Authentication required"}, status_code=401,
                            headers={"WWW-Authenticate": "Bearer"})
    organization_id = request.headers.get("x-organization-id", "")
    if not organization_id:
        return JSONResponse({"detail": "X-Organization-ID is required"}, status_code=400)
    try:
        claims = decode_token(authorization.split(" ", 1)[1].strip())
        with SessionLocal() as db:
            session = db.get(AuthSession, claims["jti"])
            user = db.get(User, claims["sub"])
            membership = db.scalar(select(Membership).where(
                Membership.user_id == claims["sub"], Membership.organization_id == organization_id))
            valid = bool(session and user and user.is_active and session.user_id == user.id
                         and session.revoked_at is None and _as_utc(session.expires_at).timestamp() > time.time()
                         and hmac.compare_digest(session.token_hash, _token_hash(authorization.split(" ", 1)[1].strip())))
            if not valid:
                return JSONResponse({"detail": "Invalid or expired session"}, status_code=401,
                                    headers={"WWW-Authenticate": "Bearer"})
            if not membership:
                return JSONResponse({"detail": "Organization not found"}, status_code=404)
            # Checking a lesson answer or asking for a hint changes nothing but the learner's own progress, so students
            # (viewers) may do it; every other write still needs analyst or higher.
            student_ok = path.startswith("/api/lessons/") and path.endswith(("/check", "/hint"))
            if (request.method not in {"GET", "HEAD", "OPTIONS"} and membership.role not in {"owner", "admin", "analyst"}
                    and not student_ok):
                return JSONResponse({"detail": "Insufficient organization permissions"}, status_code=403)
    except HTTPException:
        return JSONResponse({"detail": "Invalid or expired access token"}, status_code=401,
                            headers={"WWW-Authenticate": "Bearer"})
    return None


def _mail_configured() -> bool:
    from backend import mailer
    return mailer.configured()


@router.get("/auth/config")
def auth_config(db: Session = Depends(get_db)):
    """Public. Tells the UI whether it must show a sign-in screen before any tool can run."""
    return {"auth_required": is_production(), "bootstrap_required": db.scalar(select(func.count(User.id))) == 0,
            "bootstrap_token_required": is_production(), "email_configured": _mail_configured()}


@router.get("/setup/status")
def setup_status(db: Session = Depends(get_db)):
    return {"bootstrap_required": db.scalar(select(func.count(User.id))) == 0}


@router.post("/setup/bootstrap", status_code=201)
def bootstrap(body: BootstrapBody, request: Request, db: Session = Depends(get_db)):
    if is_production():
        # In production the first-run endpoint is gated by an operator-provisioned secret so
        # that whoever reaches the port first cannot claim the owner account.
        expected = os.getenv("CYBERSHIELD_BOOTSTRAP_TOKEN", "")
        if len(expected) < 24:
            raise HTTPException(503, "Bootstrap is disabled: set CYBERSHIELD_BOOTSTRAP_TOKEN (24+ chars)")
        supplied = request.headers.get("x-bootstrap-token", "")
        if not hmac.compare_digest(supplied.encode(), expected.encode()):
            raise HTTPException(403, "Invalid bootstrap token")
    if db.get(SetupState, "bootstrap-completed") is not None or db.scalar(select(func.count(User.id))) != 0:
        raise HTTPException(409, "Initial setup has already been completed")
    if db.scalar(select(User).where(User.email == body.email)):
        raise HTTPException(409, "Account already exists")
    # The unique setup marker serializes concurrent first-run requests across workers.
    from sqlalchemy.exc import IntegrityError
    db.add(SetupState(key="bootstrap-completed"))
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Initial setup has already been completed") from None
    slug_base = re.sub(r"[^a-z0-9]+", "-", body.organization_name.lower()).strip("-")[:60] or "organization"
    slug = slug_base
    suffix = 1
    while db.scalar(select(Organization).where(Organization.slug == slug)):
        suffix += 1
        slug = f"{slug_base}-{suffix}"
    user = User(email=body.email, password_hash=hash_password(body.password), display_name=body.display_name.strip())
    org = Organization(name=body.organization_name.strip(), slug=slug)
    db.add_all([user, org]); db.flush()
    db.add(Membership(user_id=user.id, organization_id=org.id, role="owner"))
    session_id = str(uuid.uuid4())
    token, expires = issue_token(user.id, session_id)
    db.add(AuthSession(id=session_id, user_id=user.id, token_hash=_token_hash(token),
                       expires_at=datetime.fromtimestamp(expires, timezone.utc)))
    _audit(db, "identity.bootstrap_completed", user.id, org.id, request, "organization", org.id)
    db.commit()
    return {"access_token": token, "token_type": "bearer", "expires_in": TOKEN_TTL_SECONDS,
            "user": {"id": user.id, "email": user.email, "display_name": user.display_name},
            "organization": {"id": org.id, "name": org.name, "slug": org.slug, "role": "owner"}}


@router.post("/auth/login")
def login(body: LoginBody, request: Request, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    keys = _throttle_keys(email, request)
    if _throttle_blocked(db, keys):
        _audit(db, "identity.login_throttled", None, None, request, "user", None)
        db.commit()
        raise HTTPException(429, "Too many failed sign-in attempts. Try again later.",
                            headers={"Retry-After": str(LOGIN_WINDOW_SECONDS)})
    user = db.scalar(select(User).where(User.email == email))
    # Verify a dummy hash for unknown users to reduce account-enumeration timing differences.
    if user is None:
        dummy = "pbkdf2_sha256$600000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        verify_password(body.password, dummy)
        _throttle_record_failure(db, keys)
        _audit(db, "identity.login_failed", None, None, request, "user", None)  # no account id: no enumeration
        db.commit()
        raise HTTPException(401, "Invalid email or password")
    if not user.is_active or not verify_password(body.password, user.password_hash):
        _throttle_record_failure(db, keys)
        _audit(db, "identity.login_failed", user.id, None, request, "user", user.id)
        db.commit()
        raise HTTPException(401, "Invalid email or password")
    from backend.control_plane import totp  # lazy: totp imports this module

    second = totp.check_login(db, user, body.otp)
    if second == "required":
        raise HTTPException(401, "Two-factor code required")
    if second == "invalid":
        _throttle_record_failure(db, keys)
        _audit(db, "identity.login_failed_2fa", user.id, None, request, "user", user.id)
        db.commit()
        raise HTTPException(401, "Invalid email, password or code")
    _throttle_reset(db, keys)
    session_id = str(uuid.uuid4())
    token, expires = issue_token(user.id, session_id)
    db.add(AuthSession(id=session_id, user_id=user.id, token_hash=_token_hash(token),
                       expires_at=datetime.fromtimestamp(expires, timezone.utc)))
    first_org = db.scalar(select(Membership.organization_id).where(Membership.user_id == user.id)
                          .order_by(Membership.created_at).limit(1))
    _audit(db, "identity.login", user.id, first_org, request, "session", session_id)
    db.commit()
    memberships = db.scalars(select(Membership).where(Membership.user_id == user.id)).all()
    organizations = []
    for membership in memberships:
        org = db.get(Organization, membership.organization_id)
        if org:
            organizations.append({"id": org.id, "name": org.name, "slug": org.slug, "role": membership.role})
    return {"access_token": token, "token_type": "bearer", "expires_in": TOKEN_TTL_SECONDS,
            "user": {"id": user.id, "email": user.email, "display_name": user.display_name},
            "organizations": organizations}


@router.post("/auth/logout")
def logout(request: Request, user: User = Depends(current_user),
           credentials: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(get_db)):
    claims = decode_token(credentials.credentials)
    session = db.get(AuthSession, claims["jti"])
    if session and session.revoked_at is None:
        session.revoked_at = datetime.now(timezone.utc)
        _audit(db, "identity.logout", user.id, None, request, "session", session.id)
        db.commit()
    return {"status": "logged_out"}


class PasswordChangeBody(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


@router.post("/auth/change-password")
def change_password(body: PasswordChangeBody, request: Request, user: User = Depends(current_user),
                    credentials: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(get_db)):
    """Change your own password. Every other session of this user is signed out; the current one stays."""
    if not verify_password(body.current_password, user.password_hash):
        _audit(db, "identity.password_change_failed", user.id, None, request, "user", user.id)
        db.commit()
        raise HTTPException(403, "Current password is incorrect")
    if body.new_password == body.current_password:
        raise HTTPException(400, "Choose a password different from the current one")
    user.password_hash = hash_password(body.new_password)
    keep = decode_token(credentials.credentials)["jti"]
    now = datetime.now(timezone.utc)
    for other in db.scalars(select(AuthSession).where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))):
        if other.id != keep:
            other.revoked_at = now
    first_org = db.scalar(select(Membership.organization_id).where(Membership.user_id == user.id)
                          .order_by(Membership.created_at).limit(1))
    _audit(db, "identity.password_changed", user.id, first_org, request, "user", user.id)
    db.commit()
    return {"status": "changed"}


@router.get("/auth/me")
def me(user: User = Depends(current_user), db: Session = Depends(get_db)):
    memberships = db.scalars(select(Membership).where(Membership.user_id == user.id)).all()
    organizations = []
    for membership in memberships:
        org = db.get(Organization, membership.organization_id)
        if org:
            organizations.append({"id": org.id, "name": org.name, "slug": org.slug, "role": membership.role})
    return {"id": user.id, "email": user.email, "display_name": user.display_name,
            "organizations": organizations}


@router.get("/organizations")
def list_organizations(user: User = Depends(current_user), db: Session = Depends(get_db)):
    memberships = db.scalars(select(Membership).where(Membership.user_id == user.id)).all()
    output = []
    for membership in memberships:
        org = db.get(Organization, membership.organization_id)
        if org:
            output.append({"id": org.id, "name": org.name, "slug": org.slug, "role": membership.role})
    return {"organizations": output}


@router.post("/organizations", status_code=201)
def create_organization(body: OrganizationBody, request: Request, user: User = Depends(current_user),
                        db: Session = Depends(get_db)):
    base = re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-")[:60] or "organization"
    slug, n = base, 1
    while db.scalar(select(Organization).where(Organization.slug == slug)):
        n += 1; slug = f"{base}-{n}"
    org = Organization(name=body.name.strip(), slug=slug)
    db.add(org); db.flush()
    db.add(Membership(user_id=user.id, organization_id=org.id, role="owner"))
    _audit(db, "organization.created", user.id, org.id, request, "organization", org.id)
    db.commit()
    return {"id": org.id, "name": org.name, "slug": org.slug, "role": "owner"}


@router.get("/organizations/{organization_id}/members")
def list_members(organization_id: str, context=Depends(require_role("owner", "admin")), db: Session = Depends(get_db)):
    _, _, _ = context
    memberships = db.scalars(select(Membership).where(Membership.organization_id == organization_id)).all()
    users = {u.id: u for u in db.scalars(select(User).where(User.id.in_([m.user_id for m in memberships])))}
    return {"members": [{"user_id": m.user_id, "role": m.role, "created_at": m.created_at.isoformat(),
                         "email": users[m.user_id].email if m.user_id in users else None,
                         "display_name": users[m.user_id].display_name if m.user_id in users else None}
                        for m in memberships]}


class MemberCreateBody(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=12, max_length=256)
    display_name: str = Field(min_length=1, max_length=120)
    role: str = Field(default="viewer", pattern=r"^(admin|analyst|viewer)$")

    @field_validator("email")
    @classmethod
    def normalize_member_email(cls, value: str) -> str:
        value = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("A valid email address is required")
        return value


class MemberRoleBody(BaseModel):
    role: str = Field(pattern=r"^(owner|admin|analyst|viewer)$")


@router.post("/organizations/{organization_id}/members", status_code=201)
def create_member(organization_id: str, body: MemberCreateBody, request: Request,
                  context=Depends(require_role("owner", "admin")), db: Session = Depends(get_db)):
    """Create a user and add them to this organization (audit FA-01). Only owners may create admins."""
    actor, org, membership = context
    if body.role == "admin" and membership.role != "owner":
        raise HTTPException(403, "Only an owner can create administrators")
    if db.scalar(select(User).where(User.email == body.email)):
        raise HTTPException(409, "An account with this email already exists")
    user = User(email=body.email, password_hash=hash_password(body.password), display_name=body.display_name.strip())
    db.add(user)
    db.flush()
    db.add(Membership(user_id=user.id, organization_id=org.id, role=body.role))
    _audit(db, "identity.member_created", actor.id, org.id, request, "user", user.id)
    db.commit()
    return {"user_id": user.id, "email": user.email, "role": body.role}


@router.patch("/organizations/{organization_id}/members/{user_id}")
def change_member_role(organization_id: str, user_id: str, body: MemberRoleBody, request: Request,
                       context=Depends(require_role("owner")), db: Session = Depends(get_db)):
    """Change a member's role (audit FA-01). Owner-only; the last owner can never be demoted."""
    actor, org, _ = context
    target = db.scalar(select(Membership).where(Membership.organization_id == org.id, Membership.user_id == user_id))
    if target is None:
        raise HTTPException(404, "Member not found")
    if target.role == "owner" and body.role != "owner":
        owners = db.scalar(select(func.count(Membership.id)).where(Membership.organization_id == org.id,
                                                                    Membership.role == "owner"))
        if (owners or 0) <= 1:
            raise HTTPException(409, "An organization must keep at least one owner")
    previous = target.role
    target.role = body.role
    _audit(db, f"identity.member_role_changed:{previous}->{body.role}", actor.id, org.id, request, "user", user_id)
    db.commit()
    return {"user_id": user_id, "role": body.role, "previous_role": previous}


class ResetPasswordBody(BaseModel):
    new_password: str = Field(min_length=12, max_length=256)


def _recoverable_member(db: Session, org: Organization, actor: User, user_id: str) -> User:
    """A member an owner may recover. Never yourself, and never someone who also belongs to another organization
    (an owner of one organization must not be able to take over an account used in another)."""
    if user_id == actor.id:
        raise HTTPException(400, "Use your own account settings for this")
    member = db.scalar(select(Membership).where(Membership.organization_id == org.id, Membership.user_id == user_id))
    target = db.get(User, user_id) if member else None
    if target is None:
        raise HTTPException(404, "Member not found")
    others = db.scalar(select(func.count(Membership.id)).where(Membership.user_id == user_id,
                                                               Membership.organization_id != org.id))
    if others:
        raise HTTPException(409, "This person belongs to other organizations too. They must recover their own account.")
    return target


def _revoke_sessions(db: Session, user_id: str) -> None:
    now = datetime.now(timezone.utc)
    for session in db.scalars(select(AuthSession).where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))):
        session.revoked_at = now


@router.post("/organizations/{organization_id}/members/{user_id}/reset-2fa")
def reset_member_2fa(organization_id: str, user_id: str, request: Request,
                     context=Depends(require_role("owner")), db: Session = Depends(get_db)):
    """Owner recovery for someone who lost their phone and recovery codes. Turns off their second factor and signs them out."""
    from backend.control_plane import totp

    actor, org, _ = context
    target = _recoverable_member(db, org, actor, user_id)
    row = db.get(totp.UserTotp, target.id)
    if row:
        db.delete(row)
    for rec in db.scalars(select(totp.RecoveryCode).where(totp.RecoveryCode.user_id == target.id)):
        db.delete(rec)
    _revoke_sessions(db, target.id)
    _audit(db, "identity.member_2fa_reset", actor.id, org.id, request, "user", target.id)
    db.commit()
    return {"user_id": target.id, "two_factor": "off"}


@router.post("/organizations/{organization_id}/members/{user_id}/reset-password")
def reset_member_password(organization_id: str, user_id: str, body: ResetPasswordBody, request: Request,
                          context=Depends(require_role("owner")), db: Session = Depends(get_db)):
    """Owner sets a new temporary password for a member and signs them out everywhere."""
    actor, org, _ = context
    target = _recoverable_member(db, org, actor, user_id)
    target.password_hash = hash_password(body.new_password)
    _revoke_sessions(db, target.id)
    _audit(db, "identity.member_password_reset", actor.id, org.id, request, "user", target.id)
    db.commit()
    return {"user_id": target.id, "status": "password reset"}


@router.get("/organizations/{organization_id}/audit-events")
def list_audit_events(organization_id: str, limit: int = 100,
                      context=Depends(require_role("owner", "admin", "analyst")), db: Session = Depends(get_db)):
    limit = max(1, min(limit, 200))
    events = db.scalars(select(AuditEvent).where(AuditEvent.organization_id == organization_id)
                        .order_by(AuditEvent.created_at.desc()).limit(limit)).all()
    return {"events": [{"id": e.id, "action": e.action, "actor_user_id": e.actor_user_id,
                         "resource_type": e.resource_type, "resource_id": e.resource_id,
                         "source_ip": e.source_ip, "created_at": e.created_at.isoformat()} for e in events]}
