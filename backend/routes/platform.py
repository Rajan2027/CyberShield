"""Read-only report of the running server's real configuration for the Settings page.

Secrets are never returned, only whether each one is configured. Nothing that fingerprints the host
is returned either: no interpreter or OS version, no file paths or sizes, no database host and no
environment-variable names. In production the page is limited to organization owners and admins.
"""
from __future__ import annotations

import os

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.engine import make_url

from backend import stego
from backend.agent import policy
from backend.control_plane import identity
from backend.network_scanner import security as scan_security
from backend.stego_forensics import storage as forensic_storage
from backend.stego_forensics import worker as forensic_worker
from backend.routes import cryptolab, labs, netscan, password
from backend.routes.common import MAX_TEXT_BYTES, MAX_UPLOAD_BYTES, MAX_ZIP_FILES

router = APIRouter(prefix="/api", tags=["platform"])


ADMIN_ROLES = ("owner", "admin")


def docs_enabled() -> bool:
    """Interactive API docs and the OpenAPI schema are off in production unless explicitly enabled."""
    return not identity.is_production() or os.getenv("CYBERSHIELD_ENABLE_DOCS") == "1"


def _require_admin(request: Request) -> None:
    """Development is single-user. In production only an owner or admin of the caller's organization may read this."""
    if not identity.is_production():
        return
    user_id, org_id = identity.actor_from_request(request)
    role = None
    if user_id and org_id:
        with identity.SessionLocal() as db:
            membership = db.scalar(select(identity.Membership).where(
                identity.Membership.user_id == user_id, identity.Membership.organization_id == org_id))
            role = membership.role if membership else None
    if role not in ADMIN_ROLES:
        raise HTTPException(403, "Server settings are limited to organization owners and administrators")


def _env_set(name: str, minimum: int = 1) -> bool:
    return len(os.getenv(name, "")) >= minimum


def _mib(value: int) -> str:
    return f"{value / (1024 * 1024):g} MiB"


def _row(label: str, value: str, status: str = "info", hint: str | None = None) -> dict:
    row = {"label": label, "value": value, "status": status}
    if hint:
        row["hint"] = hint
    return row


def _database() -> list[dict]:
    backend = make_url(identity.DATABASE_URL).get_backend_name()
    rows = [_row("Engine", backend)]
    if backend == "sqlite" and identity.is_production():
        rows.append(_row("Production suitability", "SQLite is for development only", "warn",
                         "Use PostgreSQL for a shared server."))
    return rows


def _security() -> list[dict]:
    production = identity.is_production()
    custom_secret = identity.SECRET != identity._DEV_SECRET
    signing_key = _env_set("CYBERSHIELD_AGENT_SIGNING_KEY")
    bootstrap = _env_set("CYBERSHIELD_BOOTSTRAP_TOKEN", 24)
    metrics_set = _env_set("CYBERSHIELD_METRICS_TOKEN")
    return [
        _row("Mode", "Production" if production else "Development", "ok" if production else "info",
             "Production mode requires sign-in for every tool endpoint."),
        _row("Session signing secret", "Custom secret configured" if custom_secret else "Built-in development secret",
             "ok" if custom_secret else "warn",
             None if custom_secret else "Set a random secret of 32+ characters before sharing this server."),
        _row("Agent job signing key", "Configured" if signing_key else "Development key file",
             "ok" if signing_key else "warn", None if signing_key else "Required in production."),
        _row("First-owner setup token", "Set" if bootstrap else "Not set", "ok" if bootstrap else "info",
             None if bootstrap else "Creating the first owner account is disabled until a 24+ character token is set."),
        _row("Metrics endpoint", ("Protected by a token" if metrics_set else "Hidden (no token set)") if production else "Open on loopback",
             "ok" if (metrics_set or not production) else "info"),
        _row("API documentation", "Enabled" if docs_enabled() else "Disabled in production",
             "info" if docs_enabled() else "ok"),
        _row("Private-key operations", "Disabled on this server" if production else "Allowed", "ok" if production else "info",
             "Key generation, signing and decryption are refused in production so private keys never leave your machine."),
    ]


def _limits() -> list[dict]:
    from backend import main  # late import: main includes this router

    return [
        _row("File upload", _mib(MAX_UPLOAD_BYTES)), _row("Text input", _mib(MAX_TEXT_BYTES)),
        _row("Source files per archive", str(MAX_ZIP_FILES)), _row("Cryptography Lab request body", _mib(main.LAB_MAX_BODY)),
        _row("Cryptography Lab concurrent runs", "4"),
        _row("Steganography image size", f"{stego.MAX_PIXELS // 1_000_000} megapixels"),
        _row("Steganography payload", _mib(stego.MAX_PAYLOAD)),
        _row("Brute-force search space", f"{password.MAX_BRUTE_CANDIDATES:,} candidates"),
        _row("Hash targets per file", str(password.MAX_TARGETS)),
        _row("Network scan ports per request", str(netscan.MAX_SCAN_PORTS)),
        _row("Network scan hosts per request", str(netscan.MAX_SCAN_HOSTS)),
        _row("Network scan workers", str(netscan.MAX_WORKERS)),
        _row("Network Scanner size of one scan", f"{scan_security.MAX_HOSTS_PER_SCAN:,} addresses, {scan_security.MAX_PORTS_PER_SCAN:,} ports"),
        _row("Network Scanner connection attempts", f"{scan_security.MAX_PROBES_PER_SCAN:,} per scan"),
        _row("Network Scanner scans at once", f"{scan_security.MAX_ACTIVE_SCANS_PER_ORG} per organization"),
        _row("Steganography Analyzer file size", f"{forensic_storage.max_upload_bytes() // (1024 * 1024)} MB per file"),
        _row("Steganography Analyzer retention", f"{forensic_worker.retention_days()} days, then files are erased"),
        _row("Steganography Analyzer time per file", f"{forensic_worker.analysis_seconds():g} seconds"),
    ]


def _features() -> list[dict]:
    from backend import main

    listing = cryptolab.registry.catalog()
    technique_count = len(listing["techniques"]) if isinstance(listing, dict) and "techniques" in listing else len(listing)
    enabled = sorted(policy.ENABLED_CAPABILITIES)
    disabled = sorted(policy.CAPABILITIES - policy.ENABLED_CAPABILITIES)
    try:
        scope = scan_security.load_policy()
        scope_row = (_row("Network Scanner scope", "Locked: no ranges approved", "warn",
                          hint="An administrator must approve scan ranges before production scans can run.")
                     if scope.mode == "locked" else
                     _row("Network Scanner scope", "Approved ranges only" if scope.mode == "allowlist" else "Private networks only", "ok"))
    except scan_security.ScopeError:
        scope_row = _row("Network Scanner scope", "Misconfigured: scanning is stopped", "warn",
                         hint="The approved or blocked range list contains an entry that is not a valid network.")
    try:
        forensic_storage._key()
        forensic_row = _row("Steganography Analyzer storage", "Encrypted storage is ready", "ok")
    except forensic_storage.StorageUnavailable:
        forensic_row = _row("Steganography Analyzer storage", "Not ready: no encryption key", "warn",
                            hint="Set CYBERSHIELD_FORENSICS_KEY (32 random bytes, base64) before uploads can be stored in production.")
    return [
        scope_row,
        forensic_row,
        _row("Cryptography Lab techniques", str(technique_count)),
        _row("Vulnerable labs mounted", ", ".join(main.MOUNTED_LABS) or "None", "ok" if not main.MOUNTED_LABS else "warn",
             hint="CTFSet and VulnLab are catalogued only; they are never started by this server." if not labs.MOUNTED_LABS else None),
        _row("Agent capabilities enabled", ", ".join(enabled) or "None"),
        _row("Agent capabilities disabled", ", ".join(disabled) or "None",
             hint="Disabled until a stronger isolation boundary exists." if disabled else None),
    ]


@router.get("/settings")
def settings(request: Request):
    _require_admin(request)
    from backend import main

    return {
        "sections": [
            {"id": "runtime", "title": "Runtime", "rows": [_row("Application", "CyberShield"), _row("Version", main.APP_VERSION)]},
            {"id": "security", "title": "Security controls", "description": "Configured on the server and applied after a restart. Values are never shown, only whether they are set.", "rows": _security()},
            {"id": "database", "title": "Database", "rows": _database()},
            {"id": "limits", "title": "Limits", "description": "Enforced by the server on every request.", "rows": _limits()},
            {"id": "features", "title": "Features", "rows": _features()},
        ],
    }
