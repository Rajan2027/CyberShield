"""Read-only report of the running server's real configuration for the Settings page.

Secrets are never returned, only whether each one is configured. Everything here is read from live
modules and environment variables, so the page cannot drift from what the server is actually doing.
"""
from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

from fastapi import APIRouter
from sqlalchemy.engine import make_url

from backend.agent import policy
from backend.control_plane import identity
from backend.routes import cryptolab, labs, netscan, password
from backend.routes.common import MAX_TEXT_BYTES, MAX_UPLOAD_BYTES, MAX_ZIP_FILES

router = APIRouter(prefix="/api", tags=["platform"])


def _env_set(name: str, minimum: int = 1) -> bool:
    return len(os.getenv(name, "")) >= minimum


def _mib(value: int) -> str:
    return f"{value / (1024 * 1024):g} MiB"


def _row(label: str, value: str, status: str = "info", env: str | None = None, hint: str | None = None) -> dict:
    row = {"label": label, "value": value, "status": status}
    if env:
        row["env"] = env
    if hint:
        row["hint"] = hint
    return row


def _database() -> list[dict]:
    url = make_url(identity.DATABASE_URL)
    backend = url.get_backend_name()
    rows = [_row("Engine", backend, env="CYBERSHIELD_DATABASE_URL")]
    if backend == "sqlite":
        path = Path(url.database or "")
        in_memory = not url.database or url.database == ":memory:"
        rows.append(_row("Location", "in memory" if in_memory else path.name))
        if not in_memory and path.exists():
            rows.append(_row("File size", f"{path.stat().st_size / 1024:.0f} KiB"))
        if identity.is_production():
            rows.append(_row("Production suitability", "SQLite is for development only", "warn",
                             hint="Use PostgreSQL for a shared server."))
    else:
        rows.append(_row("Host", url.host or "unknown"))
    return rows


def _security() -> list[dict]:
    production = identity.is_production()
    custom_secret = identity.SECRET != identity._DEV_SECRET
    metrics_set = _env_set("CYBERSHIELD_METRICS_TOKEN")
    return [
        _row("Mode", "Production" if production else "Development", "ok" if production else "info", "CYBERSHIELD_ENV",
             "Production mode requires sign-in for every tool endpoint."),
        _row("Session signing secret", "Custom secret configured" if custom_secret else "Built-in development secret",
             "ok" if custom_secret else "warn", "CYBERSHIELD_AUTH_SECRET",
             None if custom_secret else "Set a random secret of 32+ characters before sharing this server."),
        _row("Agent job signing key", "Configured" if _env_set("CYBERSHIELD_AGENT_SIGNING_KEY") else "Development key file",
             "ok" if _env_set("CYBERSHIELD_AGENT_SIGNING_KEY") else "warn", "CYBERSHIELD_AGENT_SIGNING_KEY",
             None if _env_set("CYBERSHIELD_AGENT_SIGNING_KEY") else "Required in production."),
        _row("First-owner setup token", "Set" if _env_set("CYBERSHIELD_BOOTSTRAP_TOKEN", 24) else "Not set",
             "ok" if _env_set("CYBERSHIELD_BOOTSTRAP_TOKEN", 24) else "info", "CYBERSHIELD_BOOTSTRAP_TOKEN",
             None if _env_set("CYBERSHIELD_BOOTSTRAP_TOKEN", 24) else "Creating the first owner account is disabled until a 24+ character token is set."),
        _row("Metrics endpoint", ("Protected by a token" if metrics_set else "Hidden (no token set)") if production else "Open on loopback",
             "ok" if (metrics_set or not production) else "info", "CYBERSHIELD_METRICS_TOKEN"),
        _row("Private-key operations", "Disabled on this server" if production else "Allowed", "ok" if production else "info",
             hint="Key generation, signing and decryption are refused in production so private keys never leave your machine."),
    ]


def _limits() -> list[dict]:
    from backend import main  # late import: main includes this router

    return [
        _row("File upload", _mib(MAX_UPLOAD_BYTES)), _row("Text input", _mib(MAX_TEXT_BYTES)),
        _row("Source files per archive", str(MAX_ZIP_FILES)), _row("Cryptography Lab request body", _mib(main.LAB_MAX_BODY)),
        _row("Cryptography Lab concurrent runs", "4"),
        _row("Brute-force search space", f"{password.MAX_BRUTE_CANDIDATES:,} candidates"),
        _row("Hash targets per file", str(password.MAX_TARGETS)),
        _row("Network scan ports per request", str(netscan.MAX_SCAN_PORTS)),
        _row("Network scan hosts per request", str(netscan.MAX_SCAN_HOSTS)),
        _row("Network scan workers", str(netscan.MAX_WORKERS)),
    ]


def _features() -> list[dict]:
    from backend import main

    listing = cryptolab.registry.catalog()
    technique_count = len(listing["techniques"]) if isinstance(listing, dict) and "techniques" in listing else len(listing)
    enabled = sorted(policy.ENABLED_CAPABILITIES)
    disabled = sorted(policy.CAPABILITIES - policy.ENABLED_CAPABILITIES)
    return [
        _row("Cryptography Lab techniques", str(technique_count)),
        _row("Vulnerable labs mounted", ", ".join(main.MOUNTED_LABS) or "None", "ok" if not main.MOUNTED_LABS else "warn",
             hint="CTFSet and VulnLab are catalogued only; they are never started by this server." if not labs.MOUNTED_LABS else None),
        _row("Agent capabilities enabled", ", ".join(enabled) or "None"),
        _row("Agent capabilities disabled", ", ".join(disabled) or "None",
             hint="Disabled until a stronger isolation boundary exists." if disabled else None),
    ]


@router.get("/settings")
def settings():
    from backend import main

    return {
        "sections": [
            {"id": "runtime", "title": "Runtime", "rows": [
                _row("Application", "CyberShield"), _row("Version", main.APP_VERSION),
                _row("Python", platform.python_version()), _row("System", f"{platform.system()} {platform.release()}"),
                _row("Interpreter", Path(sys.executable).name),
            ]},
            {"id": "security", "title": "Security controls", "description": "Set with environment variables on the server, then restart. Values are never shown, only whether they are set.", "rows": _security()},
            {"id": "database", "title": "Database", "rows": _database()},
            {"id": "limits", "title": "Limits", "description": "Enforced by the server on every request.", "rows": _limits()},
            {"id": "features", "title": "Features", "rows": _features()},
        ],
    }
