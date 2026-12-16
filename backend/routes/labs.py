"""CTF challenge directory and the (never mounted) VulnLab catalogue."""
from __future__ import annotations

import re
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

import backend.routes  # noqa: F401  (vendor sys.path)

router = APIRouter(prefix="/api", tags=["labs"])

CTF_DIR = Path(__file__).resolve().parents[1] / "vendor" / "ctfset" / "challenges"
_ID = re.compile(r"^[a-z0-9_]{1,64}$")
_ASSET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MAX_BRIEF_CHARS = 20_000

MOUNTED_LABS: list[str] = []  # the intentionally vulnerable labs are never mounted in-process

VULN_CHALLENGES = [
    {"id": "sqli", "name": "SQL injection: login bypass", "category": "Injection", "path": "/challenges/sqli/login"},
    {"id": "xss-reflected", "name": "Reflected XSS: search box", "category": "Cross-site scripting", "path": "/challenges/xss/search"},
    {"id": "xss-stored", "name": "Stored XSS: comments", "category": "Cross-site scripting", "path": "/challenges/xss/comments"},
    {"id": "idor", "name": "IDOR: view anyone's orders", "category": "Access control", "path": "/challenges/idor/orders/1"},
    {"id": "auth-bypass", "name": "Auth bypass: predictable remember-me", "category": "Authentication", "path": "/challenges/authbypass/login"},
    {"id": "privilege-escalation", "name": "Mass assignment: become admin", "category": "Access control", "path": "/challenges/privesc/register"},
    {"id": "path-traversal", "name": "Path traversal: report download", "category": "File handling", "path": "/challenges/traversal/report"},
    {"id": "command-injection", "name": "Command injection: ping tool", "category": "Injection", "path": "/challenges/cmdi/ping"},
    {"id": "ssrf", "name": "SSRF: URL preview", "category": "Server-side request forgery", "path": "/challenges/ssrf/preview"},
    {"id": "weak-jwt", "name": "Weak JWT: forge an admin token", "category": "Authentication", "path": "/challenges/jwt/login"},
]


def _challenge_dir(challenge_id: str) -> Path:
    if not _ID.fullmatch(challenge_id):
        raise HTTPException(404, "Unknown challenge.")
    path = CTF_DIR / challenge_id
    if not path.is_dir() or path.parent != CTF_DIR:
        raise HTTPException(404, "Unknown challenge.")
    return path


def _readme(path: Path) -> str:
    try:
        return (path / "README.md").read_text(encoding="utf-8", errors="replace")[:MAX_BRIEF_CHARS]
    except OSError:
        return ""


def _assets(challenge_id: str, path: Path) -> list[dict]:
    items = []
    for entry in sorted(path.iterdir()):
        if entry.is_file() and not entry.is_symlink() and entry.name != "README.md" and _ASSET.fullmatch(entry.name):
            items.append({"name": entry.name, "size_bytes": entry.stat().st_size,
                          "download_url": f"/api/ctf/challenges/{challenge_id}/assets/{entry.name}"})
    return items


@router.get("/ctf/challenges")
def ctf_challenges():
    items = []
    for path in sorted(p for p in CTF_DIR.iterdir() if p.is_dir() and _ID.fullmatch(p.name)):
        items.append({"id": path.name, "description": _readme(path), "asset_count": len(_assets(path.name, path))})
    return {"count": len(items), "challenges": items}


@router.get("/ctf/challenges/{challenge_id}")
def ctf_challenge(challenge_id: str):
    path = _challenge_dir(challenge_id)
    return {"id": challenge_id, "readme": _readme(path), "assets": _assets(challenge_id, path)}


@router.get("/ctf/challenges/{challenge_id}/assets/{asset_name}")
def ctf_asset(challenge_id: str, asset_name: str):
    path = _challenge_dir(challenge_id)
    if not _ASSET.fullmatch(asset_name) or asset_name == "README.md":
        raise HTTPException(404, "Unknown asset.")
    target = path / asset_name
    if not target.is_file() or target.is_symlink() or target.parent != path:
        raise HTTPException(404, "Unknown asset.")
    return FileResponse(target, media_type="application/octet-stream", filename=asset_name,
                        headers={"X-Content-Type-Options": "nosniff"})


@router.get("/vulnlab/catalog")
def vulnlab_catalog():
    return {"enabled": False, "base_url": "http://127.0.0.1:5000", "mounted": MOUNTED_LABS,
            "notice": "Intentionally vulnerable. Run only in an isolated local environment; it is not mounted by CyberShield.",
            "challenges": VULN_CHALLENGES}
