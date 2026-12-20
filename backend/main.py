"""CyberShield API: FastAPI application, HTTP hardening, observability and static frontend delivery.

The tool endpoints live in ``backend/routes/*`` (thin adapters over the vendored engines). Identity,
organizations, agents, lessons, two-factor and the audit chain live in ``backend/control_plane``.
"""
from __future__ import annotations

import json
import logging
import os
import re
import sys
import threading
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from backend import metrics
from backend.control_plane import account_links, agents, audit_chain, identity, learning, totp
from backend.routes import VENDOR_DIR, codescan, cryptolab, forensics, labs, logsift, netscan, network_scanner, password, phishnet, pki, platform, steganography, trafficwatch

APP_VERSION = "1.0.0"
BASE_DIR = Path(__file__).resolve().parents[1]
PROJECT_DIR = BASE_DIR
FRONTEND_DIR = BASE_DIR / "frontend"
CTF_DIR = VENDOR_DIR / "ctfset" / "challenges"
MOUNTED_LABS: list[str] = labs.MOUNTED_LABS

# Cryptography Lab: at most four techniques run at once; request bodies above 32 MiB are refused unread.
LAB_SLOTS = threading.BoundedSemaphore(4)
LAB_MAX_BODY = 32 * 1024 * 1024

MODULES = [
    {"id": "crack", "name": "Password and hash tools", "path": "/api/password", "summary": "Strength, digests and offline cracking exercises"},
    {"id": "cryptolab", "name": "Cryptography Lab", "path": "/api/cryptolab", "summary": "98 techniques, cryptanalysis and toy attack demos"},
    {"id": "crypto-misuse", "name": "Code Security", "path": "/api/crypto-scan", "summary": "Cryptographic misuse and secrets in source code"},
    {"id": "ctfset", "name": "CTF Arena", "path": "/api/ctf/challenges", "summary": "Challenge briefs and downloadable assets"},
    {"id": "logsift", "name": "LogSift", "path": "/api/logsift", "summary": "SSH authentication and web access log analysis"},
    {"id": "netscan", "name": "Network Security Analyzer", "path": "/api/netscan", "summary": "Authorized, bounded TCP connect scans"},
    {"id": "network-scanner", "name": "Network Scanner", "path": "/api/network/policy", "summary": "Authorized host discovery and TCP port scans with saved history"},
    {"id": "phishnet", "name": "PhishNet", "path": "/api/phishnet", "summary": "Offline .eml phishing triage"},
    {"id": "trafficwatch", "name": "Traffic Intelligence", "path": "/api/trafficwatch", "summary": "Offline PCAP parsing and detections"},
    {"id": "stego", "name": "Steganography Studio", "path": "/api/stego", "summary": "Hide files in images, recover them and test images for hidden data"},
    {"id": "stego-analyzer", "name": "Steganography Analyzer", "path": "/api/forensics/policy", "summary": "Forensic inspection of images, audio, video and PDFs for appended, embedded and anomalous content"},
    {"id": "vulnlab", "name": "Vulnerability Lab", "path": "/api/vulnlab/catalog", "summary": "Catalogue of deliberately vulnerable exercises (not mounted)"},
]

# ---------------------------------------------------------------- HTTP hardening
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
# The interactive API docs load their UI from a CDN, so they get a narrower relaxation of the policy.
DOCS_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
            "object-src 'none'; frame-ancestors 'none'")
_DOCS_PATHS = {"/docs", "/redoc", "/docs/oauth2-redirect"}
_SCHEMA_PATHS = _DOCS_PATHS | {"/openapi.json"}

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$")
# Calls that are not tool runs: identity, agents, lessons, health and audit have their own audit events.
_AUDIT_SKIP_PREFIXES = ("/api/auth", "/api/setup", "/api/organizations", "/api/agents", "/api/health",
                        "/api/dashboard", "/api/audit", "/api/lessons")

access_log = logging.getLogger("cybershield.access")
access_log.setLevel(logging.INFO)
if not access_log.handlers:
    _handler = logging.StreamHandler(sys.stderr)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    access_log.addHandler(_handler)
access_log.propagate = True


def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    return getattr(route, "path", None) or "unmatched"


def _record_tool_run(request: Request) -> None:
    actor, org = identity.actor_from_request(request)
    if actor and org:
        audit_chain.record("tool.run", actor=actor, org=org, resource_type="tool", resource_id=request.url.path,
                           ip=request.client.host if request.client else None)


app = FastAPI(title="CyberShield", version=APP_VERSION,
              description="Local security research workspace: ten educational security tools plus a control plane.")


@app.middleware("http")
async def harden_and_observe(request: Request, call_next):
    started = time.perf_counter()
    supplied = request.headers.get("x-request-id", "")
    request_id = supplied if _REQUEST_ID_RE.match(supplied) else uuid.uuid4().hex
    match = _TRACEPARENT_RE.match(request.headers.get("traceparent", ""))
    trace_id = match.group(1) if match else None
    metrics.request_started()
    status = 500
    response: Response | None = None
    try:
        blocked = await run_in_threadpool(identity.production_tenant_guard, request)
        if blocked is None and request.url.path in _SCHEMA_PATHS and not platform.docs_enabled():
            blocked = JSONResponse({"detail": "Not Found"}, status_code=404)
        response = blocked if blocked is not None else await call_next(request)
        status = response.status_code
        path = request.url.path
        if (blocked is None and path.startswith("/api/") and request.method not in {"GET", "HEAD", "OPTIONS"}
                and status < 400 and not path.startswith(_AUDIT_SKIP_PREFIXES)):
            await run_in_threadpool(_record_tool_run, request)
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = DOCS_CSP if (name == "Content-Security-Policy" and path in _DOCS_PATHS) else value
        if path.startswith("/api/") or path == "/metrics":
            response.headers["Cache-Control"] = "no-store"
        response.headers["X-Request-ID"] = request_id
        return response
    finally:
        seconds = time.perf_counter() - started
        route = _route_template(request)
        metrics.request_finished(request.method, route, status, seconds)
        access_log.info(json.dumps({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()), "request_id": request_id, "trace_id": trace_id,
            "method": request.method, "path": request.url.path, "route": route, "status": status,
            "duration_ms": round(seconds * 1000, 2), "client": request.client.host if request.client else None,
        }))


# ---------------------------------------------------------------- routers
for _module in (identity, account_links, totp, agents, audit_chain, learning):
    app.include_router(_module.router)
for _module in (password, cryptolab, codescan, pki, logsift, netscan, network_scanner, forensics, phishnet, trafficwatch, labs, platform, steganography):
    app.include_router(_module.router)

# Every model module is imported above; only now can the development schema include all tables.
identity.ensure_dev_schema()


@app.get("/api/health", tags=["platform"])
def health():
    # A public probe: in production it says only that the process is up and answers.
    if identity.is_production():
        return {"status": "ok"}
    return {"status": "ok", "version": APP_VERSION, "environment": "development", "mounted_labs": MOUNTED_LABS}


@app.get("/api/dashboard", tags=["platform"])
def dashboard():
    return {"version": APP_VERSION, "modules": MODULES, "mounted_labs": MOUNTED_LABS}


@app.get("/metrics", include_in_schema=False)
def metrics_endpoint(request: Request):
    if identity.is_production():
        import hmac
        expected = os.getenv("CYBERSHIELD_METRICS_TOKEN", "")
        header = request.headers.get("authorization", "")
        supplied = header.split(" ", 1)[1].strip() if header.lower().startswith("bearer ") else ""
        if not expected or not supplied or not hmac.compare_digest(supplied, expected):
            return JSONResponse({"detail": "Not Found"}, status_code=404)
    return PlainTextResponse(metrics.render(), media_type="text/plain; version=0.0.4")


# Static frontend last, so it never shadows an API route.
app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
