"""PhishNet adapters: .eml upload and pasted message source. Nothing is fetched; no temp file survives."""
from __future__ import annotations

import json
import os
import re
import tempfile

from fastapi import APIRouter, File, HTTPException, Request, UploadFile

import backend.routes  # noqa: F401  (vendor sys.path)
from backend import email_auth
from backend.routes.common import read_upload
from phishnet.eml import load_eml
from phishnet.report import to_json
from phishnet.score import analyze

router = APIRouter(prefix="/api", tags=["phishnet"])

MAX_EMAIL_BYTES = 5 * 1024 * 1024
_HEADER_LINE = re.compile(rb"^[A-Za-z][A-Za-z0-9-]*:[ \t]*\S", re.M)


def _analyze_email_bytes(raw: bytes) -> dict:
    raw = raw.lstrip(b"\r\n \t")
    if not raw:
        raise HTTPException(400, "The message is empty.")
    head = raw.split(b"\n\n", 1)[0].split(b"\r\n\r\n", 1)[0]
    if not _HEADER_LINE.search(head):
        raise HTTPException(400, "That does not look like an email message. Expected header lines such as "
                                 "'From:' and 'Subject:' (the full message source, including headers).")
    fd, path = tempfile.mkstemp(prefix="cs-mail-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        try:
            analysis = analyze(load_eml(path))
        except (ValueError, UnicodeError, LookupError) as exc:
            raise HTTPException(400, f"Could not parse the message: {exc}") from exc
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    data = json.loads(to_json(analysis))
    data["email_authentication"] = email_auth.analyze(raw)
    return data


@router.post("/phishnet/analyze")
async def phishnet_analyze(file: UploadFile = File(...)):
    return _analyze_email_bytes(await read_upload(file, MAX_EMAIL_BYTES))


@router.post("/phishnet/analyze-text")
async def phishnet_analyze_text(request: Request):
    try:
        body = await request.json()
    except ValueError as exc:
        raise HTTPException(400, "Send JSON such as {\"raw\": \"<message source>\"}.") from exc
    raw = body.get("raw") if isinstance(body, dict) else None
    if not isinstance(raw, str):
        raise HTTPException(400, "The 'raw' field must be the email source as text.")
    if not raw.strip():
        raise HTTPException(400, "The message is empty.")
    data = raw.encode("utf-8", "replace")
    if len(data) > MAX_EMAIL_BYTES:
        raise HTTPException(400, "The message is larger than 5 MiB.")
    return _analyze_email_bytes(data)
