"""LogSift adapters: SSH auth logs, web access logs and a combined report."""
from __future__ import annotations

import json
import os
import tempfile
from collections import Counter

from fastapi import APIRouter, File, Form, HTTPException, UploadFile

import backend.routes  # noqa: F401  (vendor sys.path)
from backend.routes.common import MAX_UPLOAD_BYTES, read_upload
from logsift.detectors import run_auth_detectors, run_web_detectors
from logsift.parsers import ParseError, load_auth_log, load_web_log
from logsift.report import to_json

router = APIRouter(prefix="/api", tags=["logsift"])


def _year(value: str | None) -> int | None:
    if value is None or not str(value).strip():
        return None
    try:
        year = int(str(value).strip())
    except ValueError as exc:
        raise HTTPException(422, "year must be a four-digit number") from exc
    if not 1970 <= year <= 2100:
        raise HTTPException(422, "year must be between 1970 and 2100")
    return year


def _load(loader, data: bytes, label: str, **kwargs):
    """Parsers take a path; stage the bytes in a private temp file that is always removed."""
    fd, path = tempfile.mkstemp(prefix="cs-log-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        try:
            return loader(path, **kwargs)
        except (ParseError, ValueError, UnicodeDecodeError) as exc:
            raise HTTPException(400, f"Could not read the {label}: {exc}") from exc
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _payload(alerts, counts: dict[str, int]) -> dict:
    data = json.loads(to_json(alerts))
    data["event_counts"] = counts
    data["severity_counts"] = dict(Counter(a["severity"] for a in data["alerts"]))
    return data


@router.post("/logsift/auth")
async def logsift_auth(file: UploadFile = File(...), year: str | None = Form(None)):
    events = _load(load_auth_log, await read_upload(file), "authentication log", year=_year(year))
    return _payload(run_auth_detectors(events), {"auth": len(events), "web": 0})


@router.post("/logsift/web")
async def logsift_web(file: UploadFile = File(...)):
    events = _load(load_web_log, await read_upload(file), "web access log")
    return _payload(run_web_detectors(events), {"auth": 0, "web": len(events)})


@router.post("/logsift/report")
async def logsift_report(auth_file: UploadFile | None = File(None), web_file: UploadFile | None = File(None),
                         year: str | None = Form(None)):
    if auth_file is None and web_file is None:
        raise HTTPException(400, "Upload at least one of auth_file or web_file.")
    alerts, counts = [], {"auth": 0, "web": 0}
    if auth_file is not None:
        events = _load(load_auth_log, await read_upload(auth_file, MAX_UPLOAD_BYTES), "authentication log", year=_year(year))
        counts["auth"] = len(events)
        alerts += run_auth_detectors(events)
    if web_file is not None:
        events = _load(load_web_log, await read_upload(web_file, MAX_UPLOAD_BYTES), "web access log")
        counts["web"] = len(events)
        alerts += run_web_detectors(events)
    return _payload(alerts, counts)
