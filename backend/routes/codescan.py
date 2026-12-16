"""Cryptographic misuse scanner adapters: pasted source, several files, and ZIP archives (never extracted)."""
from __future__ import annotations

import io
import zipfile

from fastapi import APIRouter, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from backend import scanning
from backend.routes.common import MAX_TEXT_BYTES, MAX_UPLOAD_BYTES, MAX_ZIP_FILES, read_upload

router = APIRouter(prefix="/api/crypto-scan", tags=["code security"])

MAX_MEMBER_BYTES = scanning.MAX_FILE_BYTES
MAX_ARCHIVE_EXPANDED_BYTES = 50 * 1024 * 1024
MAX_FILES_PER_REQUEST = 50


def _result(findings: list[dict], scanned: int, errors: list[str]) -> dict:
    findings = scanning.sort_findings(findings)
    return {"file_count": scanned, "files_scanned": scanned, "finding_count": len(findings), "findings": findings,
            "severity_counts": scanning.severity_counts(findings), "errors": errors}


def _scan_text(name: str, text: str, findings: list[dict], errors: list[str]) -> bool:
    try:
        findings.extend(scanning.scan_source(text, name))
    except SyntaxError as exc:
        errors.append(f"{name}: syntax error, skipped ({exc.msg} at line {exc.lineno})")
        return False
    return True


class SourceBody(BaseModel):
    source: str = Field(max_length=MAX_TEXT_BYTES)
    filename: str = Field("snippet.py", max_length=255)


@router.get("/rules")
def rules():
    catalog = scanning.rule_catalog()
    return {"count": len(catalog), "rules": catalog}


@router.post("")
def scan_text(body: SourceBody):
    name = body.filename.strip() or "snippet.py"
    if not scanning.is_supported(name):
        raise HTTPException(400, "Supported file types: " + ", ".join(scanning.SOURCE_EXT))
    findings: list[dict] = []
    errors: list[str] = []
    try:
        findings = scanning.scan_source(body.source, name)
    except SyntaxError as exc:
        raise HTTPException(400, f"The source does not parse: {exc.msg} at line {exc.lineno}.") from exc
    result = _result(findings, 1, errors)
    result["filename"] = name
    return result


@router.post("/files")
async def scan_files(files: list[UploadFile] = File(...)):
    if len(files) > MAX_FILES_PER_REQUEST:
        raise HTTPException(413, f"Upload at most {MAX_FILES_PER_REQUEST} files at a time.")
    findings: list[dict] = []
    errors: list[str] = []
    scanned = 0
    for upload in files:
        name = (upload.filename or "upload").replace("\\", "/").rsplit("/", 1)[-1]
        if not scanning.is_supported(name):
            errors.append(f"{name}: skipped, unsupported file type")
            continue
        data = await read_upload(upload, MAX_MEMBER_BYTES)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"{name}: skipped, not UTF-8 text")
            continue
        if _scan_text(name, text, findings, errors):
            scanned += 1
    return _result(findings, scanned, errors)


def _unsafe(name: str) -> bool:
    parts = name.replace("\\", "/").split("/")
    return name.startswith(("/", "\\")) or ".." in parts or (len(name) > 1 and name[1] == ":")


@router.post("/archive")
async def scan_archive(file: UploadFile = File(...)):
    data = await read_upload(file, MAX_UPLOAD_BYTES)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise HTTPException(400, "That file is not a valid ZIP archive.") from exc
    infos = [i for i in archive.infolist() if not i.is_dir()]
    if sum(i.file_size for i in infos) > MAX_ARCHIVE_EXPANDED_BYTES:
        raise HTTPException(413, "The archive expands to more than 50 MiB.")
    findings: list[dict] = []
    errors: list[str] = []
    scanned = 0
    for info in infos:
        name = info.filename
        if _unsafe(name):
            errors.append(f"{name}: skipped, unsafe path")
            continue
        if not scanning.is_supported(name):
            continue
        if scanned >= MAX_ZIP_FILES:
            raise HTTPException(413, f"The archive holds more than {MAX_ZIP_FILES} source files.")
        with archive.open(info) as member:
            raw = member.read(MAX_MEMBER_BYTES + 1)
        if len(raw) > MAX_MEMBER_BYTES:
            errors.append(f"{name}: skipped, larger than {MAX_MEMBER_BYTES // 1000} KB")
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"{name}: skipped, not UTF-8 text")
            continue
        if _scan_text(name, text, findings, errors):
            scanned += 1
    return _result(findings, scanned, errors)
