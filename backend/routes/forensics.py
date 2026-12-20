"""HTTP API for the Steganography Analyzer: upload, analyze and read forensic results.

Every query is filtered by the caller's organization, and an id that belongs to another organization answers
404, the same as an id that does not exist. Uploaded files are stored encrypted and are never executed,
rendered or returned. Viewers can read findings and metadata but not the raw bytes.
"""
from __future__ import annotations

import os
import re
from datetime import timedelta, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from backend.control_plane import identity
from backend.routes.tenant_context import Context, resolve_context
from backend.stego_forensics import formats, hexview, storage, worker
from backend.stego_forensics.common import ENGINE_VERSION, clean, sha256
from backend.stego_forensics.models import (
    CaseNote, EmbeddedItem, ForensicAudit, ForensicCase, ForensicFile, ForensicFinding, utcnow)

router = APIRouter(prefix="/api/forensics", tags=["steganography-analyzer"])

WRITE_ROLES = ("owner", "admin", "analyst")
DELETE_ROLES = ("owner", "admin")
CHUNK = 1024 * 1024


def _int_env(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        value = default
    return max(low, min(value, high))


def quotas() -> dict[str, int]:
    return {
        "max_files": _int_env("CYBERSHIELD_FORENSICS_MAX_FILES", 500, 1, 100_000),
        "max_total_mb": _int_env("CYBERSHIELD_FORENSICS_MAX_TOTAL_MB", 1024, 1, 1_000_000),
        "uploads_per_hour": _int_env("CYBERSHIELD_FORENSICS_UPLOADS_PER_HOUR", 60, 1, 10_000),
        "concurrent_analyses": _int_env("CYBERSHIELD_FORENSICS_CONCURRENT", 2, 1, 20),
    }


def context(request: Request, credentials=Depends(identity.bearer), db: Session = Depends(identity.get_db)) -> Context:
    worker.ensure_started()
    return resolve_context(request, credentials, db)


def _aware(value):
    return value if value is None or value.tzinfo else value.replace(tzinfo=timezone.utc)


def _safe_name(raw: str | None) -> str:
    name = (raw or "upload").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch if ch.isprintable() and ch not in "<>\"'`" else "_" for ch in name).strip(" .") or "upload"
    return name[:255]


def _file_out(row: ForensicFile, detail: bool = False) -> dict:
    out = {
        "id": row.id, "name": row.original_name, "size": row.size, "sha256": row.sha256, "type": row.detected_type,
        "mime": row.mime, "category": row.category, "status": row.status, "error": row.error, "case_id": row.case_id,
        "uploaded_at": _aware(row.uploaded_at), "analyzed_at": _aware(row.analyzed_at), "expires_at": _aware(row.expires_at),
        "engine_version": row.engine_version,
        "risk": {"class": row.risk_class, "score": row.risk_score, "explanation": row.risk_explanation} if row.risk_class else None,
    }
    if detail:
        a = row.analysis or {}
        out.update({"metadata": a.get("metadata", {}), "warnings": a.get("warnings", []), "detected": a.get("detected"),
                    "risk_detail": a.get("risk"), "parse_failed": a.get("parse_failed"), "timed_out": a.get("timed_out", False)})
    return out


def _own(db: Session, ctx: Context, file_id: str) -> ForensicFile:
    row = db.scalar(select(ForensicFile).where(ForensicFile.id == file_id, ForensicFile.organization_id == ctx.organization_id))
    if row is None:
        raise HTTPException(404, "File not found")
    return row


def _own_case(db: Session, ctx: Context, case_id: str) -> ForensicCase:
    row = db.scalar(select(ForensicCase).where(ForensicCase.id == case_id, ForensicCase.organization_id == ctx.organization_id))
    if row is None:
        raise HTTPException(404, "Case not found")
    return row


def _note(db: Session, ctx: Context, action: str, file_id: str | None = None, detail: str | None = None) -> None:
    worker.audit(db, ctx.organization_id, action, file_id=file_id, actor=ctx.user_id, detail=detail, source_ip=ctx.source_ip)


@router.get("/policy")
def policy(ctx: Context = Depends(context)) -> dict:
    ready, reason = True, None
    try:
        storage._key()
    except storage.StorageUnavailable as exc:
        ready, reason = False, str(exc)
    mem_limit = True
    try:
        import resource  # noqa: F401
    except ImportError:
        mem_limit = False
    return {
        "engine_version": ENGINE_VERSION, "max_upload_mb": storage.max_upload_bytes() // (1024 * 1024),
        "retention_days": worker.retention_days(), "analysis_seconds": worker.analysis_seconds(), "quotas": quotas(),
        "formats": [{"type": k, "label": v[1], "extensions": list(v[2])} for k, v in formats.SUPPORTED.items()],
        "storage_ready": ready, "storage_problem": reason, "role": ctx.role,
        "can_write": ctx.role in WRITE_ROLES, "can_delete": ctx.role in DELETE_ROLES,
        "protections": ["Files are stored encrypted (AES-256-GCM)", "Analysis runs in a separate process with a time limit",
                        "Uploaded content is never executed, rendered or opened by the server",
                        "Files are not sent to any outside service",
                        "Memory limits apply in the analysis process" if mem_limit else
                        "On Windows the analysis process has a time limit and size limits, but no memory limit"],
        "not_yet": "Pixel and sample statistics, audio spectrograms, PDF object parsing, video frames, extraction and reports "
                   "are planned for later versions.",
    }


@router.post("/files", status_code=201)
async def upload(request: Request, file: UploadFile = File(...), case_id: str | None = Form(default=None),
                 analyze: bool = Form(default=False), ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    ctx.require(*WRITE_ROLES)
    limit = storage.max_upload_bytes()
    chunks, total = [], 0
    while True:
        part = await file.read(CHUNK)
        if not part:
            break
        total += len(part)
        if total > limit:
            _note(db, ctx, "upload.denied", detail="too large")
            db.commit()
            raise HTTPException(413, f"The file is larger than the {limit // (1024 * 1024)} MB limit.")
        chunks.append(part)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(400, "The file is empty.")
    name = _safe_name(file.filename)
    kind = formats.detect(data, name)
    if not kind["supported"]:
        _note(db, ctx, "upload.denied", detail=f"unsupported: {kind['type']}")
        db.commit()
        supported = ", ".join(v[1] for v in formats.SUPPORTED.values())
        raise HTTPException(415, f"{kind['label']} files are not analyzed here. Supported: {supported}.")
    if case_id:
        _own_case(db, ctx, case_id)
    q = quotas()
    count, used = db.execute(select(func.count(ForensicFile.id), func.coalesce(func.sum(ForensicFile.size), 0))
                             .where(ForensicFile.organization_id == ctx.organization_id)).one()
    recent = db.scalar(select(func.count(ForensicFile.id)).where(
        ForensicFile.organization_id == ctx.organization_id, ForensicFile.uploaded_at > utcnow() - timedelta(hours=1))) or 0
    problem = None
    if count >= q["max_files"]:
        problem = "This organization has reached its stored file limit. Delete files you no longer need."
    elif used + len(data) > q["max_total_mb"] * 1024 * 1024:
        problem = "This organization has reached its storage limit. Delete files you no longer need."
    elif recent >= q["uploads_per_hour"]:
        problem = "Too many uploads in the last hour. Try again later."
    if problem:
        _note(db, ctx, "upload.denied", detail=problem)
        db.commit()
        raise HTTPException(429, problem)
    digest = sha256(data)
    duplicate = db.scalar(select(ForensicFile.id).where(ForensicFile.organization_id == ctx.organization_id,
                                                        ForensicFile.sha256 == digest).order_by(ForensicFile.uploaded_at).limit(1))
    row = ForensicFile(organization_id=ctx.organization_id, case_id=case_id, uploaded_by=ctx.user_id, original_name=name,
                       size=len(data), sha256=digest, detected_type=kind["type"], category=kind["type"] in ("png", "jpeg", "bmp", "tiff")
                       and "image" or (kind["type"] in ("wav", "mp3", "flac") and "audio" or (kind["type"] in ("mp4", "avi") and "video" or "doc")),
                       mime=kind["mime"], supported=True, status="uploaded", storage_key="pending",
                       expires_at=utcnow() + timedelta(days=worker.retention_days()))
    db.add(row)
    db.flush()
    try:
        row.storage_key = await run_in_threadpool(storage.put, ctx.organization_id, row.id, data)
    except storage.StorageUnavailable as exc:
        db.rollback()
        raise HTTPException(503, str(exc)) from exc
    _note(db, ctx, "file.uploaded", file_id=row.id, detail=f"{kind['type']}, {len(data)} bytes")
    if analyze:
        row.status = "queued"
    db.commit()
    if analyze:
        worker.submit(row.id)
    out = _file_out(row)
    out["duplicate_of"] = duplicate if duplicate != row.id else None
    out["extension_note"] = None if kind["extension_matches"] else (
        f"The name ends in .{kind['extension']}, but the content is {kind['label']}.")
    return out


@router.post("/files/{file_id}/analyze", status_code=202)
def analyze(file_id: str, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    ctx.require(*WRITE_ROLES)
    row = _own(db, ctx, file_id)
    if row.status in ("queued", "analyzing"):
        raise HTTPException(409, "This file is already being analyzed.")
    active = db.scalar(select(func.count(ForensicFile.id)).where(
        ForensicFile.organization_id == ctx.organization_id, ForensicFile.status.in_(("queued", "analyzing")))) or 0
    if active >= quotas()["concurrent_analyses"]:
        _note(db, ctx, "analysis.denied", file_id=row.id, detail="concurrent limit")
        db.commit()
        raise HTTPException(429, "Too many analyses are running. Wait for one to finish.")
    row.status, row.error = "queued", None
    _note(db, ctx, "analysis.requested", file_id=row.id)
    db.commit()
    worker.submit(row.id)
    return _file_out(row)


@router.post("/files/{file_id}/cancel", status_code=202)
def cancel(file_id: str, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    ctx.require(*WRITE_ROLES)
    row = _own(db, ctx, file_id)
    if row.status not in ("queued", "analyzing"):
        raise HTTPException(409, "This file is not being analyzed.")
    worker.request_cancel(row.id)
    _note(db, ctx, "analysis.cancel_requested", file_id=row.id)
    db.commit()
    return _file_out(row)


@router.get("/files")
def list_files(q: str | None = Query(default=None, max_length=100), status: str | None = None, category: str | None = None,
               risk: str | None = None, case_id: str | None = None, page: int = Query(default=1, ge=1, le=10_000),
               page_size: int = Query(default=20, ge=1, le=100), ctx: Context = Depends(context),
               db: Session = Depends(identity.get_db)) -> dict:
    where = [ForensicFile.organization_id == ctx.organization_id]
    if status:
        where.append(ForensicFile.status == status)
    if category:
        where.append(ForensicFile.category == category)
    if risk:
        where.append(ForensicFile.risk_class == risk)
    if case_id:
        where.append(ForensicFile.case_id == case_id)
    if q:
        needle = re.sub(r"([%_\\])", r"\\\1", q.strip())  # search for the characters themselves, never as wildcards
        if needle:
            where.append(or_(ForensicFile.original_name.ilike(f"%{needle}%", escape="\\"),
                             ForensicFile.sha256.like(f"{needle.lower()}%", escape="\\")))
    total = db.scalar(select(func.count(ForensicFile.id)).where(*where))
    rows = db.scalars(select(ForensicFile).where(*where).order_by(ForensicFile.uploaded_at.desc(), ForensicFile.id)
                      .offset((page - 1) * page_size).limit(page_size)).all()
    return {"items": [_file_out(r) for r in rows], "total": total, "page": page, "page_size": page_size}


@router.get("/files/{file_id}")
def get_file(file_id: str, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    row = _own(db, ctx, file_id)
    out = _file_out(row, detail=True)
    counts = dict(db.execute(select(ForensicFinding.severity, func.count()).where(ForensicFinding.file_id == row.id)
                             .group_by(ForensicFinding.severity)).all())
    out["finding_counts"] = counts
    return out


@router.get("/files/{file_id}/findings")
def findings(file_id: str, severity: str | None = None, category: str | None = None, ctx: Context = Depends(context),
             db: Session = Depends(identity.get_db)) -> dict:
    row = _own(db, ctx, file_id)
    where = [ForensicFinding.file_id == row.id, ForensicFinding.organization_id == ctx.organization_id]
    if severity:
        where.append(ForensicFinding.severity == severity)
    if category:
        where.append(ForensicFinding.category == category)
    items = db.scalars(select(ForensicFinding).where(*where).order_by(ForensicFinding.position)).all()
    return {"items": [{"id": f.id, "code": f.code, "name": f.name, "category": f.category, "severity": f.severity,
                       "confidence": f.confidence, "method": f.method, "offset": f.offset, "length": f.length,
                       "evidence": f.evidence, "explanation": f.explanation, "limitations": f.limitations,
                       "recommendation": f.recommendation} for f in items], "total": len(items)}


@router.get("/files/{file_id}/embedded")
def embedded(file_id: str, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    row = _own(db, ctx, file_id)
    items = db.scalars(select(EmbeddedItem).where(EmbeddedItem.file_id == row.id, EmbeddedItem.organization_id == ctx.organization_id)
                       .order_by(EmbeddedItem.offset)).all()
    return {"items": [{"id": e.id, "kind": e.kind, "offset": e.offset, "size": e.size, "size_known": e.size_known,
                       "sha256": e.sha256, "confidence": e.confidence, "location": e.location, "validation": e.validation,
                       "extraction_status": e.extraction_status} for e in items], "total": len(items),
            "note": "Nothing has been extracted or opened. Extraction is a separate, deliberate step that is not available yet."}


@router.get("/files/{file_id}/structure")
def structure(file_id: str, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    row = _own(db, ctx, file_id)
    a = row.analysis or {}
    return {"size": row.size, "regions": a.get("regions", []), "entropy_profile": a.get("entropy_profile", []),
            "truncated": a.get("truncated", False)}


def _bytes_for(db: Session, ctx: Context, file_id: str, action: str, detail: str) -> tuple[ForensicFile, bytes]:
    ctx.require(*WRITE_ROLES)
    row = _own(db, ctx, file_id)
    try:
        data = storage.get(ctx.organization_id, row.id)
    except storage.StorageUnavailable as exc:
        raise HTTPException(503, str(exc)) from exc
    except storage.StorageCorrupt as exc:
        raise HTTPException(410, str(exc)) from exc
    _note(db, ctx, action, file_id=row.id, detail=detail)
    db.commit()
    return row, data


@router.get("/files/{file_id}/hex")
def hex_view(file_id: str, offset: int = Query(default=0, ge=0), length: int = Query(default=512, ge=1, le=hexview.MAX_READ),
             ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    row, data = _bytes_for(db, ctx, file_id, "file.hex_read", f"offset {offset}, length {length}")
    return hexview.dump(data, offset, length, (row.analysis or {}).get("regions", []))


@router.get("/files/{file_id}/search")
def search(file_id: str, query: str = Query(min_length=1, max_length=130), mode: str = Query(default="text", pattern="^(text|hex)$"),
           ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    row, data = _bytes_for(db, ctx, file_id, "file.searched", f"{mode} search, {len(query)} characters")
    try:
        return hexview.search(data, query, mode)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.delete("/files/{file_id}", status_code=204)
def delete_file(file_id: str, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> None:
    ctx.require(*DELETE_ROLES)
    row = _own(db, ctx, file_id)
    if row.status in ("queued", "analyzing"):
        raise HTTPException(409, "Cancel the analysis before deleting the file.")
    _note(db, ctx, "file.deleted", file_id=row.id, detail=clean(row.original_name, 120))
    worker.remove_file(db, row)
    db.commit()


@router.get("/statistics")
def statistics(ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    org = ForensicFile.organization_id == ctx.organization_id
    def grouped(column):
        return {k or "none": v for k, v in db.execute(select(column, func.count()).where(org).group_by(column)).all()}
    total, size = db.execute(select(func.count(ForensicFile.id), func.coalesce(func.sum(ForensicFile.size), 0)).where(org)).one()
    sev = dict(db.execute(select(ForensicFinding.severity, func.count()).where(ForensicFinding.organization_id == ctx.organization_id)
                          .group_by(ForensicFinding.severity)).all())
    day = db.scalar(select(func.count(ForensicFile.id)).where(org, ForensicFile.uploaded_at > utcnow() - timedelta(days=1)))
    return {"files": total, "bytes": int(size), "last_24h": day, "by_status": grouped(ForensicFile.status),
            "by_category": grouped(ForensicFile.category), "by_risk": grouped(ForensicFile.risk_class), "findings_by_severity": sev}


class CaseBody(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)


class NoteBody(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class AssignBody(BaseModel):
    case_id: str | None = None


@router.get("/cases")
def list_cases(ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    rows = db.scalars(select(ForensicCase).where(ForensicCase.organization_id == ctx.organization_id)
                      .order_by(ForensicCase.created_at.desc())).all()
    counts = dict(db.execute(select(ForensicFile.case_id, func.count()).where(
        ForensicFile.organization_id == ctx.organization_id, ForensicFile.case_id.is_not(None)).group_by(ForensicFile.case_id)).all())
    return {"items": [{"id": c.id, "name": c.name, "description": c.description, "status": c.status,
                       "created_at": _aware(c.created_at), "files": counts.get(c.id, 0)} for c in rows]}


@router.post("/cases", status_code=201)
def create_case(body: CaseBody, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    ctx.require(*WRITE_ROLES)
    row = ForensicCase(organization_id=ctx.organization_id, name=clean(body.name, 120), created_by=ctx.user_id,
                       description=clean(body.description, 1000) if body.description else None)
    db.add(row)
    db.flush()
    _note(db, ctx, "case.created", detail=row.name)
    db.commit()
    return {"id": row.id, "name": row.name, "description": row.description, "status": row.status, "files": 0,
            "created_at": _aware(row.created_at)}


@router.get("/cases/{case_id}")
def get_case(case_id: str, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    case = _own_case(db, ctx, case_id)
    files = db.scalars(select(ForensicFile).where(ForensicFile.case_id == case.id, ForensicFile.organization_id == ctx.organization_id)
                       .order_by(ForensicFile.uploaded_at.desc())).all()
    notes = db.scalars(select(CaseNote).where(CaseNote.case_id == case.id, CaseNote.organization_id == ctx.organization_id)
                       .order_by(CaseNote.created_at.desc())).all()
    return {"id": case.id, "name": case.name, "description": case.description, "status": case.status,
            "created_at": _aware(case.created_at), "files": [_file_out(f) for f in files],
            "notes": [{"id": n.id, "text": n.text, "created_at": _aware(n.created_at)} for n in notes]}


@router.post("/cases/{case_id}/notes", status_code=201)
def add_note(case_id: str, body: NoteBody, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    ctx.require(*WRITE_ROLES)
    case = _own_case(db, ctx, case_id)
    note = CaseNote(organization_id=ctx.organization_id, case_id=case.id, author_user_id=ctx.user_id, text=clean(body.text, 4000))
    db.add(note)
    _note(db, ctx, "case.note_added", detail=case.name)
    db.commit()
    return {"id": note.id, "text": note.text, "created_at": _aware(note.created_at)}


@router.post("/files/{file_id}/assign")
def assign(file_id: str, body: AssignBody, ctx: Context = Depends(context), db: Session = Depends(identity.get_db)) -> dict:
    ctx.require(*WRITE_ROLES)
    row = _own(db, ctx, file_id)
    if body.case_id:
        _own_case(db, ctx, body.case_id)
    row.case_id = body.case_id
    _note(db, ctx, "file.assigned", file_id=row.id, detail=body.case_id or "no case")
    db.commit()
    return _file_out(row)


@router.get("/audit")
def audit_log(limit: int = Query(default=50, ge=1, le=200), ctx: Context = Depends(context),
              db: Session = Depends(identity.get_db)) -> dict:
    ctx.require(*DELETE_ROLES)
    rows = db.scalars(select(ForensicAudit).where(ForensicAudit.organization_id == ctx.organization_id)
                      .order_by(ForensicAudit.created_at.desc()).limit(limit)).all()
    return {"items": [{"id": r.id, "action": r.action, "file_id": r.file_id, "detail": r.detail,
                       "created_at": _aware(r.created_at)} for r in rows]}
