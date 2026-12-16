"""Limits and helpers shared by the tool routers."""
from __future__ import annotations

from fastapi import HTTPException, UploadFile

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_TEXT_BYTES = 5 * 1024 * 1024
MAX_ZIP_FILES = 200


async def read_upload(file: UploadFile, limit: int = MAX_UPLOAD_BYTES) -> bytes:
    """Read an upload fully, refusing anything over ``limit`` bytes (HTTP 413)."""
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"{file.filename or 'upload'} is larger than {limit // (1024 * 1024)} MiB.")
    return data
