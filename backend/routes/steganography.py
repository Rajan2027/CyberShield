"""Steganography Studio: hide a file in an image, take it back out, and inspect an image for hidden data."""
from __future__ import annotations

import hashlib
import re
from pathlib import PurePosixPath, PureWindowsPath

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from starlette.concurrency import run_in_threadpool

from backend import stego
from backend.routes.common import MAX_UPLOAD_BYTES, read_upload

router = APIRouter(prefix="/api/stego", tags=["steganography"])

_TEXT_PREVIEW_LIMIT = 20_000
_UNSAFE_NAME = re.compile(r"[^\w.\- ]+")


def _safe_name(name: str, fallback: str) -> str:
    """A file name that cannot carry a path: keep the last component and replace unusual characters."""
    last = PureWindowsPath(PurePosixPath(name or "").name).name
    cleaned = _UNSAFE_NAME.sub("_", last).strip(" .")[:120]
    return cleaned or fallback


async def _call(fn, *args, **kwargs):
    try:
        return await run_in_threadpool(fn, *args, **kwargs)
    except stego.StegoError as exc:
        raise HTTPException(400, str(exc)) from exc


def _password(value: str) -> str:
    if len(value) > 1024:
        raise HTTPException(400, "The password is longer than 1024 characters.")
    return value


@router.post("/capacity")
async def capacity(file: UploadFile = File(...)):
    data = await read_upload(file)
    img, fmt = await _call(stego.open_image, data)
    sizes = {str(b): stego.capacity(img.width, img.height, b) for b in stego.BITS_ALLOWED}
    sealed = {str(b): stego.capacity(img.width, img.height, b, encrypted=True) for b in stego.BITS_ALLOWED}
    notes = []
    if fmt == "JPEG":
        notes.append("This is a JPEG. You can hide data in it, but the result is saved as a PNG: JPEG compression "
                     "would destroy the hidden bits.")
    return {"format": fmt, "width": img.width, "height": img.height, "capacity_bytes": sizes,
            "capacity_bytes_with_password": sealed, "max_payload_bytes": stego.MAX_PAYLOAD, "notes": notes}


@router.post("/embed")
async def embed(file: UploadFile = File(...), message: str = Form(""), payload: UploadFile | None = File(None),
                password: str = Form(""), bits: int = Form(1)):
    cover = await read_upload(file)
    if payload is not None and payload.filename:
        data = await read_upload(payload, stego.MAX_PAYLOAD)
        name = _safe_name(payload.filename, "hidden.bin")
    else:
        data, name = message.encode("utf-8"), "message.txt"
    result = await _call(stego.embed, cover, data, name, _password(password), bits)
    png = result.pop("png")
    result["name"] = name
    return {"filename": "stego.png", "mime": "image/png", "base64": stego.b64(png), "summary": result,
            "notes": ["Keep the file as PNG. Re-saving as JPEG, or uploading to a site that re-compresses images, "
                      "destroys the hidden data.",
                      "Hiding is not encryption. Without a password, anyone who knows to look can read it."
                      if not result["encrypted"] else
                      "The data is sealed with AES-256-GCM. Without the password it cannot be read, but the image "
                      "still shows that something is hidden in it."]}


@router.post("/extract")
async def extract(file: UploadFile = File(...), password: str = Form(""), bits: int | None = Form(None)):
    image = await read_upload(file, MAX_UPLOAD_BYTES)
    result = await _call(stego.extract, image, _password(password), bits)
    data = result["data"]
    text = None
    try:
        decoded = data[:_TEXT_PREVIEW_LIMIT].decode("utf-8")
        if all(c.isprintable() or c in "\n\r\t" for c in decoded):
            text = decoded
    except UnicodeDecodeError:
        pass
    name = _safe_name(result["name"], "hidden.bin")
    return {"name": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "text": text,
            "text_truncated": text is not None and len(data) > _TEXT_PREVIEW_LIMIT,
            "password_protected": result["encrypted"], "bits_per_channel": result["bits"],
            "mime": "application/octet-stream", "base64": stego.b64(data)}


@router.post("/analyze")
async def analyze(file: UploadFile = File(...)):
    data = await read_upload(file)
    report = await _call(stego.analyze, data)
    plane = report.pop("low_bit_plane_png")
    report["low_bit_plane"] = {"mime": "image/png", "base64": stego.b64(plane),
                               "caption": "Low bit of each colour sample, top-left 512 by 512 pixels. "
                                          "Hidden data shows as noise at the top, where hiding starts."}
    return report
