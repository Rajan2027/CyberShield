"""Public-key toolkit, signature and file-integrity adapters over backend/pki.py."""
from __future__ import annotations

import hashlib

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from backend import pki
from backend.control_plane import identity
from backend.routes.common import MAX_UPLOAD_BYTES, read_upload

router = APIRouter(prefix="/api", tags=["pki and signatures"])


def _refuse_private_keys_in_production() -> None:
    if identity.is_production():
        raise HTTPException(403, "Operations on private keys are disabled on a shared production server. "
                                 "Run CyberShield locally so a private key never leaves your machine.")


def _run(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except pki.PkiError as exc:
        raise HTTPException(400, str(exc)) from exc


class KeypairBody(BaseModel):
    algorithm: str = "ed25519"
    passphrase: str | None = Field(default=None, max_length=1024)


@router.post("/pki/keypair")
def keypair(body: KeypairBody):
    _refuse_private_keys_in_production()
    return _run(pki.generate_keypair, body.algorithm, body.passphrase or None)


class InspectBody(BaseModel):
    pem: str = Field(max_length=pki._PEM_LIMIT * 2)
    passphrase: str | None = Field(default=None, max_length=1024)


@router.post("/pki/inspect")
def inspect(body: InspectBody):
    return _run(pki.inspect_key, body.pem, body.passphrase or None)


class CertificateBody(BaseModel):
    pem: str = Field(max_length=pki._PEM_LIMIT * 2)


@router.post("/pki/certificate")
def certificate(body: CertificateBody):
    return _run(pki.parse_certificate, body.pem)


class EncryptBody(BaseModel):
    public_key_pem: str = Field(max_length=pki._PEM_LIMIT * 2)
    message: str = Field(max_length=4096)


@router.post("/pki/encrypt")
def encrypt(body: EncryptBody):
    return _run(pki.rsa_encrypt, body.public_key_pem, body.message)


class DecryptBody(BaseModel):
    private_key_pem: str = Field(max_length=pki._PEM_LIMIT * 2)
    ciphertext_b64: str = Field(max_length=16384)
    passphrase: str | None = Field(default=None, max_length=1024)


@router.post("/pki/decrypt")
def decrypt(body: DecryptBody):
    _refuse_private_keys_in_production()
    return _run(pki.rsa_decrypt, body.private_key_pem, body.ciphertext_b64, body.passphrase or None)


async def _document(file: UploadFile | None, text: str | None) -> bytes:
    if file is not None and file.filename:
        return await read_upload(file, MAX_UPLOAD_BYTES)
    if text:
        return text.encode("utf-8")
    raise HTTPException(400, "Provide a document: upload a file or enter text.")


@router.post("/signature/sign")
async def sign(private_key_pem: str = Form(...), passphrase: str | None = Form(None),
               file: UploadFile | None = File(None), text: str | None = Form(None)):
    _refuse_private_keys_in_production()
    data = await _document(file, text)
    return _run(pki.sign, private_key_pem, data, passphrase or None)


@router.post("/signature/verify")
async def verify(public_key_pem: str = Form(...), signature_b64: str = Form(...),
                 file: UploadFile | None = File(None), text: str | None = Form(None)):
    data = await _document(file, text)
    return _run(pki.verify, public_key_pem, data, signature_b64)


@router.post("/integrity/file")
async def integrity_file(file: UploadFile = File(...), expected: str | None = Form(None)):
    data = await read_upload(file, MAX_UPLOAD_BYTES)
    result = _run(pki.hash_bytes, data, (expected or "").strip() or None)
    return {"filename": file.filename, "size_bytes": len(data), **result}


@router.post("/integrity/compare")
async def integrity_compare(file_a: UploadFile = File(...), file_b: UploadFile = File(...)):
    a = await read_upload(file_a, MAX_UPLOAD_BYTES)
    b = await read_upload(file_b, MAX_UPLOAD_BYTES)
    digest_a, digest_b = hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest()
    return {"identical": digest_a == digest_b, "sha256_a": digest_a, "sha256_b": digest_b,
            "size_a": len(a), "size_b": len(b), "name_a": file_a.filename, "name_b": file_b.filename}
