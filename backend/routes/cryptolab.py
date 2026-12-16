"""Cryptography Lab adapters: classical ciphers, cryptanalysis, toy attack demos and the technique library."""
from __future__ import annotations

import json
import os
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

import backend.routes  # noqa: F401  (vendor sys.path)
from backend.routes.common import MAX_TEXT_BYTES
from cryptolab import registry
from cryptolab.breakers import crack_caesar, crack_repeating_xor, crack_vigenere
from cryptolab.classical import (caesar_decrypt, caesar_encrypt, make_substitution_key, substitution_decrypt,
                                 substitution_encrypt, vigenere_decrypt, vigenere_encrypt)
from cryptolab.freq_analysis import chi_squared_stat, index_of_coincidence, letter_frequencies
from cryptolab.length_extension import VulnerableMac, forge_length_extension
from cryptolab.modern import CipherError as LabCipherError
from cryptolab.padding_oracle import PaddingOracleService, decrypt_with_oracle
from cryptolab.sha256_pure import sha256 as pure_sha256

router = APIRouter(prefix="/api/cryptolab", tags=["cryptolab"])

_TOY = "Educational toy construction. Do not use it to protect real data."
_TEXT = Field(default="", max_length=MAX_TEXT_BYTES)


def _bad(exc: Exception) -> HTTPException:
    return HTTPException(422, str(exc) or "Invalid input")


class ClassicalBody(BaseModel):
    cipher: str = "caesar"
    operation: str = "encrypt"
    text: str = _TEXT
    shift: int = Field(3, ge=-1_000_000, le=1_000_000)
    key: str | None = Field(default=None, max_length=4096)


@router.post("/classical")
def classical(body: ClassicalBody):
    cipher, op = body.cipher.lower(), body.operation.lower()
    if op not in {"encrypt", "decrypt"}:
        raise HTTPException(422, "operation must be encrypt or decrypt.")
    try:
        if cipher == "caesar":
            fn = caesar_encrypt if op == "encrypt" else caesar_decrypt
            result = fn(body.text, body.shift)
        elif cipher == "vigenere":
            fn = vigenere_encrypt if op == "encrypt" else vigenere_decrypt
            result = fn(body.text, body.key or "")
        else:
            raise HTTPException(422, "cipher must be caesar or vigenere. Use /api/cryptolab/run for the full library.")
    except ValueError as exc:
        raise _bad(exc) from exc
    return {"cipher": cipher, "operation": op, "result": result, "warning": _TOY}


class CiphertextBody(BaseModel):
    # The page posts the text it wants broken as ``digest``; ``ciphertext`` and ``text`` are accepted too.
    digest: str | None = Field(default=None, max_length=MAX_TEXT_BYTES)
    ciphertext: str | None = Field(default=None, max_length=MAX_TEXT_BYTES)
    text: str | None = Field(default=None, max_length=MAX_TEXT_BYTES)
    max_key_len: int = Field(20, ge=1, le=100)

    def value(self) -> str:
        value = next((v for v in (self.ciphertext, self.digest, self.text) if v is not None), "")
        if not value.strip():
            raise HTTPException(422, "Provide the ciphertext to analyse.")
        return value


@router.post("/break-caesar")
def break_caesar(body: CiphertextBody):
    best = crack_caesar(body.value())
    return {"shift": best.shift, "plaintext": best.plaintext, "score": round(best.score, 3),
            "method": "chi-squared fit against English letter frequencies"}


@router.post("/break-vigenere")
def break_vigenere(body: CiphertextBody):
    best = crack_vigenere(body.value(), body.max_key_len)
    return {"key": best.key, "key_length": best.key_length, "plaintext": best.plaintext,
            "method": "index of coincidence for the key length, then per-column frequency analysis"}


class XorBody(BaseModel):
    ciphertext_hex: str = Field(max_length=MAX_TEXT_BYTES)
    max_key_len: int = Field(40, ge=1, le=200)


@router.post("/break-xor")
def break_xor(body: XorBody):
    try:
        data = bytes.fromhex("".join(body.ciphertext_hex.split()))
    except ValueError as exc:
        raise HTTPException(422, "ciphertext_hex must be hexadecimal.") from exc
    if len(data) < 2:
        raise HTTPException(422, "Provide at least two bytes of ciphertext.")
    best = crack_repeating_xor(data, body.max_key_len)
    return {"key_hex": best.key.hex(), "key_length": best.key_length,
            "plaintext": best.plaintext.decode("utf-8", errors="replace"), "plaintext_hex": best.plaintext.hex(),
            "method": "Hamming-distance key length, then single-byte frequency analysis per column"}


class SubstitutionBody(BaseModel):
    text: str = _TEXT
    cipher_alphabet: str = Field(max_length=256)
    operation: str = "encrypt"


@router.post("/substitution")
def substitution(body: SubstitutionBody):
    if body.operation not in {"encrypt", "decrypt"}:
        raise HTTPException(422, "operation must be encrypt or decrypt.")
    try:
        key = make_substitution_key(body.cipher_alphabet)
    except ValueError as exc:
        raise _bad(exc) from exc
    fn = substitution_encrypt if body.operation == "encrypt" else substitution_decrypt
    return {"operation": body.operation, "result": fn(body.text, key), "warning": _TOY}


class TextBody(BaseModel):
    text: str = _TEXT


@router.post("/frequency")
def frequency(body: TextBody):
    freqs = letter_frequencies(body.text)
    return {"frequencies": freqs, "index_of_coincidence": round(index_of_coincidence(body.text), 5),
            "chi_squared_vs_english": round(chi_squared_stat(body.text), 3),
            "note": "English prose has an index of coincidence near 0.067; random letters sit near 0.038."}


@router.post("/sha256")
def pure_sha(body: TextBody):
    digest = pure_sha256(body.text.encode("utf-8")).hex()
    return {"algorithm": "sha256", "digest": digest, "implementation": "pure Python, for study"}


class OracleBody(BaseModel):
    message: str = Field("", max_length=4096)


@router.post("/demo-padding-oracle")
def demo_padding_oracle(body: OracleBody):
    """Recovers a message using only a valid/invalid padding oracle on a toy server with a fresh random key."""
    if not body.message:
        raise HTTPException(422, "Provide a short message.")
    oracle = PaddingOracleService(os.urandom(16))
    iv = os.urandom(16)
    ciphertext = oracle.encrypt(body.message.encode("utf-8"), iv)
    recovered = decrypt_with_oracle(oracle, iv, ciphertext)
    return {"iv_hex": iv.hex(), "ciphertext_hex": ciphertext.hex(), "recovered": recovered.decode("utf-8", errors="replace"),
            "explanation": "The attacker never saw the key. One yes/no answer per guess (is the padding valid?) was enough.",
            "warning": _TOY}


class LengthBody(BaseModel):
    message: str = Field(max_length=4096)
    suffix: str = Field(max_length=4096)
    secret_length: int = Field(16, ge=1, le=256)


@router.post("/demo-length-extension")
def demo_length_extension(body: LengthBody):
    server = VulnerableMac(os.urandom(body.secret_length))
    original = body.message.encode("utf-8")
    mac = server.tag(original)
    forged = forge_length_extension(original, mac, body.suffix.encode("utf-8"), body.secret_length)
    return {"original_mac": mac.hex(), "forged_message_hex": forged.message.hex(), "forged_mac": forged.mac.hex(),
            "verified": server.verify(forged.message, forged.mac),
            "explanation": "SHA256(secret + message) lets anyone append data and extend the tag without the secret. Use HMAC.",
            "warning": _TOY}


@router.get("/catalog")
def catalog():
    return registry.catalog()


@router.post("/run")
async def run_technique(request: Request):
    import backend.main as main  # resolved at call time so the limits can be tuned and tested

    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > main.LAB_MAX_BODY:
        raise HTTPException(413, "Request body is too large.")
    size, chunks = 0, []
    async for chunk in request.stream():
        size += len(chunk)
        if size > main.LAB_MAX_BODY:
            raise HTTPException(413, "Request body is too large.")
        chunks.append(chunk)
    try:
        payload: Any = json.loads(b"".join(chunks))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(400, "The request body must be valid JSON.") from exc
    if not isinstance(payload, dict):
        raise HTTPException(400, "The request body must be a JSON object.")
    technique, params = payload.get("technique"), payload.get("params", {})
    if not isinstance(technique, str) or not technique:
        raise HTTPException(400, "technique is required.")
    if not isinstance(params, dict):
        raise HTTPException(400, "params must be an object.")
    if not main.LAB_SLOTS.acquire(blocking=False):
        raise HTTPException(429, "The lab is busy. Try again in a moment.", headers={"Retry-After": "2"})
    try:
        return await run_in_threadpool(registry.run, technique, params)
    except LabCipherError as exc:
        raise HTTPException(400, str(exc) or "The technique could not be run.") from exc
    finally:
        main.LAB_SLOTS.release()
