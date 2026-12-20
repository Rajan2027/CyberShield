"""Encrypted storage for uploaded files.

Each file is written under a generated name, never the uploaded one, and encrypted with AES-256-GCM. The
organization and file id are bound into the ciphertext, so a file copied into another organization's folder
fails to decrypt. The server never opens, renders or runs a stored file.
"""
from __future__ import annotations

import base64
import os
import re
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.control_plane import identity

MAGIC = b"CSF1"
_SAFE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


class StorageUnavailable(RuntimeError):
    """No encryption key is configured in production."""


class StorageCorrupt(RuntimeError):
    """A stored file cannot be decrypted: it was changed, moved or the key is wrong."""


def base_dir() -> Path:
    path = Path(os.environ.get("CYBERSHIELD_FORENSICS_DIR", "data/forensics")).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def max_upload_bytes() -> int:
    try:
        mb = int(os.environ.get("CYBERSHIELD_FORENSICS_MAX_MB", "25"))
    except ValueError:
        mb = 25
    return max(1, min(mb, 100)) * 1024 * 1024


def _key() -> bytes:
    configured = os.environ.get("CYBERSHIELD_FORENSICS_KEY", "").strip()
    if configured:
        try:
            raw = base64.urlsafe_b64decode(configured + "=" * (-len(configured) % 4))
        except ValueError as exc:
            raise StorageUnavailable("CYBERSHIELD_FORENSICS_KEY is not valid base64.") from exc
        if len(raw) != 32:
            raise StorageUnavailable("CYBERSHIELD_FORENSICS_KEY must decode to 32 bytes.")
        return raw
    if identity.is_production():
        raise StorageUnavailable("Set CYBERSHIELD_FORENSICS_KEY before using the analyzer in production.")
    key_file = base_dir() / ".key"
    if not key_file.exists():
        key_file.write_bytes(secrets.token_bytes(32))
        try:
            key_file.chmod(0o600)
        except OSError:
            pass
    raw = key_file.read_bytes()
    if len(raw) != 32:
        raise StorageUnavailable("The local key file is damaged.")
    return raw


def new_key() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def _path(org: str, file_id: str) -> Path:
    if not _SAFE.fullmatch(org) or org in (".", "..") or not _SAFE.fullmatch(file_id) or file_id in (".", ".."):
        raise ValueError("Invalid storage identifier.")
    base = base_dir()
    path = (base / org / f"{file_id}.csf").resolve()
    if not path.is_relative_to(base):
        raise ValueError("Invalid storage path.")
    return path


def _aad(org: str, file_id: str) -> bytes:
    return f"{org}:{file_id}".encode()


def put(org: str, file_id: str, data: bytes) -> str:
    path = _path(org, file_id)
    key = _key()
    path.parent.mkdir(parents=True, exist_ok=True)
    nonce = secrets.token_bytes(12)
    blob = MAGIC + nonce + AESGCM(key).encrypt(nonce, data, _aad(org, file_id))
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(blob)
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return f"{org}/{file_id}.csf"


def get(org: str, file_id: str) -> bytes:
    path = _path(org, file_id)
    key = _key()
    try:
        blob = path.read_bytes()
    except FileNotFoundError as exc:
        raise StorageCorrupt("The stored file is missing.") from exc
    if blob[:4] != MAGIC or len(blob) < 32:
        raise StorageCorrupt("The stored file is not in the expected format.")
    try:
        return AESGCM(key).decrypt(blob[4:16], blob[16:], _aad(org, file_id))
    except InvalidTag as exc:
        raise StorageCorrupt("The stored file failed its integrity check.") from exc


def delete(org: str, file_id: str) -> None:
    try:
        _path(org, file_id).unlink(missing_ok=True)
    except (OSError, ValueError):
        pass
