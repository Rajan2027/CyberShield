"""Cryptographic primitives for the customer-side CyberShield agent protocol.

This module deliberately contains no process/shell execution capability. Jobs are
signed JSON envelopes describing a small, typed set of security operations.
"""
from __future__ import annotations

import base64
import json
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(value: str) -> bytes:
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("Invalid base64 value")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def generate_agent_keypair() -> tuple[str, str]:
    """Return (private_key_b64, public_key_b64), raw Ed25519 key bytes."""
    private = Ed25519PrivateKey.generate()
    private_raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                        serialization.NoEncryption())
    public_raw = private.public_key().public_bytes(serialization.Encoding.Raw,
                                                    serialization.PublicFormat.Raw)
    return b64e(private_raw), b64e(public_raw)


def sign_agent_payload(private_key_b64: str, payload: dict[str, Any]) -> str:
    private = Ed25519PrivateKey.from_private_bytes(b64d(private_key_b64))
    return b64e(private.sign(canonical_json(payload)))


def verify_agent_payload(public_key_b64: str, payload: dict[str, Any], signature_b64: str) -> bool:
    try:
        public = Ed25519PublicKey.from_public_bytes(b64d(public_key_b64))
        public.verify(b64d(signature_b64), canonical_json(payload))
        return True
    except (ValueError, InvalidSignature, TypeError):
        return False


def verify_signed_job(envelope: dict[str, Any], control_plane_public_key_b64: str, *,
                      expected_agent_id: str, expected_organization_id: str,
                      now: int | None = None, allowed_capabilities: set[str] | None = None) -> dict[str, Any]:
    """Verify signature, scope, expiry and capability before any local execution."""
    if not isinstance(envelope, dict) or set(envelope) != {
        "job_id", "agent_id", "organization_id", "capability", "payload",
        "issued_at", "expires_at", "nonce", "signature"
    }:
        raise ValueError("Malformed job envelope")
    unsigned = {k: v for k, v in envelope.items() if k != "signature"}
    if not verify_agent_payload(control_plane_public_key_b64, unsigned, envelope["signature"]):
        raise ValueError("Invalid job signature")
    if envelope["agent_id"] != expected_agent_id or envelope["organization_id"] != expected_organization_id:
        raise ValueError("Job is not addressed to this agent and organization")
    current = int(time.time() if now is None else now)
    if not isinstance(envelope["issued_at"], int) or not isinstance(envelope["expires_at"], int):
        raise ValueError("Invalid job timestamps")
    if envelope["issued_at"] > current + 30 or envelope["expires_at"] <= current:
        raise ValueError("Job is not currently valid")
    if envelope["expires_at"] <= envelope["issued_at"] or envelope["expires_at"] - envelope["issued_at"] > 3600:
        raise ValueError("Job validity window is invalid")
    if allowed_capabilities is not None and envelope["capability"] not in allowed_capabilities:
        raise ValueError("Capability is disabled by local agent policy")
    if not isinstance(envelope["payload"], dict) or len(canonical_json(envelope["payload"])) > 16_384:
        raise ValueError("Job payload is invalid or too large")
    # The agent applies its own deny-by-default capability schema even when the
    # control plane has already validated the request. Never trust remote policy.
    from backend.agent.policy import validate_capability_payload
    validate_capability_payload(envelope["capability"], envelope["payload"])
    return unsigned
