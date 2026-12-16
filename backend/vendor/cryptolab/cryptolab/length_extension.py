"""A working SHA-256 length-extension attack against a naive secret-prefix MAC
construction: `MAC = SHA256(secret || message)`.

This construction looks reasonable - "only someone who knows the secret could
have produced this hash" - but Merkle-Damgard hash functions (SHA-256 among
them) are built by chaining a compression function over fixed-size blocks, and
a digest *is* the function's full internal state after the last block. Anyone
who has a valid (message, mac) pair, and knows (or can guess) the secret's
length, can resume hashing from that state and compute a valid MAC for
`secret || message || padding || attacker_suffix` - without ever learning the
secret. `VulnerableMac` plays the server that trusts this construction;
`forge_length_extension` plays the attacker, using only `sha256_pure`.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .sha256_pure import digest_to_state, sha256_from_state, sha256_padding


class VulnerableMac:
    """A server-side stand-in: holds a secret the caller never sees, and
    authenticates messages as `SHA256(secret + message)`. This is the exact
    "secret-prefix" MAC construction real systems have shipped (and that NIST's
    own SHA-256 FAQ warns against for this reason) - use HMAC instead, which
    this file does NOT attack, because HMAC's nested construction is specifically
    designed to defeat length extension."""

    def __init__(self, secret: bytes):
        self._secret = secret

    def tag(self, message: bytes) -> bytes:
        return hashlib.sha256(self._secret + message).digest()

    def verify(self, message: bytes, mac: bytes) -> bool:
        return self.tag(message) == mac


@dataclass
class ForgedMessage:
    message: bytes  # secret || original_message || glue_padding || suffix, minus the secret
    mac: bytes


def forge_length_extension(original_message: bytes, original_mac: bytes,
                            suffix: bytes, secret_length: int) -> ForgedMessage:
    """Given a valid (original_message, original_mac) pair produced by
    `VulnerableMac.tag` under a secret of `secret_length` bytes (a value the
    attacker must know or guess - it is NOT otherwise derived here), forges a
    new message/MAC pair that a server checking `VulnerableMac.verify` will
    accept, *without* the secret ever being known to this function.

    The trick: `original_mac` already IS the compression function's internal
    state after processing `secret || original_message || glue`, where `glue`
    is whatever padding SHA-256 appended to reach a block boundary. Resuming
    the hash from that state over `suffix` computes
    `SHA256(secret || original_message || glue || suffix)` - a valid MAC for a
    message the forger built by appending `glue || suffix`, without the forger
    ever seeing `secret`.
    """
    state = digest_to_state(original_mac)
    glue = sha256_padding(secret_length + len(original_message))
    forged_message = original_message + glue + suffix
    processed_length = secret_length + len(forged_message) - len(suffix)
    forged_mac = sha256_from_state(suffix, state, processed_length)
    return ForgedMessage(message=forged_message, mac=forged_mac)
