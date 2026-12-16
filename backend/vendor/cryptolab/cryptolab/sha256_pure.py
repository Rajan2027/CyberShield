"""A pure-Python SHA-256 implementation.

`hashlib.sha256` is a perfectly good SHA-256, but it doesn't let you inject a
custom starting state - and that's exactly the knob a length-extension attack
needs (length_extension.py uses it to "resume" hashing from a victim's digest
without ever knowing the victim's secret). So this module reimplements the
compression function and padding from the FIPS 180-4 spec, exposing a `state`
parameter that `hashlib` keeps private. It is cross-checked against `hashlib`
in the test suite to make sure it is a faithful implementation, not just one
that happens to agree with itself.
"""
from __future__ import annotations

import struct

_H0 = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

_K = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
)

_MASK = 0xFFFFFFFF


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK


def sha256_padding(message_length: int) -> bytes:
    """The padding SHA-256 appends to a message of `message_length` bytes
    *before* processing: a single 0x80 byte, zero or more 0x00 bytes, and a
    64-bit big-endian bit-length - chosen so the total length is a multiple of
    64 bytes. This is the exact padding the length-extension attack needs to
    reproduce for the attacker-chosen glue between the original message and the
    attacker's appended data."""
    bit_length = (message_length * 8) & 0xFFFFFFFFFFFFFFFF
    padding = b"\x80"
    padding += b"\x00" * ((56 - (message_length + 1) % 64) % 64)
    padding += struct.pack(">Q", bit_length)
    return padding


def _compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    """Processes a single 64-byte block, returning the updated 8-word state."""
    w = list(struct.unpack(">16I", block)) + [0] * 48
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & _MASK

    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g & _MASK)
        temp1 = (h + s1 + ch + _K[i] + w[i]) & _MASK
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (s0 + maj) & _MASK

        h, g, f = g, f, e
        e = (d + temp1) & _MASK
        d, c, b = c, b, a
        a = (temp1 + temp2) & _MASK

    return (
        (state[0] + a) & _MASK, (state[1] + b) & _MASK, (state[2] + c) & _MASK, (state[3] + d) & _MASK,
        (state[4] + e) & _MASK, (state[5] + f) & _MASK, (state[6] + g) & _MASK, (state[7] + h) & _MASK,
    )


def sha256_from_state(data: bytes, state: tuple[int, ...] = _H0,
                       processed_length: int = 0) -> bytes:
    """Hashes `data` starting from `state` (default: SHA-256's real initial
    state) as though `processed_length` bytes of prior input had already been
    absorbed into that state. `data` is padded as if it were the tail end of a
    (processed_length + len(data))-byte message. With the defaults, this is
    just plain SHA-256; the length-extension attack calls it with a victim's
    leaked digest reinterpreted as `state` and the victim's true total length
    as `processed_length`, letting it "continue" a hash it never saw the start
    of."""
    total_length = processed_length + len(data)
    padded = data + sha256_padding(total_length)
    for offset in range(0, len(padded), 64):
        state = _compress(state, padded[offset:offset + 64])
    return b"".join(struct.pack(">I", word) for word in state)


def sha256(data: bytes) -> bytes:
    """Plain SHA-256 of `data` - a special case of `sha256_from_state` using the
    real initial state and zero prior bytes. Cross-checked against
    `hashlib.sha256` in the test suite."""
    return sha256_from_state(data, _H0, 0)


def digest_to_state(digest: bytes) -> tuple[int, ...]:
    """Turns a 32-byte SHA-256 digest back into the 8-word internal state that
    produced it - the step that lets an attacker who only *sees* a digest (not
    the hash function's internals) resume hashing from it."""
    if len(digest) != 32:
        raise ValueError("SHA-256 digest must be 32 bytes")
    return struct.unpack(">8I", digest)
