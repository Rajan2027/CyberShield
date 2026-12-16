"""Twofish block cipher (Schneier et al., AES finalist) in pure Python, plus RC4.

Educational implementations: slow and not constant-time. Twofish is checked against the official
known-answer tests in the test-suite. Keys of 16, 24 or 32 bytes are used directly; the lab derives them from
passphrases of any length.
"""
from __future__ import annotations

_T = {
    0: ([0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4],
        [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD],
        [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1],
        [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA]),
    1: ([0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5],
        [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8],
        [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF],
        [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA]),
}


def _ror4(x: int, n: int) -> int:
    return ((x >> n) | (x << (4 - n))) & 0xF


def _q(box: int, x: int) -> int:
    t0, t1, t2, t3 = _T[box]
    a0, b0 = x >> 4, x & 15
    a1 = a0 ^ b0
    b1 = a0 ^ _ror4(b0, 1) ^ ((8 * a0) & 15)
    a2, b2 = t0[a1], t1[b1]
    a3 = a2 ^ b2
    b3 = a2 ^ _ror4(b2, 1) ^ ((8 * a2) & 15)
    return 16 * t3[b3] + t2[a3]


Q0 = [_q(0, x) for x in range(256)]
Q1 = [_q(1, x) for x in range(256)]


def _gf(a: int, b: int, poly: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return r


_MDS = [[0x01, 0xEF, 0x5B, 0x5B], [0x5B, 0xEF, 0xEF, 0x01], [0xEF, 0x5B, 0x01, 0xEF], [0xEF, 0x01, 0xEF, 0x5B]]
_RS = [[0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E], [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
       [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19], [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03]]
M32 = 0xFFFFFFFF


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & M32


def _ror(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & M32


def _h(x: int, words: list[int]) -> int:
    y = [(x >> (8 * i)) & 255 for i in range(4)]
    k = len(words)
    lb = [[(w >> (8 * i)) & 255 for i in range(4)] for w in words]
    if k == 4:
        y = [Q1[y[0]] ^ lb[3][0], Q0[y[1]] ^ lb[3][1], Q0[y[2]] ^ lb[3][2], Q1[y[3]] ^ lb[3][3]]
    if k >= 3:
        y = [Q1[y[0]] ^ lb[2][0], Q1[y[1]] ^ lb[2][1], Q0[y[2]] ^ lb[2][2], Q0[y[3]] ^ lb[2][3]]
    y = [Q1[Q0[Q0[y[0]] ^ lb[1][0]] ^ lb[0][0]], Q0[Q0[Q1[y[1]] ^ lb[1][1]] ^ lb[0][1]],
         Q1[Q1[Q0[y[2]] ^ lb[1][2]] ^ lb[0][2]], Q0[Q1[Q1[y[3]] ^ lb[1][3]] ^ lb[0][3]]]
    z = [0, 0, 0, 0]
    for i in range(4):
        for j in range(4):
            z[i] ^= _gf(_MDS[i][j], y[j], 0x169)
    return z[0] | (z[1] << 8) | (z[2] << 16) | (z[3] << 24)


class Twofish:
    block_size = 16

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("Twofish keys are 16, 24 or 32 bytes")
        k = len(key) // 8
        words = [int.from_bytes(key[4 * i:4 * i + 4], "little") for i in range(2 * k)]
        me, mo = words[0::2], words[1::2]
        s = []
        for i in range(k):
            chunk = key[8 * i:8 * i + 8]
            word = 0
            for r in range(4):
                v = 0
                for c in range(8):
                    v ^= _gf(_RS[r][c], chunk[c], 0x14D)
                word |= v << (8 * r)
            s.append(word)
        self.S = s[::-1]
        rho = 0x01010101
        self.K = []
        for i in range(20):
            a = _h(2 * i * rho & M32, me)
            b = _rol(_h((2 * i + 1) * rho & M32, mo), 8)
            self.K.append((a + b) & M32)
            self.K.append(_rol((a + 2 * b) & M32, 9))

    def _g(self, x: int) -> int:
        return _h(x, self.S)

    def encrypt_block(self, block: bytes) -> bytes:
        r = [int.from_bytes(block[4 * i:4 * i + 4], "little") ^ self.K[i] for i in range(4)]
        for rnd in range(16):
            t0, t1 = self._g(r[0]), self._g(_rol(r[1], 8))
            f0 = (t0 + t1 + self.K[2 * rnd + 8]) & M32
            f1 = (t0 + 2 * t1 + self.K[2 * rnd + 9]) & M32
            r[2] = _ror(r[2] ^ f0, 1)
            r[3] = _rol(r[3], 1) ^ f1
            r = [r[2], r[3], r[0], r[1]]
        out = [r[(i + 2) % 4] ^ self.K[4 + i] for i in range(4)]
        return b"".join(w.to_bytes(4, "little") for w in out)

    def decrypt_block(self, block: bytes) -> bytes:
        c = [int.from_bytes(block[4 * i:4 * i + 4], "little") for i in range(4)]
        r = [0] * 4
        for i in range(4):
            r[(i + 2) % 4] = c[i] ^ self.K[4 + i]
        for rnd in range(15, -1, -1):
            r = [r[2], r[3], r[0], r[1]]
            t0, t1 = self._g(r[0]), self._g(_rol(r[1], 8))
            f0 = (t0 + t1 + self.K[2 * rnd + 8]) & M32
            f1 = (t0 + 2 * t1 + self.K[2 * rnd + 9]) & M32
            r[2] = _rol(r[2], 1) ^ f0
            r[3] = _ror(r[3] ^ f1, 1)
        return b"".join((r[i] ^ self.K[i]).to_bytes(4, "little") for i in range(4))


def rc4(key: bytes, data: bytes) -> bytes:
    """RC4 with a key of ANY length (the key schedule simply cycles through it). Broken; for demonstration."""
    if not key:
        raise ValueError("The RC4 key must not be empty")
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 255])
    return bytes(out)
