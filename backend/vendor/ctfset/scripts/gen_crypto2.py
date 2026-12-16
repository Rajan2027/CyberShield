"""Generates challenges/crypto2_small_primes/ciphertext.txt.

Textbook RSA, encrypted one byte at a time, with a modulus small enough to factor by
hand with plain trial division (no third-party math library needed) - the whole point
being that RSA's security depends entirely on the modulus being astronomically hard to
factor, and this one deliberately isn't.
"""
from __future__ import annotations

from math import isqrt, gcd
from pathlib import Path

FLAG = "CTFSET{rsa_needs_big_primes_not_small_ones}"

P = 281
Q = 167
E = 17

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "challenges" / "crypto2_small_primes" / "ciphertext.txt"


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    for d in range(2, isqrt(n) + 1):
        if n % d == 0:
            return False
    return True


def modinv(a: int, m: int) -> int:
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError("not invertible")
    return x % m


def _egcd(a: int, b: int):
    if a == 0:
        return b, 0, 1
    g, x1, y1 = _egcd(b % a, a)
    return g, y1 - (b // a) * x1, x1


def main() -> None:
    assert is_prime(P) and is_prime(Q), "P and Q must both be prime"
    n = P * Q
    phi = (P - 1) * (Q - 1)
    assert gcd(E, phi) == 1, "E must be coprime to phi(n)"
    d = modinv(E, phi)

    # Sanity-check the keypair round-trips before shipping it.
    for b in range(256):
        c = pow(b, E, n)
        assert pow(c, d, n) == b

    ciphertext = [pow(byte, E, n) for byte in FLAG.encode()]
    decrypted = bytes(pow(c, d, n) for c in ciphertext).decode()
    assert decrypted == FLAG

    OUT.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "Textbook RSA, one byte of the flag per ciphertext integer.",
        "Factor n yourself - it's well within reach of plain trial division, no",
        "libraries needed.",
        "",
        f"n = {n}",
        f"e = {E}",
        "ciphertext = " + ",".join(str(c) for c in ciphertext),
        "",
    ]
    OUT.write_text("\n".join(lines))
    print(f"wrote {OUT} (n={n})")


if __name__ == "__main__":
    main()
