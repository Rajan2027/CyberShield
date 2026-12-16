"""Pure brute force: every possible string up to a max length over a chosen character
set. This is the last resort in real cracking (dictionary + rules get you almost
everywhere real passwords live) and is included mainly so you can *see* how fast
short/simple passwords fall and how violently that changes as length and charset grow.
"""
from __future__ import annotations

import itertools
import string
from collections.abc import Iterator

CHARSETS = {
    "digits": string.digits,
    "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase,
    "alpha": string.ascii_letters,
    "alnum": string.ascii_letters + string.digits,
    "all": string.ascii_letters + string.digits + "!@#$%^&*",
}


def resolve_charset(name: str) -> str:
    if name not in CHARSETS:
        raise ValueError(f"unknown charset '{name}' (choose from: {', '.join(CHARSETS)})")
    return CHARSETS[name]


def total_candidates(charset: str, min_len: int, max_len: int) -> int:
    n = len(charset)
    return sum(n**length for length in range(min_len, max_len + 1))


def generate(charset: str, min_len: int, max_len: int) -> Iterator[str]:
    """Yields every string of length min_len..max_len over charset, shortest first (a
    shorter password is checked before a longer one, which matches how most people's
    passwords are distributed)."""
    if min_len < 1 or max_len < min_len:
        raise ValueError("require 1 <= min_len <= max_len")
    for length in range(min_len, max_len + 1):
        for tup in itertools.product(charset, repeat=length):
            yield "".join(tup)
