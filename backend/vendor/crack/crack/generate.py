"""Builds your own practice hash file: picks passwords (randomly from a wordlist plus
some realistic mutations, or ones you supply yourself) and writes their hashes to a file
in the `label:algo:hash` format this toolkit reads, plus a separate answer key so you can
check your work (or just to prove to yourself the cracker actually works before you
trust it on anything you don't already know the answer to).
"""
from __future__ import annotations

import random

from crack.hashers import compute_hash
from crack.rules import mutate
from crack.wordlist import load_wordlist


def generate_practice_set(wordlist_path: str, count: int, algo: str = "md5",
                          use_salt: bool = False, seed: int | None = None) -> list[tuple[str, str, str | None, str]]:
    """Returns a list of (label, password, salt_or_None, digest_hex) tuples. Passwords
    are drawn from realistic mutations of the wordlist (not the plain words themselves)
    so the practice set isn't trivially solved by the dictionary attack alone - the rules
    attack is meant to be needed too."""
    rng = random.Random(seed)
    words = load_wordlist(wordlist_path)
    if not words:
        raise ValueError(f"wordlist is empty: {wordlist_path}")
    rows = []
    for i in range(count):
        base = rng.choice(words)
        variants = list(mutate(base))
        password = rng.choice(variants)
        salt = f"salt{i}" if use_salt else None
        digest = compute_hash(password, algo, salt)
        rows.append((f"user{i+1}", password, salt, digest))
    return rows


def write_practice_set(rows: list[tuple[str, str, str | None, str]], algo: str,
                       hashes_path: str, answers_path: str) -> None:
    with open(hashes_path, "w", encoding="utf-8") as hf:
        hf.write(f"# generated practice hash file - algo={algo}\n")
        for label, _password, salt, digest in rows:
            if salt:
                hf.write(f"{label}:{algo}:{salt}:{digest}\n")
            else:
                hf.write(f"{label}:{algo}:{digest}\n")
    with open(answers_path, "w", encoding="utf-8") as af:
        af.write("# answer key - don't peek until you've tried cracking it!\n")
        for label, password, _salt, _digest in rows:
            af.write(f"{label}:{password}\n")
