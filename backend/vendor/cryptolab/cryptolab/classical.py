"""Three classic ciphers: Caesar (shift), Vigenere (repeating-key shift), and
monoalphabetic substitution. All three preserve case and pass non-letter
characters (spaces, punctuation, digits) through unchanged - the standard
convention for classic ciphers, and what makes the frequency-analysis attacks in
breakers.py work cleanly.
"""
from __future__ import annotations

import string

ALPHABET = string.ascii_lowercase


def _shift_char(c: str, shift: int) -> str:
    if c.islower():
        return ALPHABET[(ord(c) - ord("a") + shift) % 26]
    if c.isupper():
        return ALPHABET[(ord(c) - ord("A") + shift) % 26].upper()
    return c


def caesar_encrypt(text: str, shift: int) -> str:
    return "".join(_shift_char(c, shift) for c in text)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)


def vigenere_encrypt(text: str, key: str) -> str:
    if not key or not key.isalpha():
        raise ValueError("Vigenere key must be non-empty and alphabetic")
    key = key.lower()
    out = []
    key_i = 0
    for c in text:
        if c.isalpha():
            shift = ord(key[key_i % len(key)]) - ord("a")
            out.append(_shift_char(c, shift))
            key_i += 1
        else:
            out.append(c)
    return "".join(out)


def vigenere_decrypt(text: str, key: str) -> str:
    if not key or not key.isalpha():
        raise ValueError("Vigenere key must be non-empty and alphabetic")
    key = key.lower()
    out = []
    key_i = 0
    for c in text:
        if c.isalpha():
            shift = ord(key[key_i % len(key)]) - ord("a")
            out.append(_shift_char(c, -shift))
            key_i += 1
        else:
            out.append(c)
    return "".join(out)


def make_substitution_key(cipher_alphabet: str) -> dict[str, str]:
    """Builds a plain-letter -> cipher-letter mapping from a 26-letter permutation
    string (e.g. "QWERTYUIOPASDFGHJKLZXCVBNM")."""
    cipher_alphabet = cipher_alphabet.lower()
    if len(cipher_alphabet) != 26 or set(cipher_alphabet) != set(ALPHABET):
        raise ValueError("cipher_alphabet must be a 26-letter permutation of a-z")
    return dict(zip(ALPHABET, cipher_alphabet, strict=False))


def substitution_encrypt(text: str, key_map: dict[str, str]) -> str:
    out = []
    for c in text:
        if c.islower():
            out.append(key_map[c])
        elif c.isupper():
            out.append(key_map[c.lower()].upper())
        else:
            out.append(c)
    return "".join(out)


def substitution_decrypt(text: str, key_map: dict[str, str]) -> str:
    inverse = {v: k for k, v in key_map.items()}
    return substitution_encrypt(text, inverse)
