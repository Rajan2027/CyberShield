"""Ciphertext-only attacks against the three classical ciphers in classical.py,
plus repeating-key XOR (which is really the same attack as Vigenere, just over
bytes instead of letters). Every "crack" function here only ever looks at the
ciphertext - none of them are given the key.
"""
from __future__ import annotations

import itertools
import string
from dataclasses import dataclass

from .classical import caesar_decrypt, vigenere_decrypt
from .freq_analysis import ENGLISH_FREQ, chi_squared_stat, index_of_coincidence, letters_only

ALPHABET = string.ascii_lowercase
_PRINTABLE = set(bytes(string.printable, "ascii"))


@dataclass
class CaesarBreak:
    shift: int
    plaintext: str
    score: float  # chi-squared; lower is a better match to English


def crack_caesar(ciphertext: str) -> CaesarBreak:
    """Tries all 26 shifts and returns the one whose decryption best matches
    English letter frequencies (lowest chi-squared statistic)."""
    best: CaesarBreak | None = None
    for shift in range(26):
        candidate = caesar_decrypt(ciphertext, shift)
        score = chi_squared_stat(candidate, ENGLISH_FREQ)
        if best is None or score < best.score:
            best = CaesarBreak(shift=shift, plaintext=candidate, score=score)
    return best


@dataclass
class VigenereBreak:
    key: str
    plaintext: str
    key_length: int


def find_vigenere_key_length(ciphertext: str, max_key_len: int = 20,
                              ic_threshold: float = 0.057) -> int:
    """Guesses the Vigenere key length by splitting the (letters-only) ciphertext
    into N columns for each candidate length N and measuring each column's index
    of coincidence - the correct length produces columns that are each
    single-shifted English text, with an IC close to real English (~0.067); a
    wrong length mixes multiple shifts together, which washes the IC down toward
    ~0.038 (uniform-random-looking). Returns the smallest length whose average IC
    clears `ic_threshold`, or the length with the single highest average IC if
    none do."""
    letters = letters_only(ciphertext)
    best_length = 1
    best_ic = -1.0
    for length in range(1, max(2, min(max_key_len, len(letters) // 2) + 1)):
        columns = [letters[i::length] for i in range(length)]
        ics = [index_of_coincidence(col) for col in columns if len(col) >= 2]
        if not ics:
            continue
        avg_ic = sum(ics) / len(ics)
        if avg_ic >= ic_threshold:
            return length
        if avg_ic > best_ic:
            best_ic = avg_ic
            best_length = length
    return best_length


def crack_vigenere(ciphertext: str, max_key_len: int = 20) -> VigenereBreak:
    key_length = find_vigenere_key_length(ciphertext, max_key_len)
    letters = letters_only(ciphertext)
    key_chars = []
    for i in range(key_length):
        column = letters[i::key_length]
        break_result = crack_caesar(column)
        # crack_caesar finds the shift that, applied to the CIPHERTEXT, yields
        # English - that shift *is* the key letter's value (Caesar-decrypting by
        # the key's shift is exactly what Vigenere decryption does per column).
        key_chars.append(ALPHABET[break_result.shift])
    key = "".join(key_chars)
    plaintext = vigenere_decrypt(ciphertext, key)
    return VigenereBreak(key=key, plaintext=plaintext, key_length=key_length)


# --------------------------------------------------------------- repeating XOR ----
def hamming_distance(a: bytes, b: bytes) -> int:
    if len(a) != len(b):
        raise ValueError("hamming_distance requires equal-length inputs")
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b, strict=False))


def guess_xor_key_length(data: bytes, max_key_len: int = 40, max_blocks: int = 30,
                          tolerance: float = 1.02) -> int:
    """The classic normalized-Hamming-distance technique: for each candidate key
    length, slice `data` into that many consecutive blocks, average the
    normalized Hamming distance between *every pair* of blocks (up to
    `max_blocks` of them, for speed on long input). The correct key length
    tends to produce a locally low normalized distance, because XOR-ing with a
    repeating key preserves more of the underlying (non-uniform) byte structure
    when blocks are aligned to the true period - but so does every *multiple* of
    the true period, since a block length that's a multiple of the period is,
    by construction, still aligned to it. Those multiples cluster tightly around
    the lowest scores, clearly separated from unrelated lengths, but with only
    a handful of block pairs the true period itself can be edged out by one of
    its own multiples from ordinary sampling noise. Averaging over *all* pairs
    of blocks (not just consecutive ones) rather than only a few greatly
    stabilizes the score, which is what lets a *tight* tolerance reliably find
    the low-distance cluster; this function then returns the smallest length in
    it, since true periods and their multiples score alike but only the true,
    smallest period gives every per-column byte-recovery step the most samples
    to work with."""
    scores: dict[int, float] = {}
    upper = min(max_key_len, len(data) // 2)
    for length in range(1, upper + 1):
        num_blocks = min(max_blocks, len(data) // length)
        blocks = [data[i * length:(i + 1) * length] for i in range(num_blocks)]
        if len(blocks) < 2:
            continue
        total = 0.0
        pair_count = 0
        for a, b in itertools.combinations(blocks, 2):
            total += hamming_distance(a, b) / length
            pair_count += 1
        if pair_count == 0:
            continue
        scores[length] = total / pair_count

    if not scores:
        return 1
    best_score = min(scores.values())
    threshold = best_score * tolerance
    return min(length for length, score in scores.items() if score <= threshold)


def crack_single_byte_xor(data: bytes) -> tuple[int, float]:
    """Brute-forces the single byte key that makes `data` look most like English
    text, returning (key_byte, score). Non-printable output is penalized heavily
    so a key that happens to minimize chi-squared on a near-empty letter set
    (by producing mostly control bytes) doesn't win by accident."""
    best_key = 0
    best_score = float("inf")
    for key in range(256):
        decoded = bytes(b ^ key for b in data)
        text = decoded.decode("latin-1")
        unprintable = sum(1 for b in decoded if b not in _PRINTABLE)
        penalty = unprintable * 1000  # dominates chi-squared if output isn't text
        score = chi_squared_stat(text, ENGLISH_FREQ) + penalty
        if score < best_score:
            best_score = score
            best_key = key
    return best_key, best_score


@dataclass
class XorBreak:
    key: bytes
    plaintext: bytes
    key_length: int


def crack_repeating_xor(data: bytes, max_key_len: int = 40) -> XorBreak:
    key_length = guess_xor_key_length(data, max_key_len)
    key_bytes = bytearray()
    for i in range(key_length):
        column = data[i::key_length]
        key_byte, _ = crack_single_byte_xor(column)
        key_bytes.append(key_byte)
    key = bytes(key_bytes)
    plaintext = bytes(b ^ key[i % key_length] for i, b in enumerate(data))
    return XorBreak(key=key, plaintext=plaintext, key_length=key_length)
