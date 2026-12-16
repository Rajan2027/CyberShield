"""Frequency-analysis tools: standard English letter frequencies, chi-squared
goodness-of-fit scoring (lower = looks more like English), and the index of
coincidence (used to guess a repeating key's length - English text has a
noticeably higher IC than random/uniformly-shifted text, because some letters are
much more common than others).
"""
from __future__ import annotations

import string
from collections import Counter

ALPHABET = string.ascii_lowercase

# Standard published English letter-frequency table (percentages), widely used for
# classic-cipher cryptanalysis teaching material.
ENGLISH_FREQ = {
    "a": 8.167, "b": 1.492, "c": 2.782, "d": 4.253, "e": 12.702, "f": 2.228,
    "g": 2.015, "h": 6.094, "i": 6.966, "j": 0.153, "k": 0.772, "l": 4.025,
    "m": 2.406, "n": 6.749, "o": 7.507, "p": 1.929, "q": 0.095, "r": 5.987,
    "s": 6.327, "t": 9.056, "u": 2.758, "v": 0.978, "w": 2.360, "x": 0.150,
    "y": 1.974, "z": 0.074,
}

# The index of coincidence of real English prose - used as the target when
# guessing a Vigenere/repeating-XOR key length.
ENGLISH_IC = 0.0667
RANDOM_IC = 1 / 26  # ~0.0385 - what you'd expect from a uniform/random key stream


def letters_only(text: str) -> str:
    return "".join(c.lower() for c in text if c.isalpha())


def letter_frequencies(text: str) -> dict[str, float]:
    """Returns each letter's percentage frequency in `text` (letters only, case
    folded). A letter that never appears is still present in the result, at 0."""
    letters = letters_only(text)
    counts = Counter(letters)
    n = len(letters)
    if n == 0:
        return {c: 0.0 for c in ALPHABET}
    return {c: (counts.get(c, 0) / n) * 100 for c in ALPHABET}


def chi_squared_stat(text: str, expected: dict[str, float] = ENGLISH_FREQ) -> float:
    """Pearson's chi-squared statistic comparing `text`'s letter frequencies to
    `expected` (as percentages). Lower means a better match to the expected
    distribution - this is what the Caesar/Vigenere breakers minimize over."""
    letters = letters_only(text)
    n = len(letters)
    if n == 0:
        return float("inf")
    counts = Counter(letters)
    stat = 0.0
    for c in ALPHABET:
        observed = counts.get(c, 0)
        expected_count = (expected[c] / 100) * n
        if expected_count > 0:
            stat += (observed - expected_count) ** 2 / expected_count
    return stat


def index_of_coincidence(text: str) -> float:
    """The probability that two randomly chosen letters from `text` are the same
    letter. English prose clusters around ~0.067; a uniformly random letter
    stream (or a Vigenere ciphertext column mismatched to the true key length)
    sits close to 1/26 ≈ 0.0385."""
    letters = letters_only(text)
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    numerator = sum(c * (c - 1) for c in counts.values())
    denominator = n * (n - 1)
    return numerator / denominator
