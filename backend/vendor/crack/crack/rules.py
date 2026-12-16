"""Rule-based mutation: turns one dictionary word into the handful of variations real
people actually use (capitalized, a digit or year tacked on, common leetspeak), modeled
on the rule sets tools like Hashcat/John the Ripper ship with - a tiny, readable,
from-scratch subset for teaching purposes, not a port of either.
"""
from __future__ import annotations

from collections.abc import Iterator

LEET_MAP = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5"})
COMMON_SUFFIXES = [str(n) for n in range(0, 100)] + [str(y) for y in range(1950, 2027)] + \
    ["!", "!!", "123", "1234", "12345", "@", "#"]
COMMON_PREFIXES = ["!", "@", "#"]


def case_variants(word: str) -> Iterator[str]:
    yield word
    yield word.lower()
    yield word.upper()
    yield word.capitalize()


def leet_variant(word: str) -> str:
    return word.translate(LEET_MAP)


def with_suffixes(word: str) -> Iterator[str]:
    for suf in COMMON_SUFFIXES:
        yield word + suf


def with_prefixes(word: str) -> Iterator[str]:
    for pre in COMMON_PREFIXES:
        yield pre + word


def mutate(word: str) -> Iterator[str]:
    """The full, deduplicated set of mutations for one base word. Order is roughly
    most-likely-first (plain case variants before suffixed/leet forms), since a cracker
    stops as soon as it finds a match and should try the likely stuff first."""
    seen: set[str] = set()

    def emit(candidates):
        for c in candidates:
            if c not in seen:
                seen.add(c)
                yield c

    yield from emit(case_variants(word))
    yield from emit(leet_variant(v) for v in case_variants(word))
    for base in (word, word.capitalize(), leet_variant(word)):
        yield from emit(with_suffixes(base))
    for base in (word, word.capitalize()):
        yield from emit(with_prefixes(base))


def mutate_wordlist(words: list[str]) -> Iterator[str]:
    """Applies `mutate` to every word in order; the wordlist itself should already be
    ordered most-common-first for this to try the likeliest candidates earliest."""
    for w in words:
        yield from mutate(w)


def estimate_mutation_count(word_count: int) -> int:
    """A rough, deterministic estimate of how many candidates `mutate_wordlist` will
    produce per word on average, for progress reporting - not an exact count, since
    actual output is deduplicated per word and short words produce fewer unique leet
    variants than longer ones."""
    per_word = 4 + 4 + 3 * len(COMMON_SUFFIXES) + 2 * len(COMMON_PREFIXES)
    return word_count * per_word
