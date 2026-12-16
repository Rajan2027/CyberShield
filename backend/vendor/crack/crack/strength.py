"""Password strength estimation: a simple entropy model plus a check against a small
bundled list of extremely common passwords, and a crack-time estimate at a few
realistic hash rates. This is intentionally simpler than a real tool like zxcvbn (which
models keyboard patterns, dictionary words-with-substitutions, dates, etc.) - good
enough to make the point that length and unpredictability matter far more than
sprinkling in a symbol, not a production-grade strength meter.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path

_DATA_FILE = Path(__file__).resolve().parent / "data" / "common_passwords.txt"

# Rough, illustrative hashes/second figures for a single consumer GPU, varying hugely by
# algorithm - these are order-of-magnitude, not benchmarks, and exist only to make crack
# times legible, not to be cited as precise numbers.
HASH_RATES = {
    "md5 (fast, GPU)": 5e10,
    "sha256 (fast, GPU)": 1e10,
    "bcrypt (slow, by design)": 2e3,
}


@dataclass
class StrengthResult:
    password: str
    length: int
    charset_size: int
    entropy_bits: float
    is_common_password: bool
    crack_time_estimates: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def _charset_size(password: str) -> int:
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"[0-9]", password):
        size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        size += 33  # common symbols on a standard keyboard, roughly
    return size or 1


def _load_common_passwords() -> set[str]:
    if not _DATA_FILE.exists():
        return set()
    data = _DATA_FILE.read_text(encoding="utf-8", errors="replace")
    return {line.strip().lower() for line in data.splitlines() if line.strip() and not line.startswith("#")}


_COMMON_CACHE: set[str] | None = None


def _common_passwords() -> set[str]:
    global _COMMON_CACHE
    if _COMMON_CACHE is None:
        _COMMON_CACHE = _load_common_passwords()
    return _COMMON_CACHE


_PLURALS = {"century": "centuries"}


def _format_duration(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    units = [("century", 36525 * 86400), ("year", 365.25 * 86400), ("day", 86400),
             ("hour", 3600), ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value > 1000 and name != "century":
                continue
            rounded = round(value)  # decide plurality from the same number we display
            unit = _PLURALS.get(name, name + "s") if rounded != 1 else name
            return f"~{rounded:,} {unit}"
    return "instantly"


def estimate(password: str) -> StrengthResult:
    charset_size = _charset_size(password)
    entropy_bits = len(password) * math.log2(charset_size) if password else 0.0
    is_common = password.lower() in _common_passwords()

    notes = []
    if is_common:
        notes.append("This exact password appears on a list of extremely common passwords - "
                      "it would be tried in the first few seconds of any real attack, "
                      "regardless of its theoretical entropy.")
    if len(password) < 8:
        notes.append("Shorter than 8 characters - short passwords are crackable by brute "
                      "force alone, no dictionary needed.")
    if password and password.lower() == password:
        notes.append("All lowercase - adding uppercase/digits/symbols helps, but far less "
                      "than adding length does.")

    # Crack time is driven by total possible combinations at this length/charset, not by
    # whether this specific password is guessable by a dictionary - that's what
    # is_common_password and the notes above are for instead.
    combinations = charset_size ** len(password) if password else 0
    estimates = {}
    for name, rate in HASH_RATES.items():
        seconds = (combinations / 2) / rate if rate else float("inf")  # average case: half the space
        estimates[name] = _format_duration(seconds)

    return StrengthResult(password=password, length=len(password), charset_size=charset_size,
                          entropy_bits=round(entropy_bits, 1), is_common_password=is_common,
                          crack_time_estimates=estimates, notes=notes)
