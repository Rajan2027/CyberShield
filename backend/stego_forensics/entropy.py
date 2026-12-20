"""Entropy measurements. A high value says only that bytes look compressed or random.

Compressed formats (PNG, JPEG, MP3, MP4 and others) are high-entropy by design, so entropy is never
reported as a finding of its own. It is used to describe a region that something else already flagged.
"""
from __future__ import annotations

import math

PROFILE_POINTS = 256
MIN_BLOCK = 4096


def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts if c), 4)


def _fast_counts(data: bytes) -> list[int]:
    counts = [0] * 256
    for value in range(256):
        counts[value] = data.count(bytes((value,)))
    return counts


def shannon_fast(data: bytes) -> float:
    """Same result as shannon() but uses bytes.count, which is quicker for large blocks."""
    if not data:
        return 0.0
    total = len(data)
    counts = _fast_counts(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts if c), 4)


def profile(data: bytes, deadline=None) -> list[dict]:
    """A coarse entropy curve over the file: at most 256 points."""
    if not data:
        return []
    block = max(MIN_BLOCK, math.ceil(len(data) / PROFILE_POINTS))
    out = []
    for start in range(0, len(data), block):
        if deadline:
            deadline.check()
        part = data[start:start + block]
        out.append({"offset": start, "length": len(part), "entropy": shannon_fast(part)})
    return out


def classify(data: bytes) -> dict:
    """Describe a region in plain words without deciding what it means."""
    sample = data[:65536]
    value = shannon_fast(sample)
    if not sample:
        return {"entropy": 0.0, "nature": "empty"}
    zeros = sample.count(0) / len(sample)
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13)) / len(sample)
    if zeros > 0.98:
        nature = "zero filled"
    elif len(set(sample)) == 1:
        nature = "single repeated byte"
    elif printable > 0.95:
        nature = "readable text"
    elif value > 7.5:
        nature = "random-looking or compressed"
    elif value > 6.0:
        nature = "dense binary"
    else:
        nature = "structured binary"
    out = {"entropy": value, "nature": nature}
    if nature == "readable text":
        out["preview"] = "".join(chr(b) if 32 <= b < 127 else " " for b in sample[:160]).strip()
    return out
