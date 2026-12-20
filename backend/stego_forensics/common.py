"""Shared types for the steganography analyzer: findings, regions, limits and a running analysis.

Nothing here runs or opens uploaded content. Parsers read bytes, never follow links and never decode
anything except to measure it, and every loop is bounded and checks a deadline.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Literal

ENGINE_VERSION = "1.0.0-phase1"

CATEGORIES = ("confirmed_embedded", "structural_anomaly", "statistical_indicator", "possible_stego", "inconclusive")
SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("low", "medium", "high")

# Hard limits that keep one hostile file from using unbounded time or memory.
MAX_CHUNKS = 20_000
MAX_TEXT = 400
MAX_METADATA_ITEMS = 300
MAX_FINDINGS = 400
MAX_REGIONS = 3_000


class AnalysisTimeout(Exception):
    """The time budget for one file ran out."""


class Deadline:
    def __init__(self, seconds: float):
        self.end = time.monotonic() + seconds

    def check(self) -> None:
        if time.monotonic() > self.end:
            raise AnalysisTimeout("The analysis time limit was reached.")


def clean(value: Any, limit: int = MAX_TEXT) -> str:
    """Text that is safe to show: printable characters only, no markup is interpreted, bounded length."""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", "replace")
    else:
        text = str(value)
    out = []
    for ch in text[:limit * 2]:
        out.append(ch if (ch.isprintable() and ch not in "\u2028\u2029") else "?")
    result = "".join(out)
    return result[:limit] + ("..." if len(result) > limit else "")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Finding:
    code: str
    name: str
    category: str
    severity: str
    confidence: str
    method: str
    explanation: str
    limitations: str
    recommendation: str
    offset: int | None = None
    length: int | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code, "name": self.name, "category": self.category, "severity": self.severity,
            "confidence": self.confidence, "method": self.method, "offset": self.offset, "length": self.length,
            "evidence": self.evidence, "explanation": self.explanation, "limitations": self.limitations,
            "recommendation": self.recommendation,
        }


class Analysis:
    """What one analysis collects as it runs."""

    def __init__(self, size: int, deadline: Deadline):
        self.size = size
        self.deadline = deadline
        self.metadata: dict[str, Any] = {}
        self.regions: list[dict[str, Any]] = []
        self.findings: list[Finding] = []
        self.warnings: list[str] = []
        self.embedded: list[dict[str, Any]] = []
        self.parse_failed = False
        self.truncated = False

    # structure -----------------------------------------------------------------------------------------
    def region(self, start: int, length: int, kind: str, label: str, **extra: Any) -> None:
        if len(self.regions) >= MAX_REGIONS:
            self.truncated = True
            return
        if start < 0 or length < 0:
            return
        item = {"start": start, "length": length, "end": start + length, "kind": kind, "label": clean(label, 120)}
        item.update(extra)
        self.regions.append(item)

    def meta(self, key: str, value: Any) -> None:
        if len(self.metadata) < MAX_METADATA_ITEMS:
            self.metadata[key] = value if isinstance(value, (int, float, bool, type(None))) else clean(value)

    def warn(self, text: str) -> None:
        if text not in self.warnings and len(self.warnings) < 50:
            self.warnings.append(text)

    # findings ------------------------------------------------------------------------------------------
    def add(self, code: str, name: str, category: str, severity: str, confidence: str, method: str, explanation: str,
            limitations: str, recommendation: str, offset: int | None = None, length: int | None = None,
            **evidence: Any) -> None:
        if len(self.findings) >= MAX_FINDINGS:
            self.truncated = True
            return
        for existing in self.findings:
            if existing.code == code and existing.offset == offset:
                return
        if category not in CATEGORIES or severity not in SEVERITIES or confidence not in CONFIDENCES:
            raise ValueError(f"Invalid finding labels for {code}.")  # a programming error, caught by tests
        cleaned = {k: (clean(v) if isinstance(v, (str, bytes)) else v) for k, v in evidence.items()}
        self.findings.append(Finding(code, name, category, severity, confidence, method, explanation, limitations,
                                     recommendation, offset, length, cleaned))

    def trailing(self, kind: str, offset: int, data: bytes, *, expected: str, method: str) -> None:
        """Bytes after the point where a format says its content ends."""
        length = len(data)
        if length == 0:
            return
        from backend.stego_forensics import entropy as ent  # local import: entropy has no parser dependency
        profile = ent.classify(data)
        self.region(offset, length, "trailing", f"Data after {expected}", entropy=profile["entropy"], nature=profile["nature"])
        high = length >= 64
        severity = "high" if length >= 1024 else ("medium" if high else "low")
        self.add(
            f"{kind}.trailing_data", f"Data after the end of the {kind.upper()} content", "structural_anomaly", severity,
            "high" if high else "medium", method,
            f"{length} bytes follow {expected}. Readers normally ignore them, so they are not shown when the file is opened.",
            "Appended data is also written by some editors, uploaders and packers. This shows that extra bytes exist, "
            "not who put them there or why.",
            "Open the Embedded content and Hex viewer tabs to see what the bytes are.",
            offset=offset, length=length, entropy=profile["entropy"], nature=profile["nature"],
            preview=profile.get("preview", ""), sha256=sha256(data))


def overlapping(regions: list[dict[str, Any]], start: int, end: int) -> list[dict[str, Any]]:
    return [r for r in regions if r["start"] < end and r["end"] > start]


def u16(data: bytes, pos: int, order: Literal["big", "little"] = "big") -> int:
    return int.from_bytes(data[pos:pos + 2], order)


def u32(data: bytes, pos: int, order: Literal["big", "little"] = "big") -> int:
    return int.from_bytes(data[pos:pos + 4], order)


def u64(data: bytes, pos: int, order: Literal["big", "little"] = "big") -> int:
    return int.from_bytes(data[pos:pos + 8], order)
