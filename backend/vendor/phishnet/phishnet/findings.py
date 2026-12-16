"""The common result type every check produces."""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}
SEVERITY_WEIGHT = {"low": 5, "medium": 15, "high": 30}


@dataclass
class Indicator:
    check: str
    severity: str  # "low", "medium", "high"
    summary: str
    evidence: list[str] = field(default_factory=list)
