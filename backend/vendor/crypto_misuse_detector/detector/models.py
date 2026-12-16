"""Shared data models."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


_SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}


@dataclass
class Finding:
    rule_id: str              # e.g. "weak-hash", "ecb-mode", "hardcoded-key"
    title: str
    severity: Severity
    file_path: str
    line: int
    code_snippet: str
    description: str
    remediation: str = ""
    cwe: str = ""
    confidence: str = "medium"   # static analysis is inherently heuristic; this flags how sure the rule is

    def sort_key(self):
        return (_SEVERITY_ORDER.get(self.severity, 99), self.file_path, self.line)

    def to_dict(self):
        d = self.__dict__.copy()
        d["severity"] = self.severity.value
        return d
