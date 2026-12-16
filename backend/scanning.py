"""Source scanning shared by the HTTP API and the command line (no web framework imports here).

Python uses the AST analyzer from the vendored Crypto Misuse Detector. JavaScript, TypeScript and Java use the
parser engine (tree-sitter) when available and the pattern rules otherwise.
"""
from __future__ import annotations

import os
from pathlib import Path

import backend.routes  # noqa: F401  (puts the vendored packages on sys.path)
from backend import codescan_generic
from detector.analyzer import analyze_source
from detector.rule_defs import RULES as PYTHON_RULES

PYTHON_EXT = (".py",)
SOURCE_EXT = PYTHON_EXT + codescan_generic.SUPPORTED_EXT
MAX_FILE_BYTES = 1_000_000
SKIP_DIRS = frozenset({".git", ".hg", ".svn", "__pycache__", "node_modules", "venv", ".venv", "env", "dist", "build",
                       ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache"})
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def is_supported(filename: str) -> bool:
    return filename.lower().endswith(SOURCE_EXT)


def _as_dict(finding) -> dict:
    severity = getattr(finding.severity, "value", finding.severity)
    return {"rule_id": finding.rule_id, "title": finding.title, "severity": str(severity), "file_path": finding.file_path,
            "line": finding.line, "code_snippet": finding.code_snippet, "description": finding.description,
            "remediation": finding.remediation, "cwe": finding.cwe, "confidence": finding.confidence}


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["file_path"], f["line"]))


def scan_source(source: str, filename: str) -> list[dict]:
    """Findings for one file's text. Raises SyntaxError for Python that does not parse."""
    if filename.lower().endswith(PYTHON_EXT):
        return [_as_dict(f) for f in analyze_source(source, filename)]
    return codescan_generic.analyze_generic(source, filename)


def severity_counts(findings: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return counts


def rule_catalog() -> list[dict]:
    """Every rule the scanners can report, for the Rules tab and the SARIF rule table."""
    rules: dict[str, dict] = {}
    for rule in codescan_generic.RULES:
        rules.setdefault(rule.rule_id, {"id": rule.rule_id, "title": rule.title, "severity": rule.severity, "cwe": rule.cwe,
                                        "description": rule.description, "remediation": rule.remediation,
                                        "languages": "JavaScript, TypeScript, Java"})
    for rule_id, spec in PYTHON_RULES.items():
        entry = rules.setdefault(rule_id, {"id": rule_id, "title": spec["title_tpl"].replace("{algo}", "weak").replace("{name}", "value"),
                                           "severity": getattr(spec["severity"], "value", str(spec["severity"])), "cwe": spec.get("cwe", ""),
                                           "description": spec["description"].replace("{algo}", "This algorithm"),
                                           "remediation": spec.get("remediation", ""), "languages": "Python"})
        if entry["languages"] != "Python" and "Python" not in entry["languages"]:
            entry["languages"] += ", Python"
    return sorted(rules.values(), key=lambda r: (SEVERITY_ORDER.get(str(r["severity"]).upper(), 9), r["id"]))


def scan_path(root: str | Path, exclude: set[str] | None = None) -> tuple[list[dict], list[str], int]:
    """Scan a file or directory tree. Returns (findings worst first, notes, files scanned).

    File paths in findings are relative to ``root`` (or just the file name for a single file).
    """
    root = Path(root)
    skip = SKIP_DIRS | set(exclude or ())
    findings: list[dict] = []
    notes: list[str] = []
    scanned = 0
    if root.is_file():
        candidates = [(root, root.name)]
    else:
        candidates = []
        for folder, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in skip)
            for name in sorted(files):
                path = Path(folder) / name
                candidates.append((path, path.relative_to(root).as_posix()))
    for path, relative in candidates:
        if not is_supported(path.name):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                notes.append(f"{relative}: skipped, larger than {MAX_FILE_BYTES // 1000} KB")
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            notes.append(f"{relative}: could not be read ({exc.strerror or exc})")
            continue
        scanned += 1
        try:
            findings.extend(scan_source(text, relative))
        except SyntaxError as exc:
            notes.append(f"{relative}: syntax error, skipped ({exc.msg} at line {exc.lineno})")
    return sort_findings(findings), notes, scanned
