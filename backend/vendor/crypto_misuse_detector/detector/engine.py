"""Orchestrates scanning one or more paths (files or directories) and collecting findings."""

from __future__ import annotations

import os

from .analyzer import analyze_file


def _discover_python_files(path: str) -> list:
    if os.path.isfile(path):
        return [path] if path.endswith(".py") else []
    discovered = []
    for root, dirs, files in os.walk(path):
        # Skip common noise directories
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "venv", ".venv", "node_modules")]
        for fname in files:
            if fname.endswith(".py"):
                discovered.append(os.path.join(root, fname))
    return sorted(discovered)


def scan_paths(paths: list) -> dict:
    """Returns {"findings": [...], "stats": {...}, "errors": [...]}."""
    all_findings = []
    errors = []
    files_scanned = 0

    all_files = []
    for path in paths:
        all_files.extend(_discover_python_files(path))
    all_files = sorted(set(all_files))

    for file_path in all_files:
        try:
            findings = analyze_file(file_path)
            all_findings.extend(findings)
            files_scanned += 1
        except SyntaxError as e:
            errors.append(f"{file_path}: syntax error, skipped ({e})")
        except Exception as e:
            errors.append(f"{file_path}: error, skipped ({e})")

    stats = {
        "files_scanned": files_scanned,
        "files_with_errors": len(errors),
        "total_findings": len(all_findings),
    }
    return {"findings": all_findings, "stats": stats, "errors": errors}
