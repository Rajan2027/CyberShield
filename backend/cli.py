"""CyberShield command line, for CI pipelines.

    python -m backend.cli scan ./src --fail-on high
    python -m backend.cli scan ./src --format sarif --output cybershield.sarif --fail-on none
    python -m backend.cli webcheck https://staging.example.com --authorized --fail-on medium

Exit codes: 0 nothing at or above the threshold, 1 findings at or above it, 2 a usage or input problem.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from backend import scanning

RANKS = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
VERSION = "1.0.0"


def scan_path(root, exclude=None):
    """Scan a file or folder. Returns (findings worst first, notes, files scanned)."""
    return scanning.scan_path(root, set(exclude or ()))


def _threshold(name: str) -> int | None:
    return None if name == "none" else RANKS[name]


def _breaches(severities, fail_on: str) -> bool:
    limit = _threshold(fail_on)
    return limit is not None and any(RANKS.get(str(s).lower(), 0) >= limit for s in severities)


def to_sarif(findings: list[dict]) -> dict:
    catalog = {r["id"]: r for r in scanning.rule_catalog()}
    used = sorted({f["rule_id"] for f in findings})
    rules = []
    for rule_id in used:
        known = catalog.get(rule_id, {})
        rules.append({"id": rule_id, "name": known.get("title", rule_id),
                      "shortDescription": {"text": known.get("title", rule_id)},
                      "fullDescription": {"text": known.get("description", "")},
                      "help": {"text": known.get("remediation", "")},
                      "properties": {"cwe": known.get("cwe", "")}})
    results = [{"ruleId": f["rule_id"], "level": SARIF_LEVEL.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']}. {f['remediation']}".strip()},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file_path"]},
                                                   "region": {"startLine": max(1, int(f["line"]))}}}]} for f in findings]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "CyberShield", "version": VERSION,
                                          "informationUri": "https://example.invalid/cybershield", "rules": rules}},
                      "results": results}]}


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        print(text)


def _text_report(findings: list[dict], notes: list[str], scanned: int) -> str:
    lines = []
    for f in findings:
        lines.append(f"{f['file_path']}:{f['line']}  {f['severity']:<8} {f['rule_id']}  {f['title']}")
        if f.get("code_snippet"):
            lines.append(f"    {f['code_snippet']}")
    lines.extend(f"note: {n}" for n in notes)
    lines.append(f"{len(findings)} finding(s) in {scanned} file(s) scanned.")
    return "\n".join(lines)


def cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"error: {args.path} does not exist", file=sys.stderr)
        return 2
    findings, notes, scanned = scan_path(target, args.exclude)
    if args.format == "sarif":
        body = json.dumps(to_sarif(findings), indent=2)
    elif args.format == "json":
        body = json.dumps({"files_scanned": scanned, "finding_count": len(findings), "findings": findings,
                           "severity_counts": scanning.severity_counts(findings), "notes": notes}, indent=2)
    else:
        body = _text_report(findings, notes, scanned)
    _emit(body, args.output)
    if args.output and args.format != "text":
        print(f"{len(findings)} finding(s) in {scanned} file(s) scanned. Report written to {args.output}")
    return 1 if _breaches((f["severity"] for f in findings), args.fail_on) else 0


def cmd_webcheck(args: argparse.Namespace) -> int:
    from backend import webcheck

    try:
        report = webcheck.check_url(args.url, authorized=args.authorized)
    except webcheck.WebCheckError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = report.get("findings", [])
    if args.format == "json":
        print(json.dumps(report, indent=2, default=str))
    else:
        print(f"{report.get('url', args.url)}  HTTP {report.get('status', '?')}")
        for f in findings:
            print(f"  [{str(f.get('severity', '')).upper()}] {f.get('title', f.get('id', ''))}")
            if f.get("fix"):
                print(f"      fix: {f['fix']}")
        print(f"{len(findings)} finding(s).")
    return 1 if _breaches((f.get("severity", "") for f in findings), args.fail_on) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cybershield", description="CyberShield command line for CI pipelines.")
    sub = parser.add_subparsers(dest="command", required=True)
    levels = ["none", "low", "medium", "high", "critical"]

    scan = sub.add_parser("scan", help="scan source code for cryptographic misuse and hardcoded secrets")
    scan.add_argument("path")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--output", help="write the report to this file instead of standard output")
    scan.add_argument("--fail-on", choices=levels, default="high", help="exit 1 at or above this severity (default: high)")
    scan.add_argument("--exclude", action="append", default=[], help="skip folders with this name (repeatable)")
    scan.set_defaults(func=cmd_scan)

    web = sub.add_parser("webcheck", help="passive check of one URL: headers, cookies, TLS")
    web.add_argument("url")
    web.add_argument("--authorized", action="store_true", help="confirm you are allowed to assess a public target")
    web.add_argument("--format", choices=["text", "json"], default="text")
    web.add_argument("--fail-on", choices=levels, default="none")
    web.set_defaults(func=cmd_webcheck)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
