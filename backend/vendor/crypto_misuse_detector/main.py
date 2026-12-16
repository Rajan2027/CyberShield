#!/usr/bin/env python3
"""
Crypto Misuse Detector — CLI entry point.

Static analysis for cryptographic misuse in Python source: weak hashes,
insecure randomness, hardcoded keys/IVs, ECB mode, weak ciphers, disabled
TLS verification, and undersized keys.

Example usage:
    python main.py myproject/
    python main.py file1.py file2.py --output report.html
    python main.py myproject/ --output report.json
"""

from __future__ import annotations

import argparse
import sys

from detector.engine import scan_paths
from detector.report import to_html, to_json


def parse_args():
    p = argparse.ArgumentParser(
        description="Static analysis for cryptographic misuse in Python source.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("paths", nargs="+", help="Python files or directories to scan.")
    p.add_argument("--output", "-o", default="crypto_scan_report.html",
                   help="Output path. Extension (.html or .json) picks the format.")
    p.add_argument("--fail-on", default=None,
                   choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                   help="Exit with a non-zero status if any finding at or above this severity is found "
                        "(useful for CI pipelines).")
    return p.parse_args()


_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def main():
    args = parse_args()

    result = scan_paths(args.paths)
    findings = result["findings"]
    stats = result["stats"]
    errors = result["errors"]

    print(f"Scanned {stats['files_scanned']} file(s), found {stats['total_findings']} finding(s).")
    if errors:
        print(f"({len(errors)} file(s) skipped due to errors — see the report for details.)")

    if args.output.endswith(".json"):
        content = to_json(findings, stats, errors)
    else:
        content = to_html(findings, stats, errors)

    with open(args.output, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"Report written to {args.output}")

    if args.fail_on:
        threshold = _SEVERITY_RANK[args.fail_on]
        if any(_SEVERITY_RANK.get(f.severity.value, 99) <= threshold for f in findings):
            print(f"FAIL: at least one finding at or above {args.fail_on} severity.", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
