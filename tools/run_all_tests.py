#!/usr/bin/env python3
"""Run every CyberShield test suite, each in its own process and working directory.

Why: the vendored tools use generic top-level package names (for example ``app``) and
duplicate test basenames, so a single ``pytest backend/vendor`` collection fails (audit TS-03).
Exit code is 0 only if every suite passes.

Usage: python tools/run_all_tests.py [-k SUBSTRING] [extra pytest args after --]
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "backend" / "vendor"

SUITES = [("backend", ROOT, ["backend/tests"])]
SUITES += [
    (name, VENDOR / name, [])
    for name in ("crack", "cryptolab", "crypto_misuse_detector", "ctfset", "logsift",
                 "netscan", "phishnet", "trafficwatch", "vulnlab")
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("-k", dest="only", default="", help="only suites whose name contains this text")
    args, extra = parser.parse_known_args()
    extra = [a for a in extra if a != "--"]
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    results = []
    for name, cwd, targets in SUITES:
        if args.only and args.only not in name:
            continue
        started = time.time()
        cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *targets, *extra]
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
        summary = (proc.stdout.strip().splitlines() or ["(no output)"])[-1]
        results.append((name, proc.returncode, summary, time.time() - started))
        if proc.returncode != 0:
            print(proc.stdout[-3000:], proc.stderr[-1500:], sep="\n")
    width = max(len(r[0]) for r in results) if results else 10
    print("\nSuite results")
    for name, code, summary, took in results:
        print(f"  {'PASS' if code == 0 else 'FAIL'}  {name:<{width}}  {took:5.1f}s  {summary}")
    return 0 if results and all(r[1] == 0 for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
