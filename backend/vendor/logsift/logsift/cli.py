"""Command-line interface: `logsift auth <file>`, `logsift web <file>`, or
`logsift report --auth <file> --web <file>` for both at once.
"""
from __future__ import annotations

import argparse
import sys

from .detectors import run_auth_detectors, run_web_detectors
from .parsers import load_auth_log, load_web_log
from .report import to_json, to_text


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="logsift", description="A small local log analyzer / mini-SIEM.")
    sub = p.add_subparsers(dest="command", required=True)

    auth_p = sub.add_parser("auth", help="analyze an SSH auth log")
    auth_p.add_argument("path")
    auth_p.add_argument("--year", type=int, default=None, help="year to assume for syslog timestamps (default: current year)")
    auth_p.add_argument("--json", action="store_true")

    web_p = sub.add_parser("web", help="analyze a web server access log (Combined Log Format)")
    web_p.add_argument("path")
    web_p.add_argument("--json", action="store_true")

    report_p = sub.add_parser("report", help="analyze both an auth log and a web log together")
    report_p.add_argument("--auth", dest="auth_path", default=None)
    report_p.add_argument("--web", dest="web_path", default=None)
    report_p.add_argument("--year", type=int, default=None)
    report_p.add_argument("--json", action="store_true")

    return p


def _exit_code(alerts) -> int:
    if any(a.severity == "high" for a in alerts):
        return 2
    if any(a.severity == "medium" for a in alerts):
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "auth":
        events = load_auth_log(args.path, year=args.year)
        alerts = run_auth_detectors(events)
    elif args.command == "web":
        events = load_web_log(args.path)
        alerts = run_web_detectors(events)
    elif args.command == "report":
        alerts = []
        if not args.auth_path and not args.web_path:
            print("report needs at least one of --auth or --web", file=sys.stderr)
            return 2
        if args.auth_path:
            alerts += run_auth_detectors(load_auth_log(args.auth_path, year=args.year))
        if args.web_path:
            alerts += run_web_detectors(load_web_log(args.web_path))
    else:  # pragma: no cover - argparse enforces a valid subcommand
        parser.print_help()
        return 2

    print(to_json(alerts) if args.json else to_text(alerts))
    return _exit_code(alerts)


if __name__ == "__main__":
    raise SystemExit(main())
