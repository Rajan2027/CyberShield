"""Command-line interface: `phishnet analyze <file.eml>`."""
from __future__ import annotations

import argparse

from .eml import load_eml
from .report import to_json, to_text
from .score import analyze


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="phishnet", description="A small local phishing-email analyzer for .eml files.")
    sub = p.add_subparsers(dest="command", required=True)

    analyze_p = sub.add_parser("analyze", help="analyze a .eml file")
    analyze_p.add_argument("path")
    analyze_p.add_argument("--json", action="store_true")

    return p


def _exit_code(score: int) -> int:
    if score >= 50:
        return 2
    if score >= 20:
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        email = load_eml(args.path)
        analysis = analyze(email)
        print(to_json(analysis) if args.json else to_text(analysis))
        return _exit_code(analysis.score)

    parser.print_help()  # pragma: no cover - argparse enforces a valid subcommand
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
