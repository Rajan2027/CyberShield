"""Command-line interface: `trafficwatch analyze <file.pcap>`."""
from __future__ import annotations

import argparse

from .detectors import run_all_detectors
from .pcap import read_pcap
from .report import to_json, to_text


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="trafficwatch", description="A small local network-traffic analyzer for .pcap files.")
    sub = p.add_subparsers(dest="command", required=True)

    analyze_p = sub.add_parser("analyze", help="analyze a .pcap file")
    analyze_p.add_argument("path")
    analyze_p.add_argument("--json", action="store_true")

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

    if args.command == "analyze":
        packets = read_pcap(args.path)
        alerts = run_all_detectors(packets)
        print(to_json(alerts) if args.json else to_text(alerts))
        return _exit_code(alerts)

    parser.print_help()  # pragma: no cover - argparse enforces a valid subcommand
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
