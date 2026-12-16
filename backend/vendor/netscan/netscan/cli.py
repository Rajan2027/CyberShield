"""Command-line entry point.

    netscan 192.168.1.10 --ports 1-1024
    netscan 10.0.0.5 scanme.example.com --ports 22,80,443 --authorized
    netscan 127.0.0.1 --ports top --json
"""
from __future__ import annotations

import argparse
import sys

from netscan import __version__
from netscan.checks import run_checks
from netscan.report import to_json, to_text
from netscan.scanner import scan
from netscan.targets import TargetError, check_authorization, parse_port_spec, resolve_target

RULES_BANNER = (
    "netscan - only scan hosts you own or have explicit written permission to test.\n"
    "Scanning systems without authorization is illegal in most places."
)

TOP_PORTS = "21,22,23,25,53,80,110,111,135,139,143,389,443,445,465,587,631,993,995," \
            "1433,1521,2049,2375,3000,3306,3389,5000,5432,5672,5900,5984,6379,6443," \
            "8000,8080,8443,8888,9000,9092,9200,11211,27017"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netscan", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("\n\n", 1)[1] if "\n\n" in __doc__ else None)
    p.add_argument("hosts", nargs="+", help="hostname(s) or IP address(es) to scan")
    p.add_argument("--ports", default="top",
                   help="'top' (common ports), '1-1024', '22,80,443', or a mix. Default: top")
    p.add_argument("--timeout", type=float, default=1.0, help="per-port connect timeout in seconds (default 1.0)")
    p.add_argument("--workers", type=int, default=100, help="max concurrent connection attempts (default 100)")
    p.add_argument("--no-banners", action="store_true", help="skip banner grabbing (faster, less info)")
    p.add_argument("--no-active-checks", action="store_true",
                   help="don't send extra protocol probes for the misconfig checks (banner-only checks still run)")
    p.add_argument("--authorized", action="store_true",
                   help="confirms you own or have written permission to test any non-private target")
    p.add_argument("--json", action="store_true", help="output JSON instead of a text report")
    p.add_argument("--quiet", action="store_true", help="suppress progress output (JSON mode is quiet by default)")
    p.add_argument("--version", action="version", version=f"netscan {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.json and not args.quiet:
        print(RULES_BANNER, file=sys.stderr)

    try:
        ports = parse_port_spec(TOP_PORTS if args.ports == "top" else args.ports)
    except TargetError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    targets = []
    for host in args.hosts:
        try:
            targets.append(resolve_target(host))
        except TargetError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2

    try:
        check_authorization(targets, args.authorized)
    except TargetError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    exit_code = 0
    for target in targets:
        def progress(done: int, total: int, host: str = target.host) -> None:
            if not args.json and not args.quiet:
                print(f"\r  scanning {host}: {done}/{total} ports", end="", file=sys.stderr, flush=True)

        result = scan(target.host, target.ip, ports, timeout=args.timeout, max_workers=args.workers,
                      grab_banners=not args.no_banners, on_progress=progress)
        if not args.json and not args.quiet:
            print(file=sys.stderr)  # newline after progress

        findings = run_checks(target.ip, result.ports, timeout=max(args.timeout, 1.5),
                              active_probes=not args.no_active_checks)
        if any(f.severity == "high" for f in findings):
            exit_code = 1

        output = to_json(result, findings) if args.json else to_text(result, findings)
        print(output)
        if target is not targets[-1] and not args.json:
            print()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
