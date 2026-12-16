"""Formats a ScanResult (+ findings) as a table for a terminal, or as JSON for piping
into another tool. No HTML is produced - this stays a CLI tool."""
from __future__ import annotations

import json
from dataclasses import asdict

from netscan.checks import Finding
from netscan.scanner import ScanResult

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def to_json(result: ScanResult, findings: list[Finding]) -> str:
    payload = {
        "host": result.host,
        "ip": result.ip,
        "duration_seconds": round(result.duration_seconds, 2),
        "open_ports": [asdict(p) for p in result.open_ports],
        "findings": [asdict(f) for f in findings],
    }
    return json.dumps(payload, indent=2)


def to_text(result: ScanResult, findings: list[Finding]) -> str:
    lines = []
    lines.append(f"Scan of {result.host} ({result.ip}) - {len(result.open_ports)} open port(s) "
                  f"of {len(result.ports)} scanned in {result.duration_seconds:.2f}s")
    lines.append("")
    if not result.open_ports:
        lines.append("  (no open ports found)")
    for p in result.open_ports:
        svc = p.service_guess or "unknown"
        tls = " [tls]" if p.tls else ""
        banner = f"  banner: {p.banner.splitlines()[0][:100]}" if p.banner else ""
        lines.append(f"  {p.port:>6}/tcp  open  {svc}{tls}{banner}")

    if findings:
        lines.append("")
        lines.append(f"Findings ({len(findings)}):")
        for f in findings:
            lines.append(f"  [{f.severity.upper():<6}] port {f.port}: {f.title}")
            lines.append(f"           {f.detail}")
            lines.append(f"           → {f.recommendation}")
    return "\n".join(lines)
