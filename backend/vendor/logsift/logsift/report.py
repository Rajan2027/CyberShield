"""Formats a list of Alerts as text or JSON, sorted most-severe-first."""
from __future__ import annotations

import json
from datetime import timezone

from .detectors import Alert, SEVERITY_ORDER


def _comparable_timestamp(value):
    """Return an epoch timestamp for both aware and naive parsed log times.

    Syslog auth timestamps carry no timezone; for deterministic cross-source
    sorting, treat naive values as UTC. Web access timestamps retain their
    explicit offset from the source log.
    """
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


def sort_alerts(alerts: list[Alert]) -> list[Alert]:
    return sorted(alerts, key=lambda a: (-SEVERITY_ORDER[a.severity], _comparable_timestamp(a.first_seen)))


def to_json(alerts: list[Alert]) -> str:
    alerts = sort_alerts(alerts)
    data = [
        {
            "rule": a.rule,
            "severity": a.severity,
            "summary": a.summary,
            "source": a.source,
            "first_seen": a.first_seen.isoformat(),
            "last_seen": a.last_seen.isoformat(),
            "count": a.count,
            "evidence": a.evidence,
        }
        for a in alerts
    ]
    return json.dumps({"alert_count": len(alerts), "alerts": data}, indent=2)


def to_text(alerts: list[Alert]) -> str:
    alerts = sort_alerts(alerts)
    if not alerts:
        return "No alerts - nothing in this log matched any detection rule."
    lines = [f"{len(alerts)} alert(s), most severe first:", ""]
    by_sev = {"high": 0, "medium": 0, "low": 0}
    for a in alerts:
        by_sev[a.severity] += 1
    lines.append("  " + ", ".join(f"{v} {k}" for k, v in by_sev.items() if v))
    lines.append("")
    for a in alerts:
        lines.append(f"[{a.severity.upper():6}] {a.rule} - {a.source}")
        lines.append(f"         {a.summary}")
        lines.append(f"         first: {a.first_seen}  last: {a.last_seen}  count: {a.count}")
        for ev in a.evidence:
            lines.append(f"         > {ev}")
        lines.append("")
    return "\n".join(lines)
