"""Formats a list of Alerts as text or JSON, sorted most-severe-first."""
from __future__ import annotations

import json

from .detectors import Alert, SEVERITY_ORDER


def sort_alerts(alerts: list[Alert]) -> list[Alert]:
    return sorted(alerts, key=lambda a: -SEVERITY_ORDER[a.severity])


def to_json(alerts: list[Alert]) -> str:
    alerts = sort_alerts(alerts)
    data = [
        {
            "rule": a.rule,
            "severity": a.severity,
            "summary": a.summary,
            "source": a.source,
            "count": a.count,
            "evidence": a.evidence,
        }
        for a in alerts
    ]
    return json.dumps({"alert_count": len(alerts), "alerts": data}, indent=2)


def to_text(alerts: list[Alert]) -> str:
    alerts = sort_alerts(alerts)
    if not alerts:
        return "No alerts - nothing in this capture matched any detection rule."
    lines = [f"{len(alerts)} alert(s), most severe first:", ""]
    by_sev = {"high": 0, "medium": 0, "low": 0}
    for a in alerts:
        by_sev[a.severity] += 1
    lines.append("  " + ", ".join(f"{v} {k}" for k, v in by_sev.items() if v))
    lines.append("")
    for a in alerts:
        lines.append(f"[{a.severity.upper():6}] {a.rule} - {a.source}")
        lines.append(f"         {a.summary}")
        for ev in a.evidence:
            lines.append(f"         > {ev}")
        lines.append("")
    return "\n".join(lines)
