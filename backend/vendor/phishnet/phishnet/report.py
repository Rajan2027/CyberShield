"""Formats an Analysis as text or JSON, indicators sorted most-severe-first."""
from __future__ import annotations

import json

from .findings import SEVERITY_ORDER
from .score import Analysis


def sort_indicators(indicators):
    return sorted(indicators, key=lambda i: -SEVERITY_ORDER[i.severity])


def to_json(analysis: Analysis) -> str:
    indicators = sort_indicators(analysis.indicators)
    data = {
        "score": analysis.score,
        "verdict": analysis.verdict,
        "indicator_count": len(indicators),
        "indicators": [
            {
                "check": i.check,
                "severity": i.severity,
                "summary": i.summary,
                "evidence": i.evidence,
            }
            for i in indicators
        ],
    }
    return json.dumps(data, indent=2)


def to_text(analysis: Analysis) -> str:
    indicators = sort_indicators(analysis.indicators)
    lines = [f"Risk score: {analysis.score}/100 - {analysis.verdict}", ""]
    if not indicators:
        lines.append("No phishing indicators found.")
        return "\n".join(lines)

    by_sev = {"high": 0, "medium": 0, "low": 0}
    for i in indicators:
        by_sev[i.severity] += 1
    lines.append(f"{len(indicators)} indicator(s): " + ", ".join(f"{v} {k}" for k, v in by_sev.items() if v))
    lines.append("")
    for i in indicators:
        lines.append(f"[{i.severity.upper():6}] {i.check}")
        lines.append(f"         {i.summary}")
        for ev in i.evidence:
            lines.append(f"         > {ev}")
        lines.append("")
    return "\n".join(lines)
