"""Report generation: JSON and HTML."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

_SEVERITY_COLOR = {
    "CRITICAL": "#7f1d1d", "HIGH": "#b91c1c", "MEDIUM": "#b45309",
    "LOW": "#2563eb", "INFO": "#6b7280",
}


def to_json(findings: list, stats: dict, errors: list) -> str:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "stats": stats,
        "summary_by_severity": dict(Counter(f.severity.value for f in findings)),
        "findings": [f.to_dict() for f in sorted(findings, key=lambda f: f.sort_key())],
        "errors": errors,
    }
    return json.dumps(payload, indent=2)


def _escape(s) -> str:
    return (
        str(s).replace("&", "&amp;").replace("<", "&lt;")
        .replace(">", "&gt;").replace('"', "&quot;")
    )


def to_html(findings: list, stats: dict, errors: list) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = Counter(f.severity.value for f in findings)

    chips = "".join(
        f'<span class="chip" style="background:{_SEVERITY_COLOR.get(sev, "#555")}">{sev}: {counts[sev]}</span>'
        for sev in _SEVERITY_COLOR if counts.get(sev)
    )

    rows = ""
    for f in sorted(findings, key=lambda f: f.sort_key()):
        rows += f"""
        <div class="finding">
          <div class="finding-header">
            <span class="badge" style="background:{_SEVERITY_COLOR.get(f.severity.value, '#555')}">{f.severity.value}</span>
            <span class="title">{_escape(f.title)}</span>
            <span class="rule-tag">{_escape(f.rule_id)}</span>
          </div>
          <div class="finding-body">
            <p class="location">{_escape(f.file_path)}:{f.line}</p>
            <pre class="code">{_escape(f.code_snippet)}</pre>
            <p>{_escape(f.description)}</p>
            {f'<p class="remediation"><strong>Remediation:</strong> {_escape(f.remediation)}</p>' if f.remediation else ""}
            <p class="meta">{_escape(f.cwe)} &middot; confidence: {_escape(f.confidence)}</p>
          </div>
        </div>"""

    if not rows:
        rows = '<p class="no-findings">No findings.</p>'

    error_section = ""
    if errors:
        error_lines = "".join(f"<li>{_escape(e)}</li>" for e in errors)
        error_section = f"<h2>Files skipped due to errors</h2><ul class='error-list'>{error_lines}</ul>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Crypto Misuse Scan Report</title>
<style>
  :root {{ --bg:#0b0e14; --panel:#131720; --text:#e5e7eb; --muted:#9ca3af; --border:#232838; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; padding:2rem; background:var(--bg); color:var(--text);
         font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; line-height:1.5; }}
  .container {{ max-width: 900px; margin: 0 auto; }}
  h1 {{ font-size: 1.5rem; margin-bottom: 0.25rem; }}
  h2 {{ font-size: 1.1rem; margin-top: 2rem; border-bottom: 1px solid var(--border); padding-bottom: 0.4rem; }}
  .subtitle {{ color: var(--muted); margin-top: 0; margin-bottom: 1.5rem; font-size: 0.9rem; }}
  .stats {{ color: var(--muted); font-size: 0.85rem; margin-bottom: 1rem; }}
  .chip {{ display: inline-block; padding: 0.25rem 0.6rem; border-radius: 999px; color: white; font-size: 0.75rem; font-weight: 600; margin-right: 0.4rem; }}
  .finding {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 1rem; overflow: hidden; }}
  .finding-header {{ display: flex; align-items: center; gap: 0.6rem; padding: 0.75rem 1rem; border-bottom: 1px solid var(--border); flex-wrap: wrap; }}
  .badge {{ color: white; font-size: 0.7rem; font-weight: 700; padding: 0.2rem 0.5rem; border-radius: 6px; letter-spacing: 0.03em; }}
  .title {{ font-weight: 600; flex: 1; }}
  .rule-tag {{ color: var(--muted); font-size: 0.75rem; font-family: monospace; }}
  .finding-body {{ padding: 0.9rem 1rem; font-size: 0.9rem; }}
  .finding-body p {{ margin: 0.4rem 0; }}
  .location {{ color: var(--muted); font-family: monospace; font-size: 0.82rem; }}
  .code {{ background: #05070a; border: 1px solid var(--border); border-radius: 6px; padding: 0.6rem; font-size: 0.82rem; overflow-x: auto; }}
  .remediation {{ color: #86efac; }}
  .meta {{ color: var(--muted); font-size: 0.75rem; }}
  .no-findings {{ color: var(--muted); }}
  .error-list {{ color: var(--muted); font-size: 0.85rem; }}
  footer {{ margin-top: 2rem; color: var(--muted); font-size: 0.75rem; border-top: 1px solid var(--border); padding-top: 1rem; }}
</style>
</head>
<body>
<div class="container">
  <h1>Crypto Misuse Scan Report</h1>
  <p class="subtitle">Generated {generated_at}</p>
  <div class="stats">
    Files scanned: {stats.get('files_scanned', '-')} &middot;
    Findings: {stats.get('total_findings', '-')}
  </div>
  <div>{chips}</div>
  <div style="margin-top:1.5rem;">{rows}</div>
  {error_section}
  <footer>
    Generated by Crypto Misuse Detector (static analysis, heuristic — verify findings in context).
  </footer>
</div>
</body>
</html>"""
