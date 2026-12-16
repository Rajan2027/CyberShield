"""Deny-by-default, bounded local capability dispatcher. No shell or eval."""
from __future__ import annotations
import sys
from pathlib import Path
from dataclasses import asdict, is_dataclass

# Load only CyberShield vendor package roots, not the vulnerable lab apps.
_ROOT = Path(__file__).resolve().parents[2]
_VENDOR = _ROOT / "backend" / "vendor"
for _name in ("logsift", "phishnet", "trafficwatch", "crypto_misuse_detector"):
    _root = str(_VENDOR / _name)
    if _root not in sys.path:
        sys.path.insert(0, _root)

def _plain(value):
    if is_dataclass(value) and not isinstance(value, type): return {k: _plain(v) for k, v in asdict(value).items()}
    if isinstance(value, dict): return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)): return [_plain(v) for v in value]
    if hasattr(value, "isoformat"): return value.isoformat()
    return value
import uuid
from typing import Any

MAX_INPUT_BYTES = 10 * 1024 * 1024


def _input_file(data_dir: Path, job_id: str, limit: int) -> Path:
    try:
        job_id = str(uuid.UUID(str(job_id)))  # canonical UUID only: no separators, no traversal
    except ValueError as exc:
        raise ValueError("Invalid job identifier") from exc
    # Operators stage input as inputs/<job UUID>.input; never accept a remote path.
    path = (data_dir / "inputs" / f"{job_id}.input").resolve()
    root = (data_dir / "inputs").resolve()
    if root not in path.parents or not path.is_file():
        raise ValueError("No locally staged input exists for this job")
    if path.stat().st_size > min(limit, MAX_INPUT_BYTES):
        raise ValueError("Staged input exceeds the job size limit")
    return path


def _staged_directory(data_dir: Path, job_id: str) -> Path:
    try:
        job_id = str(uuid.UUID(str(job_id)))
    except ValueError as exc:
        raise ValueError("Invalid job identifier") from exc
    root = (data_dir / "inputs").resolve()
    path = (root / f"{job_id}.dir").resolve()
    if root not in path.parents or not path.is_dir():
        raise ValueError("No locally staged input exists for this job")
    return path


def _crypto_scan(data_dir: Path, job_id: str, max_files: int) -> dict[str, Any]:
    """Scan staged Python files. Only counts leave the machine, never source or file names."""
    from detector.analyzer import analyze_source
    root = _staged_directory(data_dir, job_id)
    findings, scanned, skipped, total = [], 0, 0, 0
    for path in sorted(root.rglob("*.py")):
        if path.is_symlink() or not path.is_file() or root not in path.resolve().parents:
            skipped += 1
            continue
        size = path.stat().st_size
        total += size
        if scanned >= max_files or size > 1024 * 1024 or total > 20 * 1024 * 1024:
            skipped += 1
            continue
        findings.extend(analyze_source(path.read_text(encoding="utf-8", errors="replace"), path.name))
        scanned += 1
    counts: dict[str, int] = {}
    for finding in findings:
        sev = str(getattr(getattr(finding, "severity", ""), "value", getattr(finding, "severity", ""))).lower()
        counts[sev] = counts.get(sev, 0) + 1
    return {"files_scanned": scanned, "files_skipped": skipped, "finding_count": len(findings),
            "severity_counts": counts}


def execute_capability(job: dict[str, Any], data_dir: Path) -> dict[str, Any]:
    capability, payload = job["capability"], job["payload"]
    if capability == "logsift.analyze":
        from logsift.parsers import load_auth_log, load_web_log
        from logsift.detectors import run_auth_detectors, run_web_detectors
        path = _input_file(data_dir, job["job_id"], payload["max_bytes"])
        alerts = []
        # Both parsers are offline and bounded by the staged-file byte ceiling.
        try:
            alerts.extend(run_auth_detectors(load_auth_log(str(path))))
        except Exception:
            pass
        try:
            alerts.extend(run_web_detectors(load_web_log(str(path))))
        except Exception:
            pass
        return {"alert_count": len(alerts), "severity_counts": {level: sum(1 for a in alerts if a.severity == level) for level in ("high", "medium", "low")}}
    if capability == "phishnet.analyze":
        from phishnet.eml import load_eml
        from phishnet.score import analyze
        path = _input_file(data_dir, job["job_id"], payload["max_bytes"])
        result = analyze(load_eml(str(path)))
        return {"score": result.score, "verdict": result.verdict, "indicator_count": len(result.indicators), "severity_counts": {level: sum(1 for x in result.indicators if x.severity == level) for level in ("high", "medium", "low")}}
    if capability == "trafficwatch.analyze":
        from trafficwatch.pcap import read_pcap
        from trafficwatch.detectors import run_all_detectors
        path = _input_file(data_dir, job["job_id"], payload["max_bytes"])
        packets = read_pcap(str(path))
        alerts = run_all_detectors(packets)
        return {"packet_count": len(packets), "alert_count": len(alerts),
                "severity_counts": {level: sum(1 for a in alerts if a.severity == level) for level in ("high", "medium", "low")}}
    if capability == "crypto.scan":
        return _crypto_scan(data_dir, job["job_id"], payload["max_files"])
    # netscan.scan is intentionally not enabled until stronger authorization and worker
    # isolation are delivered; policy.ENABLED_CAPABILITIES is the single source of truth.
    raise ValueError("This capability has no enabled local worker in this agent build")
