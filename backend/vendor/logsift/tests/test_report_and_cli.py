import json
import subprocess
import sys
from pathlib import Path

from logsift.detectors import Alert
from logsift.report import to_json, to_text, sort_alerts
from datetime import datetime

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def _alert(severity, first_seen_offset=0):
    t = datetime(2026, 1, 1, 0, 0, first_seen_offset)
    return Alert(rule="r", severity=severity, summary="s", source="src",
                 first_seen=t, last_seen=t, count=1, evidence=["line"])


def test_sort_alerts_orders_by_severity_then_time():
    low = _alert("low", 10)
    high_later = _alert("high", 5)
    high_earlier = _alert("high", 1)
    medium = _alert("medium", 0)
    ordered = sort_alerts([low, high_later, medium, high_earlier])
    assert ordered == [high_earlier, high_later, medium, low]


def test_to_text_no_alerts():
    assert "No alerts" in to_text([])


def test_to_text_includes_severity_and_summary():
    out = to_text([_alert("high")])
    assert "HIGH" in out
    assert "src" in out


def test_to_json_round_trips():
    data = json.loads(to_json([_alert("medium")]))
    assert data["alert_count"] == 1
    assert data["alerts"][0]["severity"] == "medium"
    assert data["alerts"][0]["source"] == "src"


def _run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "logsift.cli", *args],
        capture_output=True, text=True, cwd=str(Path(__file__).resolve().parent.parent),
    )


def test_cli_auth_exit_code_reflects_highest_severity():
    result = _run_cli("auth", str(SAMPLES / "auth.log"), "--year", "2026")
    assert result.returncode == 2  # a high-severity alert (brute force) is present
    assert "auth.brute_force" in result.stdout


def test_cli_web_json_output_is_valid_json():
    result = _run_cli("web", str(SAMPLES / "access.log"), "--json")
    assert result.returncode == 2
    data = json.loads(result.stdout)
    assert data["alert_count"] >= 1


def test_cli_report_combines_both(tmp_path):
    # A tiny benign-only pair of logs should produce zero alerts and exit 0.
    auth = tmp_path / "auth.log"
    auth.write_text("Jan  1 00:00:00 h sshd[1]: Accepted password for alice from 1.2.3.4 port 1 ssh2\n")
    web = tmp_path / "access.log"
    web.write_text('1.2.3.4 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "Mozilla/5.0"\n')

    result = _run_cli("report", "--auth", str(auth), "--web", str(web), "--year", "2026")
    assert result.returncode == 0
    assert "No alerts" in result.stdout


def test_cli_report_requires_at_least_one_log():
    result = _run_cli("report")
    assert result.returncode == 2
    assert "needs at least one" in result.stderr


def test_sort_alerts_handles_mixed_naive_and_aware_timestamps():
    from datetime import timezone
    naive = _alert("low", 10)
    aware_time = datetime(2026, 1, 1, 0, 0, 5, tzinfo=timezone.utc)
    aware = Alert(rule="web.test", severity="low", summary="aware", source="1.2.3.4",
                  first_seen=aware_time, last_seen=aware_time, count=1, evidence=[])
    ordered = sort_alerts([naive, aware])
    assert ordered == [aware, naive]
