import json
import subprocess
import sys
from pathlib import Path

from trafficwatch.detectors import Alert
from trafficwatch.report import to_json, to_text, sort_alerts

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "sample.pcap"


def _alert(severity):
    return Alert(rule="r", severity=severity, summary="s", source="src", count=1, evidence=["line"])


def test_sort_alerts_orders_by_severity():
    low, high, medium = _alert("low"), _alert("high"), _alert("medium")
    assert sort_alerts([low, high, medium]) == [high, medium, low]


def test_to_text_no_alerts():
    assert "No alerts" in to_text([])


def test_to_text_includes_severity_and_source():
    out = to_text([_alert("high")])
    assert "HIGH" in out and "src" in out


def test_to_json_round_trips():
    data = json.loads(to_json([_alert("medium")]))
    assert data["alert_count"] == 1
    assert data["alerts"][0]["severity"] == "medium"


def _run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "trafficwatch.cli", *args],
        capture_output=True, text=True, cwd=str(Path(__file__).resolve().parent.parent),
    )


def test_cli_analyze_exit_code_reflects_highest_severity():
    result = _run_cli("analyze", str(SAMPLE))
    assert result.returncode == 2  # plaintext credentials / port scan are high severity
    assert "traffic.plaintext_credentials" in result.stdout


def test_cli_analyze_json_output_is_valid_json():
    result = _run_cli("analyze", str(SAMPLE), "--json")
    data = json.loads(result.stdout)
    assert data["alert_count"] >= 1


def test_cli_analyze_on_benign_only_capture_exits_zero(tmp_path):
    import struct

    def eth_ip_tcp(src, dst, sport, dport):
        def ipb(ip):
            return bytes(int(o) for o in ip.split("."))
        tcp = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 5 << 4, 0x02, 1000, 0, 0)
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, ipb(src), ipb(dst))
        return b"\x00" * 6 + b"\x11" * 6 + struct.pack(">H", 0x0800) + ip + tcp

    path = tmp_path / "benign.pcap"
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        frame = eth_ip_tcp("10.0.0.1", "10.0.0.2", 1234, 443)
        fh.write(struct.pack("<IIII", 1, 0, len(frame), len(frame)))
        fh.write(frame)

    result = _run_cli("analyze", str(path))
    assert result.returncode == 0
    assert "No alerts" in result.stdout
