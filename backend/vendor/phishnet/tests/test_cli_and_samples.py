"""CLI subprocess tests, plus end-to-end tests against the bundled sample .eml files
that check every crafted scenario fires exactly the indicators it's meant to, and
that the benign sample stays completely clean.
"""
import json
import subprocess
import sys
from pathlib import Path

from phishnet.eml import load_eml
from phishnet.score import analyze

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


def _run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "phishnet.cli", *args],
        capture_output=True, text=True, cwd=str(ROOT),
    )


def test_phishing_sample_fires_every_crafted_indicator():
    email = load_eml(str(SAMPLES / "phishing_example.eml"))
    analysis = analyze(email)

    checks = sorted(i.check for i in analysis.indicators)
    assert checks == sorted([
        "header.display_name_brand_mismatch",
        "header.reply_to_mismatch",
        "header.authentication_failure",
        "header.authentication_failure",
        "header.authentication_failure",
        "link.masked_link",
        "link.ip_literal_url",
        "content.pressure_language",
        "attachment.double_extension",
    ])
    assert analysis.score == 100
    assert analysis.verdict == "likely phishing"


def test_benign_sample_has_no_indicators():
    email = load_eml(str(SAMPLES / "benign_example.eml"))
    analysis = analyze(email)
    assert analysis.indicators == []
    assert analysis.score == 0
    assert analysis.verdict == "low risk"


def test_cli_analyze_phishing_sample_exits_high_risk():
    result = _run_cli("analyze", str(SAMPLES / "phishing_example.eml"))
    assert result.returncode == 2
    assert "likely phishing" in result.stdout


def test_cli_analyze_benign_sample_exits_zero():
    result = _run_cli("analyze", str(SAMPLES / "benign_example.eml"))
    assert result.returncode == 0
    assert "No phishing indicators found" in result.stdout


def test_cli_json_output_is_valid_json():
    result = _run_cli("analyze", str(SAMPLES / "phishing_example.eml"), "--json")
    data = json.loads(result.stdout)
    assert data["score"] == 100
    assert data["indicator_count"] == 9
