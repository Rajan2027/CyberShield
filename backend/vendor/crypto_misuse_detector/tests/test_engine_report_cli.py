"""Engine, report, model and CLI tests using only synthetic files in tmp_path."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from detector.engine import _discover_python_files, scan_paths
from detector.models import Finding, Severity
from detector.report import to_html, to_json

PKG_DIR = Path(__file__).resolve().parents[1]
WEAK = "import hashlib\nh = hashlib.md5(b'x')\n"


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "weak.py").write_text(WEAK)
    (tmp_path / "pkg" / "clean.py").write_text("x = 1\n")
    (tmp_path / "pkg" / "notes.txt").write_text(WEAK)
    for noise in (".git", "__pycache__", "venv", ".venv", "node_modules"):
        (tmp_path / noise).mkdir()
        (tmp_path / noise / "skip.py").write_text(WEAK)
    return tmp_path


def make_finding(**kw):
    base = dict(rule_id="weak-hash", title="Weak hash", severity=Severity.HIGH, file_path="a.py", line=3,
                code_snippet="h = md5()", description="d", remediation="use sha256", cwe="CWE-328")
    base.update(kw)
    return Finding(**base)


# ---------------------------------------------------------------- engine
def test_discovery_skips_noise_directories_and_non_python(tree):
    found = _discover_python_files(str(tree))
    assert [Path(p).name for p in found] == ["clean.py", "weak.py"]


def test_discovery_of_single_files(tree):
    assert _discover_python_files(str(tree / "pkg" / "weak.py")) == [str(tree / "pkg" / "weak.py")]
    assert _discover_python_files(str(tree / "pkg" / "notes.txt")) == []


def test_scan_paths_counts_findings_and_dedupes_overlapping_paths(tree):
    result = scan_paths([str(tree), str(tree / "pkg" / "weak.py")])
    assert result["stats"]["files_scanned"] == 2
    assert result["stats"]["total_findings"] == len(result["findings"]) >= 1
    assert result["errors"] == []


def test_scan_paths_reports_syntax_and_read_errors_without_aborting(tmp_path):
    (tmp_path / "bad.py").write_text("def broken(:\n")
    (tmp_path / "ok.py").write_text(WEAK)
    (tmp_path / "binary.py").write_bytes(b"\xff\xfe\x00\x00 not utf-8 \x80")
    result = scan_paths([str(tmp_path)])
    assert result["stats"]["files_with_errors"] == len(result["errors"]) >= 1
    assert any("bad.py" in e for e in result["errors"])
    assert result["stats"]["files_scanned"] >= 1  # ok.py still scanned


def test_scan_of_missing_path_is_empty(tmp_path):
    result = scan_paths([str(tmp_path / "does-not-exist")])
    assert result["stats"] == {"files_scanned": 0, "files_with_errors": 0, "total_findings": 0}


# ----------------------------------------------------------------- models
def test_finding_sort_key_orders_by_severity_then_location():
    items = [make_finding(severity=Severity.LOW, line=1), make_finding(severity=Severity.CRITICAL, line=9),
             make_finding(severity=Severity.CRITICAL, line=2), make_finding(severity=Severity.INFO)]
    ordered = sorted(items, key=lambda f: f.sort_key())
    assert [(f.severity.value, f.line) for f in ordered] == [("CRITICAL", 2), ("CRITICAL", 9), ("LOW", 1), ("INFO", 3)]


def test_finding_to_dict_uses_plain_severity_string():
    data = make_finding().to_dict()
    assert data["severity"] == "HIGH" and json.dumps(data)


# ----------------------------------------------------------------- report
def test_json_report_structure():
    findings = [make_finding(), make_finding(severity=Severity.LOW, line=1)]
    data = json.loads(to_json(findings, {"files_scanned": 1}, ["x.py: error"]))
    assert data["summary_by_severity"] == {"HIGH": 1, "LOW": 1}
    assert [f["severity"] for f in data["findings"]] == ["HIGH", "LOW"]
    assert data["errors"] == ["x.py: error"] and data["generated_at"].endswith("+00:00")


def test_html_report_escapes_untrusted_content():
    evil = make_finding(title="<script>alert(1)</script>", file_path='"><img src=x onerror=alert(1)>',
                        code_snippet="<b>&</b>", description="<i>d</i>", remediation="<u>r</u>",
                        rule_id="<r>", cwe="<c>")
    html = to_html([evil], {"files_scanned": 1, "total_findings": 1}, ["<bad>.py: <err>"])
    for raw in ("<script>alert(1)</script>", "<img src=x", "<b>&</b>", "<i>d</i>", "<u>r</u>", "<bad>"):
        assert raw not in html
    assert "&lt;script&gt;" in html and "&quot;&gt;&lt;img" in html


def test_html_report_without_findings_or_errors():
    html = to_html([], {"files_scanned": 0, "total_findings": 0}, [])
    assert "No findings." in html and "Files skipped" not in html and html.startswith("<!DOCTYPE html>")


def test_html_report_without_remediation_and_with_errors_section():
    html = to_html([make_finding(remediation="")], {}, ["a.py: boom"])
    assert "Remediation:" not in html and "Files skipped due to errors" in html and "a.py: boom" in html


# -------------------------------------------------------------------- CLI
def run_cli(*args, cwd):
    return subprocess.run([sys.executable, str(PKG_DIR / "main.py"), *args], cwd=cwd,
                          capture_output=True, text=True, timeout=60, env={"PYTHONPATH": str(PKG_DIR)})


def test_cli_writes_html_and_json_by_extension(tree, tmp_path):
    out_html, out_json = tmp_path / "r.html", tmp_path / "r.json"
    assert run_cli(str(tree / "pkg"), "-o", str(out_html), cwd=tmp_path).returncode == 0
    assert out_html.read_text().startswith("<!DOCTYPE html>")
    done = run_cli(str(tree / "pkg"), "-o", str(out_json), cwd=tmp_path)
    assert "Scanned 2 file(s)" in done.stdout and json.loads(out_json.read_text())["stats"]["files_scanned"] == 2


def test_cli_fail_on_threshold(tree, tmp_path):
    out = str(tmp_path / "r.json")
    failing = run_cli(str(tree / "pkg" / "weak.py"), "-o", out, "--fail-on", "LOW", cwd=tmp_path)
    assert failing.returncode == 1 and "FAIL:" in failing.stderr
    passing = run_cli(str(tree / "pkg" / "clean.py"), "-o", out, "--fail-on", "LOW", cwd=tmp_path)
    assert passing.returncode == 0


def test_cli_reports_skipped_files(tmp_path):
    (tmp_path / "bad.py").write_text("def broken(:\n")
    done = run_cli(str(tmp_path), "-o", str(tmp_path / "r.json"), cwd=tmp_path)
    assert done.returncode == 0 and "skipped due to errors" in done.stdout
