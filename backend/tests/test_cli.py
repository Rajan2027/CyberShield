import json

import pytest

from backend import cli

JS_BAD = 'const h = require("crypto").createHash("md5");\nconst awsKey = "AKIAABCDEFGHIJKLMNOP";\n'
PY_BAD = "import hashlib\nh = hashlib.md5(b'x')\n"


@pytest.fixture()
def project(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.js").write_text(JS_BAD)
    (tmp_path / "src" / "b.py").write_text(PY_BAD)
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "skip.js").write_text(JS_BAD)
    (tmp_path / "src" / "broken.py").write_text("def (:\n")
    (tmp_path / "readme.md").write_text("x")
    return tmp_path


def test_scan_finds_issues_skips_vendor_dirs_and_reports_syntax_errors(project):
    findings, notes, scanned = cli.scan_path(project)
    files = {f["file_path"] for f in findings}
    assert files == {"src/a.js", "src/b.py"} and scanned == 3
    assert any("broken.py" in n and "syntax error" in n for n in notes)
    assert findings[0]["severity"] in {"HIGH", "CRITICAL"}  # worst first


def test_exit_codes_follow_threshold(project, capsys):
    assert cli.main(["scan", str(project), "--fail-on", "high"]) == 1
    assert cli.main(["scan", str(project), "--fail-on", "critical"]) == 0
    assert cli.main(["scan", str(project), "--fail-on", "none"]) == 0
    assert cli.main(["scan", str(project / "nope")]) == 2
    assert "finding(s)" in capsys.readouterr().out


def test_sarif_output_is_valid_shape_and_never_leaks_secrets(project, tmp_path, capsys):
    out = tmp_path / "r.sarif"
    cli.main(["scan", str(project), "--format", "sarif", "--output", str(out), "--fail-on", "none"])
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0" and doc["runs"][0]["tool"]["driver"]["name"] == "CyberShield"
    results = doc["runs"][0]["results"]
    assert results and all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in results)
    assert {r["level"] for r in results} <= {"error", "warning", "note"}
    rule_ids = {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in results} <= rule_ids
    assert "AKIAABCDEFGHIJKLMNOP" not in out.read_text()


def test_json_format_and_single_file(project, capsys):
    cli.main(["scan", str(project / "src" / "a.js"), "--format", "json", "--fail-on", "none"])
    data = json.loads(capsys.readouterr().out)
    assert data["files_scanned"] == 1 and data["finding_count"] >= 2


def test_exclude_option(project):
    findings, _, _ = cli.scan_path(project, {"src"})
    assert findings == []


def test_webcheck_command_reports_and_gates(monkeypatch, capsys):
    from backend import webcheck

    monkeypatch.setattr(webcheck, "check_url", lambda url, authorized=False: {"url": url, "status": 200, "findings": [
        {"id": "x", "severity": "medium", "title": "Missing CSP", "detail": "", "fix": ""}]})
    assert cli.main(["webcheck", "http://127.0.0.1/", "--fail-on", "medium"]) == 1
    assert cli.main(["webcheck", "http://127.0.0.1/"]) == 0
    assert "Missing CSP" in capsys.readouterr().out

    def boom(url, authorized=False):
        raise webcheck.WebCheckError("blocked")
    monkeypatch.setattr(webcheck, "check_url", boom)
    assert cli.main(["webcheck", "https://example.com/"]) == 2
