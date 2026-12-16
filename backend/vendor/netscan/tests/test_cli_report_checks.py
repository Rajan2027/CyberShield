"""CLI, report and protocol-probe tests. All traffic stays in-process or on loopback fakes."""
import json

import pytest

from netscan import checks, cli, report
from netscan.checks import Finding, run_checks
from netscan.scanner import PortResult, ScanResult
from netscan.targets import Target, TargetError


class FakeSocket:
    """Minimal context-manager socket that replays canned replies."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def settimeout(self, _t):
        pass

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, _n):
        return self.replies.pop(0) if self.replies else b""


def fake_connect(replies):
    return lambda *_a, **_k: FakeSocket(replies)


def refuse(*_a, **_k):
    raise OSError("refused")


# ---------------------------------------------------------------- probes
def test_redis_probe(monkeypatch):
    monkeypatch.setattr(checks.socket, "create_connection", fake_connect([b"+PONG\r\n"]))
    assert checks._probe_redis_no_auth("127.0.0.1", 6379, 0.1) is True
    monkeypatch.setattr(checks.socket, "create_connection", fake_connect([b"-NOAUTH\r\n"]))
    assert checks._probe_redis_no_auth("127.0.0.1", 6379, 0.1) is False
    monkeypatch.setattr(checks.socket, "create_connection", refuse)
    assert checks._probe_redis_no_auth("127.0.0.1", 6379, 0.1) is False


def test_ftp_anonymous_probe(monkeypatch):
    monkeypatch.setattr(checks.socket, "create_connection", fake_connect([b"220 hi", b"331 ok", b"230 in"]))
    assert checks._probe_ftp_anonymous("127.0.0.1", 21, 0.1) is True
    monkeypatch.setattr(checks.socket, "create_connection", fake_connect([b"220 hi", b"530 no"]))
    assert checks._probe_ftp_anonymous("127.0.0.1", 21, 0.1) is False
    monkeypatch.setattr(checks.socket, "create_connection", fake_connect([b"220 hi", b"331 ok", b"530 no"]))
    assert checks._probe_ftp_anonymous("127.0.0.1", 21, 0.1) is False
    monkeypatch.setattr(checks.socket, "create_connection", refuse)
    assert checks._probe_ftp_anonymous("127.0.0.1", 21, 0.1) is False


def test_mongodb_probe(monkeypatch):
    monkeypatch.setattr(checks.socket, "create_connection", fake_connect([b"x" * 40]))
    assert checks._probe_mongodb_no_auth("127.0.0.1", 27017, 0.1) is True
    monkeypatch.setattr(checks.socket, "create_connection", fake_connect([b""]))
    assert checks._probe_mongodb_no_auth("127.0.0.1", 27017, 0.1) is False
    monkeypatch.setattr(checks.socket, "create_connection", refuse)
    assert checks._probe_mongodb_no_auth("127.0.0.1", 27017, 0.1) is False


# ------------------------------------------------------------ run_checks
def ports(*specs):
    return [PortResult(port=p, open=True, banner=b, tls=t) for p, b, t in specs]


def titles(findings):
    return {f.title for f in findings}


def test_run_checks_flags_risky_open_ports_without_active_probes():
    found = run_checks("127.0.0.1", ports((23, None, False), (2375, None, False), (3389, None, False),
                                           (5900, None, False), (9200, None, False), (11211, None, False),
                                           (443, None, False)), active_probes=False)
    names = titles(found)
    assert "Telnet is open" in names and "Docker API port is open" in names
    assert "RDP is open" in names and "VNC is open" in names
    assert "Elasticsearch port is open" in names and "Memcached is open" in names
    assert "HTTPS port open but TLS handshake failed" in names
    assert {f.severity for f in found} <= {"high", "medium", "low", "info"}


def test_run_checks_active_probes_confirm_missing_auth(monkeypatch):
    monkeypatch.setattr(checks, "_probe_redis_no_auth", lambda *a: True)
    monkeypatch.setattr(checks, "_probe_ftp_anonymous", lambda *a: True)
    monkeypatch.setattr(checks, "_probe_mongodb_no_auth", lambda *a: True)
    found = run_checks("127.0.0.1", ports((21, None, False), (6379, None, False), (27017, None, False)))
    assert {"Redis has no authentication", "FTP allows anonymous login"} <= titles(found)
    assert any("MongoDB" in f.title for f in found)
    quiet = run_checks("127.0.0.1", ports((21, None, False), (6379, None, False), (27017, None, False)),
                       active_probes=False)
    assert quiet == []


def test_run_checks_ignores_closed_ports():
    closed = [PortResult(port=23, open=False)]
    assert run_checks("127.0.0.1", closed) == []


def test_run_checks_http_banner_findings():
    banner = "HTTP/1.1 200 OK\r\nServer: Apache/2.2.15 (CentOS)\r\n\r\n"
    found = run_checks("127.0.0.1", ports((80, banner, False)), active_probes=False)
    assert isinstance(found, list)  # banner heuristics must never raise on odd input
    run_checks("127.0.0.1", ports((80, "garbage\x00\xff", False), (8080, "", False)), active_probes=False)


# ---------------------------------------------------------------- report
def sample():
    result = ScanResult(host="h.example", ip="10.0.0.5", duration_seconds=1.234, ports=[
        PortResult(port=22, open=True, service_guess="ssh", banner="SSH-2.0-OpenSSH\nmore"),
        PortResult(port=443, open=True, service_guess="https", tls=True),
        PortResult(port=81, open=False)])
    return result, [Finding(23, "high", "Telnet is open", "plaintext", "use ssh")]


def test_text_report_lists_ports_and_findings():
    text = report.to_text(*sample())
    assert "2 open port(s) of 3 scanned" in text
    assert "22/tcp  open  ssh" in text and "[tls]" in text and "banner: SSH-2.0-OpenSSH" in text
    assert "more" not in text  # only the first banner line is shown
    assert "[HIGH  ] port 23: Telnet is open" in text and "use ssh" in text


def test_text_report_without_open_ports_or_findings():
    text = report.to_text(ScanResult(host="h", ip="1.2.3.4", ports=[PortResult(port=1, open=False)]), [])
    assert "(no open ports found)" in text and "Findings" not in text


def test_json_report_is_valid_and_complete():
    data = json.loads(report.to_json(*sample()))
    assert data["ip"] == "10.0.0.5" and data["duration_seconds"] == 1.23
    assert [p["port"] for p in data["open_ports"]] == [22, 443]
    assert data["findings"][0]["severity"] == "high"


# ------------------------------------------------------------------- CLI
@pytest.fixture
def stub_scan(monkeypatch):
    def fake_resolve(host):
        return Target(host=host, ip="127.0.0.1", is_private_or_loopback=True)
    monkeypatch.setattr(cli, "resolve_target", fake_resolve)
    result = ScanResult(host="x", ip="127.0.0.1", ports=[PortResult(port=22, open=True, service_guess="ssh")])
    monkeypatch.setattr(cli, "scan", lambda host, ip, ports, **kw: (kw["on_progress"](1, 1), result)[1])
    monkeypatch.setattr(cli, "run_checks", lambda *a, **k: [])
    return result


def test_cli_text_output_and_banner(stub_scan, capsys):
    assert cli.main(["127.0.0.1", "--ports", "22"]) == 0
    out, err = capsys.readouterr()
    assert "open port(s)" in out and "only scan hosts you own" in err and "scanning 127.0.0.1" in err


def test_cli_json_mode_is_quiet_and_machine_readable(stub_scan, capsys):
    assert cli.main(["127.0.0.1", "--json"]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["ip"] == "127.0.0.1" and err == ""


def test_cli_high_severity_finding_sets_exit_code_1(stub_scan, monkeypatch, capsys):
    monkeypatch.setattr(cli, "run_checks", lambda *a, **k: [Finding(23, "high", "t", "d", "r")])
    assert cli.main(["127.0.0.1", "--quiet", "--no-active-checks", "--no-banners"]) == 1


def test_cli_multiple_hosts_prints_separator(stub_scan, capsys):
    assert cli.main(["127.0.0.1", "127.0.0.2", "--quiet"]) == 0
    assert capsys.readouterr().out.count("Scan of") == 2


def test_cli_bad_port_spec_and_bad_host_exit_2(monkeypatch, capsys):
    assert cli.main(["127.0.0.1", "--ports", "99999"]) == 2
    monkeypatch.setattr(cli, "resolve_target", lambda h: (_ for _ in ()).throw(TargetError("nope")))
    assert cli.main(["bad host", "--ports", "22", "--quiet"]) == 2
    assert "error:" in capsys.readouterr().err


def test_cli_refuses_unauthorized_public_target(monkeypatch, capsys):
    monkeypatch.setattr(cli, "resolve_target", lambda h: Target(host=h, ip="8.8.8.8", is_private_or_loopback=False))
    assert cli.main(["8.8.8.8", "--ports", "53", "--quiet"]) == 1
    assert "error:" in capsys.readouterr().err


def test_cli_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0 and "netscan" in capsys.readouterr().out


def test_module_entrypoint_runs_help(capsys):
    import runpy
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("netscan", run_name="__main__", alter_sys=True)
    assert exc.value.code in (0, 2)
