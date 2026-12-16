from netscan.checks import run_checks
from netscan.scanner import PortResult, scan


def test_redis_without_auth_is_flagged(redis_like_server):
    result = scan("127.0.0.1", "127.0.0.1", [redis_like_server], timeout=0.5)
    findings = run_checks("127.0.0.1", result.ports, timeout=0.5)
    titles = [f.title for f in findings]
    assert any("Redis" in t and "no authentication" in t for t in titles)
    assert all(f.port == redis_like_server for f in findings)


def test_redis_with_auth_required_is_not_flagged(redis_like_server_with_auth):
    result = scan("127.0.0.1", "127.0.0.1", [redis_like_server_with_auth], timeout=0.5)
    findings = run_checks("127.0.0.1", result.ports, timeout=0.5)
    assert not any("Redis" in f.title for f in findings)


def test_ftp_anonymous_login_allowed_is_flagged(ftp_anonymous_server):
    result = scan("127.0.0.1", "127.0.0.1", [ftp_anonymous_server], timeout=0.5)
    findings = run_checks("127.0.0.1", result.ports, timeout=0.5)
    assert any("anonymous" in f.title.lower() for f in findings)


def test_ftp_anonymous_login_refused_is_not_flagged(ftp_closed_anonymous_server):
    result = scan("127.0.0.1", "127.0.0.1", [ftp_closed_anonymous_server], timeout=0.5)
    findings = run_checks("127.0.0.1", result.ports, timeout=0.5)
    assert not any("anonymous" in f.title.lower() for f in findings)


def test_active_probes_disabled_skips_ftp_and_redis_checks(ftp_anonymous_server):
    result = scan("127.0.0.1", "127.0.0.1", [ftp_anonymous_server], timeout=0.5)
    findings = run_checks("127.0.0.1", result.ports, timeout=0.5, active_probes=False)
    assert findings == []  # the only check for this port is the active FTP probe


def test_telnet_port_flagged_without_any_active_probe():
    """Telnet is inherently insecure by protocol design (plaintext), so this check fires
    on the port being open at all - no active probe needed, unlike FTP/Redis/Mongo."""
    closed_but_marked_open = [PortResult(port=23, open=True, service_guess="telnet", banner=None)]
    findings = run_checks("127.0.0.1", closed_but_marked_open, timeout=0.3, active_probes=False)
    assert any(f.port == 23 and "Telnet" in f.title for f in findings)


def test_closed_telnet_port_is_not_flagged():
    closed = [PortResult(port=23, open=False)]
    findings = run_checks("127.0.0.1", closed, timeout=0.3)
    assert findings == []


def test_server_header_disclosure_is_info_severity_only(http_like_server):
    import netscan.scanner as scanner_mod
    scanner_mod.HTTP_PORTS.add(http_like_server)
    try:
        result = scan("127.0.0.1", "127.0.0.1", [http_like_server], timeout=0.5)
    finally:
        scanner_mod.HTTP_PORTS.discard(http_like_server)
    # run_checks only recognizes the fixed port list for the Server: check, so fake the
    # port number onto one it recognizes to test the parsing logic in isolation.
    fake = PortResult(port=80, open=True, banner=result.open_ports[0].banner)
    findings = run_checks("127.0.0.1", [fake], timeout=0.3, active_probes=False)
    disclosure = [f for f in findings if "disclosed" in f.title]
    assert len(disclosure) == 1 and disclosure[0].severity == "info"
    assert "TotallyRealServer/9.9" in disclosure[0].detail


def test_findings_sorted_high_to_info():
    ports = [
        PortResult(port=23, open=True),  # high (telnet)
        PortResult(port=3389, open=True),  # medium (rdp)
        PortResult(port=80, open=True, banner="HTTP/1.0 200 OK\r\nServer: X/1\r\n"),  # info
    ]
    findings = run_checks("127.0.0.1", ports, active_probes=False)
    severities = [f.severity for f in findings]
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    assert severities == sorted(severities, key=lambda s: order[s])
