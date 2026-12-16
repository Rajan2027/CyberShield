from logsift.parsers import parse_auth_line, parse_web_line, load_auth_log, load_web_log


def test_parse_failed_password_line():
    ev = parse_auth_line(
        "Mar 15 10:08:20 webhost01 sshd[1234]: Failed password for root from 203.0.113.10 port 51000 ssh2",
        year=2026,
    )
    assert ev.event_type == "failed"
    assert ev.username == "root"
    assert ev.ip == "203.0.113.10"
    assert ev.port == 51000
    assert ev.timestamp.month == 3 and ev.timestamp.day == 15 and ev.timestamp.hour == 10


def test_parse_failed_password_invalid_user_still_classed_as_failed():
    ev = parse_auth_line(
        "Mar 15 10:08:20 webhost01 sshd[1234]: Failed password for invalid user bob from 203.0.113.10 port 51000 ssh2",
        year=2026,
    )
    assert ev.event_type == "failed"
    assert ev.username == "bob"


def test_parse_accepted_password_line():
    ev = parse_auth_line(
        "Mar 15 10:08:20 webhost01 sshd[1234]: Accepted password for alice from 198.51.100.2 port 50000 ssh2",
        year=2026,
    )
    assert ev.event_type == "accepted"
    assert ev.username == "alice"


def test_parse_invalid_user_line():
    ev = parse_auth_line(
        "Mar 15 10:08:20 webhost01 sshd[1234]: Invalid user test from 198.51.100.20 port 52000",
        year=2026,
    )
    assert ev.event_type == "invalid_user"
    assert ev.username == "test"
    assert ev.port == 52000


def test_parse_auth_line_ignores_unrelated_lines():
    assert parse_auth_line("", year=2026) is None
    assert parse_auth_line("Mar 15 10:08:20 webhost01 systemd[1]: Started session.", year=2026) is None
    assert parse_auth_line("not a log line at all", year=2026) is None


def test_load_auth_log_skips_unparseable_lines(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text(
        "Mar 15 10:00:00 host sshd[1]: Accepted password for alice from 1.2.3.4 port 1 ssh2\n"
        "garbage line that is not a log entry\n"
        "\n"
        "Mar 15 10:00:05 host sshd[1]: Failed password for bob from 1.2.3.4 port 2 ssh2\n"
    )
    events = load_auth_log(str(p), year=2026)
    assert len(events) == 2
    assert events[0].event_type == "accepted"
    assert events[1].event_type == "failed"


def test_parse_web_combined_log_line():
    line = '203.0.113.5 - - [15/Mar/2026:10:23:41 +0000] "GET /admin?x=1 HTTP/1.1" 404 162 "http://ref" "curl/8.0"'
    ev = parse_web_line(line)
    assert ev.ip == "203.0.113.5"
    assert ev.method == "GET"
    assert ev.path == "/admin"
    assert ev.query == "x=1"
    assert ev.status == 404
    assert ev.size == 162
    assert ev.referrer == "http://ref"
    assert ev.user_agent == "curl/8.0"
    assert ev.timestamp.year == 2026 and ev.timestamp.hour == 10


def test_parse_web_line_dash_size_is_zero():
    line = '203.0.113.5 - - [15/Mar/2026:10:23:41 +0000] "GET / HTTP/1.1" 304 - "-" "Mozilla/5.0"'
    ev = parse_web_line(line)
    assert ev.size == 0


def test_load_web_log_skips_unparseable_lines(tmp_path):
    p = tmp_path / "access.log"
    p.write_text(
        '1.2.3.4 - - [15/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "UA"\n'
        "not a valid access log line\n"
        '1.2.3.4 - - [15/Mar/2026:10:00:01 +0000] "GET /x HTTP/1.1" 200 1 "-" "UA"\n'
    )
    events = load_web_log(str(p))
    assert len(events) == 2
