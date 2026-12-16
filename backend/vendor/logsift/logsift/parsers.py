"""Parsers for the two log formats this tool understands: Linux syslog-style SSH auth
logs (``/var/log/auth.log``) and web server access logs in Combined Log Format
(Apache/nginx's default). Unparseable lines are skipped, not fatal - real log files
always have a few odd lines in them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime


class ParseError(ValueError):
    pass


# ----------------------------------------------------------------------- auth log ---
@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    host: str
    ip: str
    event_type: str  # "failed", "accepted", "invalid_user"
    username: str
    port: int | None
    raw_line: str


_AUTH_LINE_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<msg>.+)$"
)

_FAILED_RE = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
)
_ACCEPTED_RE = re.compile(
    r"^Accepted password for (?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
)
_INVALID_USER_RE = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)(?:\s+port\s+(?P<port>\d+))?"
)


def _parse_syslog_ts(ts: str, year: int) -> datetime:
    # Syslog timestamps have no year - the caller supplies one (defaults to "now").
    return datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")


def parse_auth_line(line: str, year: int) -> AuthEvent | None:
    line = line.rstrip("\n")
    if not line.strip():
        return None
    m = _AUTH_LINE_RE.match(line)
    if not m:
        return None
    msg = m.group("msg")

    fm = _FAILED_RE.match(msg)
    if fm:
        # "Failed password for invalid user X" should be classed as a failed
        # attempt against an invalid account - both signals matter, so we record it
        # as "failed" (it's still a password attempt) and the invalid-user detector
        # looks at the dedicated "Invalid user" log line instead, to avoid
        # double-counting a single event as two different things.
        return AuthEvent(
            timestamp=_parse_syslog_ts(m.group("ts"), year),
            host=m.group("host"),
            ip=fm.group("ip"),
            event_type="failed",
            username=fm.group("user"),
            port=int(fm.group("port")),
            raw_line=line,
        )

    am = _ACCEPTED_RE.match(msg)
    if am:
        return AuthEvent(
            timestamp=_parse_syslog_ts(m.group("ts"), year),
            host=m.group("host"),
            ip=am.group("ip"),
            event_type="accepted",
            username=am.group("user"),
            port=int(am.group("port")),
            raw_line=line,
        )

    im = _INVALID_USER_RE.match(msg)
    if im:
        port = int(im.group("port")) if im.group("port") else None
        return AuthEvent(
            timestamp=_parse_syslog_ts(m.group("ts"), year),
            host=m.group("host"),
            ip=im.group("ip"),
            event_type="invalid_user",
            username=im.group("user"),
            port=port,
            raw_line=line,
        )

    return None


def load_auth_log(path: str, year: int | None = None) -> list[AuthEvent]:
    if year is None:
        year = datetime.now().year
    events = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            ev = parse_auth_line(line, year)
            if ev:
                events.append(ev)
    return events


# ------------------------------------------------------------------------ web log ---
@dataclass(frozen=True)
class WebEvent:
    timestamp: datetime
    ip: str
    method: str
    path: str
    query: str
    protocol: str
    status: int
    size: int
    referrer: str
    user_agent: str
    raw_line: str


_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+(?P<protocol>HTTP/[\d.]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)\s+'
    r'"(?P<referrer>[^"]*)"\s+"(?P<ua>[^"]*)"'
)


def parse_web_line(line: str) -> WebEvent | None:
    line = line.rstrip("\n")
    if not line.strip():
        return None
    m = _COMBINED_RE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    target = m.group("target")
    if "?" in target:
        path, query = target.split("?", 1)
    else:
        path, query = target, ""
    size_raw = m.group("size")
    size = 0 if size_raw == "-" else int(size_raw)
    return WebEvent(
        timestamp=ts,
        ip=m.group("ip"),
        method=m.group("method"),
        path=path,
        query=query,
        protocol=m.group("protocol"),
        status=int(m.group("status")),
        size=size,
        referrer=m.group("referrer"),
        user_agent=m.group("ua"),
        raw_line=line,
    )


def load_web_log(path: str) -> list[WebEvent]:
    events = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            ev = parse_web_line(line)
            if ev:
                events.append(ev)
    return events
