"""Detection rules. Each rule is a small, independent function that takes a list of
parsed events (already sorted by timestamp by the caller) and yields ``Alert``
objects. Every rule uses a sliding time window over events grouped by source IP (or
username) - no machine learning, no external threat-intel feeds, just the same kind
of pattern-matching a human analyst does by eye, made fast and consistent.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from .parsers import AuthEvent, WebEvent

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Alert:
    rule: str
    severity: str  # "low", "medium", "high"
    summary: str
    source: str  # the IP or username this alert is about
    first_seen: datetime
    last_seen: datetime
    count: int
    evidence: list[str] = field(default_factory=list)  # a few representative raw lines


def _group_by(events, key):
    groups = defaultdict(list)
    for e in events:
        groups[key(e)].append(e)
    return groups


def _sliding_windows(events_sorted, window: timedelta):
    """Yield distinct maximal time-bounded windows over sorted events.

    A window is anchored at each possible first event. Windows with the same
    right boundary are emitted once, avoiding duplicate alerts for a dense burst.
    This is a real sliding window: adjacent gaps cannot chain a run beyond the
    configured duration, and overlapping qualifying windows are still considered.
    """
    end = 0
    last_emitted_end = -1
    for start in range(len(events_sorted)):
        end = max(end, start + 1)
        anchor = events_sorted[start].timestamp
        while end < len(events_sorted) and events_sorted[end].timestamp - anchor <= window:
            end += 1
        if end != last_emitted_end:
            yield events_sorted[start:end]
            last_emitted_end = end


# --------------------------------------------------------------------- auth rules ---
def detect_brute_force(events: list[AuthEvent], threshold: int = 5,
                        window: timedelta = timedelta(seconds=60)) -> list[Alert]:
    alerts = []
    failed = [e for e in events if e.event_type == "failed"]
    by_ip = _group_by(failed, lambda e: e.ip)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        for burst in _sliding_windows(evs, window):
            if len(burst) >= threshold:
                alerts.append(Alert(
                    rule="auth.brute_force",
                    severity="high",
                    summary=f"{len(burst)} failed SSH password attempts from {ip} "
                            f"within {int((burst[-1].timestamp - burst[0].timestamp).total_seconds())}s",
                    source=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(burst),
                    evidence=[e.raw_line for e in burst[:3]],
                ))
    return alerts


def detect_user_enumeration(events: list[AuthEvent], threshold: int = 4,
                             window: timedelta = timedelta(seconds=60)) -> list[Alert]:
    alerts = []
    invalid = [e for e in events if e.event_type == "invalid_user"]
    by_ip = _group_by(invalid, lambda e: e.ip)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        for burst in _sliding_windows(evs, window):
            distinct_users = {e.username for e in burst}
            if len(distinct_users) >= threshold:
                alerts.append(Alert(
                    rule="auth.user_enumeration",
                    severity="medium",
                    summary=f"{ip} tried {len(distinct_users)} distinct invalid "
                            f"usernames within "
                            f"{int((burst[-1].timestamp - burst[0].timestamp).total_seconds())}s "
                            f"- looks like account/username enumeration",
                    source=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(distinct_users),
                    evidence=[e.raw_line for e in burst[:3]],
                ))
    return alerts


def detect_successful_after_failures(events: list[AuthEvent], threshold: int = 5,
                                      lookback: timedelta = timedelta(minutes=5)) -> list[Alert]:
    alerts = []
    by_ip = _group_by(events, lambda e: e.ip)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        for i, ev in enumerate(evs):
            if ev.event_type != "accepted":
                continue
            prior_failed = [
                p for p in evs[:i]
                if p.event_type == "failed" and p.username == ev.username
                and timedelta(0) <= ev.timestamp - p.timestamp <= lookback
            ]
            if len(prior_failed) >= threshold:
                alerts.append(Alert(
                    rule="auth.success_after_bruteforce",
                    severity="high",
                    summary=f"{ip} succeeded logging in as '{ev.username}' after "
                            f"{len(prior_failed)} failed attempts in the preceding "
                            f"{lookback.seconds // 60} minutes - possible compromised "
                            f"credential",
                    source=ip,
                    first_seen=prior_failed[0].timestamp,
                    last_seen=ev.timestamp,
                    count=len(prior_failed) + 1,
                    evidence=[p.raw_line for p in prior_failed[-2:]] + [ev.raw_line],
                ))
    return alerts


def detect_account_from_many_ips(events: list[AuthEvent], threshold: int = 3,
                                  window: timedelta = timedelta(minutes=10)) -> list[Alert]:
    alerts = []
    accepted = [e for e in events if e.event_type == "accepted"]
    by_user = _group_by(accepted, lambda e: e.username)
    for user, evs in by_user.items():
        evs.sort(key=lambda e: e.timestamp)
        for burst in _sliding_windows(evs, window):
            distinct_ips = {e.ip for e in burst}
            if len(distinct_ips) >= threshold:
                alerts.append(Alert(
                    rule="auth.account_from_many_ips",
                    severity="medium",
                    summary=f"Account '{user}' logged in successfully from "
                            f"{len(distinct_ips)} different IPs within "
                            f"{int((burst[-1].timestamp - burst[0].timestamp).total_seconds())}s",
                    source=user,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(distinct_ips),
                    evidence=[e.raw_line for e in burst[:3]],
                ))
    return alerts


def run_auth_detectors(events: list[AuthEvent], **kwargs) -> list[Alert]:
    events = sorted(events, key=lambda e: e.timestamp)
    alerts = []
    alerts += detect_brute_force(events)
    alerts += detect_user_enumeration(events)
    alerts += detect_successful_after_failures(events)
    alerts += detect_account_from_many_ips(events)
    return alerts


# ---------------------------------------------------------------------- web rules ---
_SCANNER_UA_PATTERNS = [
    "sqlmap", "nikto", "nmap", "nessus", "acunetix", "masscan", "wpscan",
    "dirbuster", "gobuster", "nuclei", "zgrab",
]

_INJECTION_PATTERNS = [
    re.compile(r"'\s*or\s*'?1'?\s*=\s*'?1", re.IGNORECASE),
    re.compile(r"union\s+select", re.IGNORECASE),
    re.compile(r"<script", re.IGNORECASE),
    re.compile(r"\.\./\.\./", re.IGNORECASE),
    re.compile(r";\s*drop\s+table", re.IGNORECASE),
    re.compile(r"\betc/passwd\b", re.IGNORECASE),
]


def detect_scanner_behavior(events: list[WebEvent], path_threshold: int = 10,
                             notfound_threshold: int = 5,
                             window: timedelta = timedelta(seconds=30)) -> list[Alert]:
    alerts = []
    by_ip = _group_by(events, lambda e: e.ip)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        for burst in _sliding_windows(evs, window):
            distinct_paths = {e.path for e in burst}
            not_found = [e for e in burst if e.status == 404]
            if len(distinct_paths) >= path_threshold:
                alerts.append(Alert(
                    rule="web.scanner_behavior",
                    severity="medium",
                    summary=f"{ip} requested {len(distinct_paths)} distinct paths "
                            f"within {int((burst[-1].timestamp - burst[0].timestamp).total_seconds())}s "
                            f"- looks like automated crawling/scanning",
                    source=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(distinct_paths),
                    evidence=[e.raw_line for e in burst[:3]],
                ))
            elif len(not_found) >= notfound_threshold:
                alerts.append(Alert(
                    rule="web.scanner_behavior",
                    severity="medium",
                    summary=f"{ip} generated {len(not_found)} 404s within "
                            f"{int((burst[-1].timestamp - burst[0].timestamp).total_seconds())}s "
                            f"- looks like path-guessing/scanning",
                    source=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(not_found),
                    evidence=[e.raw_line for e in not_found[:3]],
                ))
    return alerts


def detect_suspicious_user_agent(events: list[WebEvent]) -> list[Alert]:
    alerts = []
    by_ip_ua = defaultdict(list)
    for e in events:
        ua_lower = e.user_agent.lower()
        for pattern in _SCANNER_UA_PATTERNS:
            if pattern in ua_lower:
                by_ip_ua[(e.ip, pattern)].append(e)
                break
    for (ip, pattern), evs in by_ip_ua.items():
        evs.sort(key=lambda e: e.timestamp)
        alerts.append(Alert(
            rule="web.suspicious_user_agent",
            severity="high",
            summary=f"{ip} made {len(evs)} request(s) with a known scanning-tool "
                    f"user agent containing '{pattern}'",
            source=ip,
            first_seen=evs[0].timestamp,
            last_seen=evs[-1].timestamp,
            count=len(evs),
            evidence=[e.raw_line for e in evs[:3]],
        ))
    return alerts


def detect_injection_attempts(events: list[WebEvent]) -> list[Alert]:
    alerts = []
    by_ip = defaultdict(list)
    for e in events:
        # Decode %XX and "+" the same way a server would before matching - a raw
        # access-log line is URL-encoded, and the payload patterns below are written
        # against the decoded form (e.g. a literal space, not "+" or "%20").
        haystack = unquote_plus(f"{e.path}?{e.query}")
        if any(p.search(haystack) for p in _INJECTION_PATTERNS):
            by_ip[e.ip].append(e)
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        alerts.append(Alert(
            rule="web.injection_attempt",
            severity="high",
            summary=f"{ip} sent {len(evs)} request(s) containing SQLi/XSS/path-"
                    f"traversal-style payloads in the request line",
            source=ip,
            first_seen=evs[0].timestamp,
            last_seen=evs[-1].timestamp,
            count=len(evs),
            evidence=[e.raw_line for e in evs[:3]],
        ))
    return alerts


def run_web_detectors(events: list[WebEvent], **kwargs) -> list[Alert]:
    events = sorted(events, key=lambda e: e.timestamp)
    alerts = []
    alerts += detect_scanner_behavior(events)
    alerts += detect_suspicious_user_agent(events)
    alerts += detect_injection_attempts(events)
    return alerts
