"""Detection rules over a list of parsed packets. Same philosophy as the rest of this
project's siblings: small, independent, explainable rules - not machine learning -
each one looking for a specific, well-known pattern.
"""
from __future__ import annotations

import base64
import math
import re
import statistics
from collections import defaultdict
from dataclasses import dataclass, field

from .dns import parse_dns_query_name
from .pcap import Packet, TCP_FLAG_SYN, TCP_FLAG_ACK

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Alert:
    rule: str
    severity: str
    summary: str
    source: str
    count: int
    evidence: list[str] = field(default_factory=list)


# ------------------------------------------------------------- plaintext creds -----
_HTTP_BASIC_AUTH_RE = re.compile(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.IGNORECASE)
_HTTP_FORM_PASSWORD_RE = re.compile(rb"(?:^|&)(?:password|passwd|pwd)=([^&\s]+)", re.IGNORECASE)
_FTP_USER_RE = re.compile(rb"^USER\s+(\S+)", re.IGNORECASE | re.MULTILINE)
_FTP_PASS_RE = re.compile(rb"^PASS\s+(\S+)", re.IGNORECASE | re.MULTILINE)


def detect_plaintext_credentials(packets: list[Packet]) -> list[Alert]:
    alerts = []
    by_src = defaultdict(list)

    for p in packets:
        if p.proto != "tcp" or not p.payload:
            continue

        m = _HTTP_BASIC_AUTH_RE.search(p.payload)
        if m:
            try:
                decoded = base64.b64decode(m.group(1)).decode("utf-8", errors="replace")
            except Exception:
                decoded = "<undecodable>"
            by_src[("http_basic_auth", p.src_ip, p.dst_ip, p.dst_port)].append(
                (p, f"HTTP Basic Auth credentials sent in cleartext: {decoded!r}")
            )
            continue

        m = _HTTP_FORM_PASSWORD_RE.search(p.payload)
        if m:
            by_src[("http_form_password", p.src_ip, p.dst_ip, p.dst_port)].append(
                (p, f"HTTP form field with a password sent in cleartext over port {p.dst_port}")
            )
            continue

        um = _FTP_USER_RE.search(p.payload)
        pm = _FTP_PASS_RE.search(p.payload)
        if um or pm:
            which = []
            if um:
                which.append(f"USER {um.group(1).decode(errors='replace')}")
            if pm:
                which.append(f"PASS {pm.group(1).decode(errors='replace')}")
            by_src[("ftp_cleartext_login", p.src_ip, p.dst_ip, p.dst_port)].append(
                (p, f"FTP cleartext login: {', '.join(which)}")
            )

    for (kind, src, dst, port), items in by_src.items():
        alerts.append(Alert(
            rule="traffic.plaintext_credentials",
            severity="high",
            summary=f"{src} sent credentials to {dst}:{port} in cleartext ({kind})",
            source=src,
            count=len(items),
            evidence=[text for _, text in items[:3]],
        ))
    return alerts


# ----------------------------------------------------------------- port scan -------
def detect_port_scan(packets: list[Packet], distinct_port_threshold: int = 10,
                      window_seconds: float = 10.0) -> list[Alert]:
    alerts = []
    tcp = sorted((p for p in packets if p.proto == "tcp"), key=lambda p: p.timestamp)
    by_pair = defaultdict(list)
    for p in tcp:
        by_pair[(p.src_ip, p.dst_ip)].append(p)

    for (src, dst), pkts in by_pair.items():
        burst = [pkts[0]]
        bursts = []
        for p in pkts[1:]:
            if p.timestamp - burst[-1].timestamp <= window_seconds:
                burst.append(p)
            else:
                bursts.append(burst)
                burst = [p]
        bursts.append(burst)

        for b in bursts:
            distinct_ports = {p.dst_port for p in b}
            if len(distinct_ports) >= distinct_port_threshold:
                syn_only = sum(1 for p in b if p.tcp_flags == TCP_FLAG_SYN)
                flavor = "SYN scan" if syn_only == len(b) else "port scan"
                alerts.append(Alert(
                    rule="traffic.port_scan",
                    severity="high",
                    summary=f"{src} probed {len(distinct_ports)} distinct ports on {dst} "
                            f"within {b[-1].timestamp - b[0].timestamp:.1f}s ({flavor})",
                    source=src,
                    count=len(distinct_ports),
                    evidence=[f"{src} -> {dst}:{p.dst_port}" for p in b[:5]],
                ))
    return alerts


# ------------------------------------------------------------------ beaconing ------
def detect_beaconing(packets: list[Packet], min_connections: int = 5,
                      max_interval_stdev_fraction: float = 0.1) -> list[Alert]:
    """Flags a source repeatedly connecting to the same destination IP:port at
    suspiciously regular intervals - the hallmark of automated C2 beaconing rather
    than a human or a bursty application. "Regular" here means the standard
    deviation of the intervals between connections is small relative to their mean
    (so both a noisy, human-driven pattern and a one-off burst are left alone)."""
    alerts = []
    # One "connection" per SYN (or, for traffic without flags visible, per packet -
    # synthetic/simplified capture) to the same (src, dst, dport).
    by_flow = defaultdict(list)
    for p in packets:
        if p.proto != "tcp":
            continue
        if p.tcp_flags is None:
            continue
        if not (p.tcp_flags & TCP_FLAG_SYN) or (p.tcp_flags & TCP_FLAG_ACK):
            continue  # only count connection attempts (SYN, not SYN-ACK/ACK/data)
        by_flow[(p.src_ip, p.dst_ip, p.dst_port)].append(p.timestamp)

    for (src, dst, port), times in by_flow.items():
        times.sort()
        if len(times) < min_connections:
            continue
        intervals = [b - a for a, b in zip(times, times[1:], strict=False)]
        mean = statistics.mean(intervals)
        if mean <= 0:
            continue
        stdev = statistics.pstdev(intervals)
        if (stdev / mean) <= max_interval_stdev_fraction:
            alerts.append(Alert(
                rule="traffic.beaconing",
                severity="medium",
                summary=f"{src} connected to {dst}:{port} {len(times)} times at "
                        f"suspiciously regular ~{mean:.1f}s intervals "
                        f"(stdev {stdev:.2f}s) - looks like automated beaconing",
                source=src,
                count=len(times),
                evidence=[f"connection at t={t:.1f}s" for t in times[:5]],
            ))
    return alerts


# -------------------------------------------------------------- suspicious dns -----
_SUSPICIOUS_TLDS = {"xyz", "top", "tk", "zzz-tunnel"}


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = defaultdict(int)
    for c in s:
        counts[c] += 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def detect_suspicious_dns(packets: list[Packet], label_length_threshold: int = 30,
                           entropy_threshold: float = 3.5) -> list[Alert]:
    alerts = []
    by_src = defaultdict(list)
    for p in packets:
        if p.proto != "udp" or p.dst_port != 53:
            continue
        name = parse_dns_query_name(p.payload)
        if not name:
            continue
        labels = name.split(".")
        first_label = labels[0] if labels else ""
        tld = labels[-1].lower() if labels else ""
        is_long_random = len(first_label) >= label_length_threshold and _shannon_entropy(first_label) >= entropy_threshold
        is_bad_tld = tld in _SUSPICIOUS_TLDS
        if is_long_random or is_bad_tld:
            reason = []
            if is_long_random:
                reason.append(f"a {len(first_label)}-character high-entropy subdomain label "
                               f"(possible DNS tunneling)")
            if is_bad_tld:
                reason.append(f"a suspicious top-level domain ('.{tld}')")
            by_src[p.src_ip].append((name, " and ".join(reason)))

    for src, items in by_src.items():
        alerts.append(Alert(
            rule="traffic.suspicious_dns",
            severity="medium",
            summary=f"{src} made {len(items)} DNS lookup(s) for suspicious-looking names",
            source=src,
            count=len(items),
            evidence=[f"{name} ({reason})" for name, reason in items[:3]],
        ))
    return alerts


def run_all_detectors(packets: list[Packet]) -> list[Alert]:
    alerts = []
    alerts += detect_plaintext_credentials(packets)
    alerts += detect_port_scan(packets)
    alerts += detect_beaconing(packets)
    alerts += detect_suspicious_dns(packets)
    return alerts
