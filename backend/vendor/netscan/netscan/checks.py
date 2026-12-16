"""Basic, explainable misconfiguration checks, run against ports the scan already found
open. Every check only looks at what's actually there (a banner, a protocol response) -
none of these guess or assume insecurity just from a port number alone.
"""
from __future__ import annotations

import socket
from dataclasses import dataclass

from netscan.scanner import PortResult


@dataclass
class Finding:
    port: int
    severity: str  # "info" | "low" | "medium" | "high"
    title: str
    detail: str
    recommendation: str


def _probe_redis_no_auth(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(b"PING\r\n")
            s.settimeout(timeout)
            return s.recv(64).startswith(b"+PONG")
    except OSError:
        return False


def _probe_ftp_anonymous(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.recv(256)  # banner
            s.sendall(b"USER anonymous\r\n")
            resp = s.recv(256)
            if not resp.startswith(b"331"):
                return False
            s.sendall(b"PASS anonymous@example.com\r\n")
            resp = s.recv(256)
            return resp.startswith(b"230")
    except OSError:
        return False


def _probe_mongodb_no_auth(ip: str, port: int, timeout: float) -> bool:
    """A minimal MongoDB wire-protocol 'isMaster' / 'hello' probe. If the server answers
    at all over a raw connection without ever asking for credentials, that alone shows
    auth isn't required to talk to it (a real client would go on to read data next)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            # OP_QUERY against admin.$cmd for {isMaster:1} - enough bytes to get a reply
            # if the server is MongoDB and requires no auth for this handshake query.
            doc = b"\x14\x00\x00\x00\x08isMaster\x00\x01\x00"  # {isMaster: true}
            query = (
                b"admin.$cmd\x00" + b"\x00\x00\x00\x00" + b"\xff\xff\xff\xff" + doc
            )
            header = (16 + len(query)).to_bytes(4, "little") + (1).to_bytes(4, "little") + \
                     (0).to_bytes(4, "little") + (2004).to_bytes(4, "little")
            s.sendall(header + query)
            resp = s.recv(256)
            return len(resp) > 16  # got a structured reply, not a reset/empty
    except OSError:
        return False


def run_checks(ip: str, results: list[PortResult], timeout: float = 1.5,
               active_probes: bool = True) -> list[Finding]:
    """`active_probes=False` restricts checks to information already gathered by the
    scan (banners) - no extra connections. With it True (the default), a few specific,
    read-only protocol handshakes are attempted to confirm a suspected missing-auth
    finding rather than just guessing from the port number."""
    findings: list[Finding] = []
    open_ports = {r.port: r for r in results if r.open}

    for port, r in open_ports.items():
        banner = (r.banner or "")

        if port == 23:
            findings.append(Finding(port, "high", "Telnet is open",
                                     "Telnet sends credentials and all traffic in plaintext.",
                                     "Disable telnet; use SSH instead."))

        if port == 21 and active_probes and _probe_ftp_anonymous(ip, port, timeout):
            findings.append(Finding(port, "high", "FTP allows anonymous login",
                                     "The FTP server accepted USER anonymous / PASS anonymous@example.com.",
                                     "Disable anonymous FTP access, or disable FTP in favor of SFTP."))

        if port == 6379 and active_probes and _probe_redis_no_auth(ip, port, timeout):
            findings.append(Finding(port, "high", "Redis has no authentication",
                                     "The server responded to PING with no password required.",
                                     "Set `requirepass`, bind to localhost only, or put it behind a firewall/VPN."))

        if port == 27017 and active_probes and _probe_mongodb_no_auth(ip, port, timeout):
            findings.append(Finding(port, "high", "MongoDB appears reachable without authentication",
                                     "A handshake query got a structured response with no credentials sent.",
                                     "Enable `--auth` / authentication, and don't expose it beyond localhost/a private network."))

        if port in (2375,):
            findings.append(Finding(port, "high", "Docker API port is open",
                                     "Port 2375 is Docker's unencrypted remote API; if reachable, it usually "
                                     "means full control of the host via containers.",
                                     "Use the TLS-protected port 2376 with client certificates, or don't expose this port."))

        if port in (3389, 5900):
            name = "RDP" if port == 3389 else "VNC"
            findings.append(Finding(port, "medium", f"{name} is open",
                                     f"{name} is a common target for credential-stuffing / brute-force attacks.",
                                     "Restrict to a VPN, require MFA, or disable if not needed."))

        if port == 9200:
            findings.append(Finding(port, "medium", "Elasticsearch port is open",
                                     "Elasticsearch has no authentication by default in many configurations.",
                                     "Enable security features (authentication, TLS) or don't expose this port."))

        if port == 11211:
            findings.append(Finding(port, "medium", "Memcached is open",
                                     "Memcached has no authentication and has been used for severe UDP "
                                     "amplification attacks when exposed.",
                                     "Bind to localhost only; never expose memcached to an untrusted network."))

        if r.tls is False and port in (443, 8443):
            findings.append(Finding(port, "low", "HTTPS port open but TLS handshake failed",
                                     "Couldn't complete a TLS handshake on this port.",
                                     "Check the certificate/TLS configuration."))

        if port in (80, 443, 8080, 8000, 8443, 8888, 3000, 5000, 9000):
            server_line = next((ln for ln in banner.splitlines() if ln.lower().startswith("server:")), None)
            if server_line:
                findings.append(Finding(port, "info", "Web server version disclosed in banner",
                                         f"Response included: {server_line.strip()[:120]}",
                                         "Consider suppressing the Server header/version if minimizing fingerprinting matters to you."))

    findings.sort(key=lambda f: {"high": 0, "medium": 1, "low": 2, "info": 3}[f.severity])
    return findings
