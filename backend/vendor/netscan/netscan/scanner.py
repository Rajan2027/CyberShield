"""TCP connect scanning and banner grabbing.

Uses plain `connect()` (a full TCP handshake), not a raw-socket SYN scan - SYN scanning
needs root/raw sockets and is stealthier, which has no place in a tool meant for scanning
your own network. A connect scan is slower but needs no special privileges and is exactly
as visible as a normal client connecting.
"""
from __future__ import annotations

import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 587: "submission", 631: "ipp", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker",
    3000: "dev-http", 3306: "mysql", 3389: "rdp", 5000: "dev-http", 5432: "postgresql",
    5672: "amqp", 5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "kubernetes-api",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9092: "kafka", 9200: "elasticsearch", 11211: "memcached",
    27017: "mongodb",
}

# Services commonly left without authentication or using it insecurely by default -
# flagged by the checks module if they're actually open, not assumed insecure just for
# being present.
WATCH_PORTS = {23, 111, 2375, 5900, 6379, 9200, 11211, 27017, 445, 3389}


@dataclass
class PortResult:
    port: int
    open: bool
    service_guess: str | None = None
    banner: str | None = None
    tls: bool = False
    error: str | None = None


@dataclass
class ScanResult:
    host: str
    ip: str
    ports: list[PortResult] = field(default_factory=list)
    duration_seconds: float = 0.0

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.open]


HTTP_PORTS = {80, 8080, 8000, 8888, 3000, 5000, 9000}
HTTPS_PORTS = {443, 8443}


def _probe_banner(sock: socket.socket, port: int) -> tuple[str | None, bool]:
    """Best-effort: send a tiny protocol-appropriate nudge, read whatever comes back.
    Never raises - banner grabbing is opportunistic, a failure here isn't a scan error.

    For HTTP(S), the full response head is kept (so the Server: header survives); for
    anything else, only the first line is kept - plain banners (SSH, FTP, SMTP) put
    everything useful there, and keeping more risks binary noise in the output."""
    try:
        sock.settimeout(1.5)
        if port in HTTP_PORTS:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = sock.recv(1024)
            return data.decode(errors="replace").strip()[:500] or None, False
        if port in HTTPS_PORTS:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                tls_sock = ctx.wrap_socket(sock)
                tls_sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                data = tls_sock.recv(1024)
                return data.decode(errors="replace").strip()[:500] or None, True
            except Exception:
                return None, False
        data = sock.recv(512)
        first_line = data.decode(errors="replace").splitlines()[0] if data else ""
        return first_line.strip()[:200] or None, False
    except Exception:
        return None, False


def _scan_one(ip: str, port: int, timeout: float, grab_banner: bool) -> PortResult:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        rc = sock.connect_ex((ip, port))
        if rc != 0:
            return PortResult(port=port, open=False)
        banner, tls = (None, False)
        if grab_banner:
            banner, tls = _probe_banner(sock, port)
        return PortResult(port=port, open=True, service_guess=COMMON_PORTS.get(port),
                          banner=banner, tls=tls)
    except OSError as exc:
        return PortResult(port=port, open=False, error=str(exc))
    finally:
        sock.close()


def scan(host: str, ip: str, ports: list[int], timeout: float = 1.0, max_workers: int = 100,
         grab_banners: bool = True, on_progress=None) -> ScanResult:
    """Scans `ports` on `ip`. `on_progress(done, total)` is called after each port if given,
    so a CLI can show progress without the scanner knowing about any UI."""
    start = time.monotonic()
    results: list[PortResult] = []
    done = 0
    with ThreadPoolExecutor(max_workers=min(max_workers, len(ports) or 1)) as pool:
        futures = {pool.submit(_scan_one, ip, p, timeout, grab_banners): p for p in ports}
        for fut in as_completed(futures):
            results.append(fut.result())
            done += 1
            if on_progress:
                on_progress(done, len(ports))
    results.sort(key=lambda r: r.port)
    return ScanResult(host=host, ip=ip, ports=results, duration_seconds=time.monotonic() - start)
