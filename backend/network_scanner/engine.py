"""The scan engine: host discovery and TCP port scanning with honest state reporting.

Only real connection attempts produce results. A connection that is refused is "closed", one that
completes is "open", and one that gets no answer is "filtered" (a firewall may be dropping it, or the host
may be down). The engine never sends application data, never tries credentials, and reads at most
256 bytes of whatever a service announces on its own.
"""
from __future__ import annotations

import errno
import ipaddress
import logging
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from datetime import datetime, timezone

log = logging.getLogger("cybershield.netscan")

# Ports tried to find out whether a host is alive. Any answer, even a refusal, proves a host is there.
DISCOVERY_PORTS = (443, 80, 22, 445, 3389, 135, 139, 8080, 53)
# Windows retries a refused connection for about two seconds before it reports the refusal. A shorter wait
# would turn "closed" into "filtered", so on Windows every connection attempt waits at least this long.
CONNECT_FLOOR_SECONDS = 2.2 if sys.platform == "win32" else 0.0
BANNER_BYTES = 256
BANNER_WAIT_SECONDS = 1.0
SOCKET_BUDGET = 256  # connections open at once across every running scan

_CLOSED = {errno.ECONNREFUSED, 10061}
_FILTERED = {errno.ETIMEDOUT, errno.EAGAIN, errno.EWOULDBLOCK, errno.EINPROGRESS, errno.EALREADY, 10035, 10036, 10060}
_UNREACHABLE = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN, 10051, 10064, 10065}

_socket_budget = threading.BoundedSemaphore(SOCKET_BUDGET)
_dns_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="netscan-dns")

_PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp",
    135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    514: "syslog", 587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker", 2376: "docker-tls", 3306: "mysql",
    3389: "rdp", 5060: "sip", 5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5985: "winrm",
    5986: "winrm-tls", 6379: "redis", 8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch",
    10250: "kubelet", 11211: "memcached", 15672: "rabbitmq-management", 27017: "mongodb",
}


def now() -> datetime:
    return datetime.now(timezone.utc)


def effective_timeout(requested: float) -> float:
    """The wait that is really used for one connection attempt."""
    return max(requested, CONNECT_FLOOR_SECONDS)


def classify_errno(code: int) -> str:
    """Map the result of a connection attempt to a port state. 0 means the connection succeeded."""
    if code == 0:
        return "open"
    if code in _CLOSED:
        return "closed"
    if code in _FILTERED:
        return "filtered"
    if code in _UNREACHABLE:
        return "unreachable"
    return "unknown"


def sanitize_banner(raw: bytes) -> str:
    """Keep printable ASCII only, so an hostile service cannot smuggle control codes into reports."""
    text = "".join(chr(b) if 32 <= b < 127 else " " for b in raw[:BANNER_BYTES])
    return " ".join(text.split())[:200]


def identify_service(port: int, banner: str) -> tuple[str | None, str, str]:
    """Return (service, confidence, method). A banner that names its protocol beats the port number."""
    upper = banner.upper()
    if banner.startswith("SSH-"):
        return "ssh", "high", "banner"
    if banner.startswith("220") and ("FTP" in upper):
        return "ftp", "high", "banner"
    if banner.startswith("220") and ("SMTP" in upper or "MAIL" in upper):
        return "smtp", "high", "banner"
    if banner.startswith("+OK"):
        return "pop3", "high", "banner"
    if banner.startswith("* OK") and "IMAP" in upper:
        return "imap", "high", "banner"
    if banner.startswith("RFB "):
        return "vnc", "high", "banner"
    if banner.startswith("HTTP/"):
        return "http", "high", "banner"
    if port in _PORT_SERVICES:
        return _PORT_SERVICES[port], "low", "port-number"
    return None, "none", "none"


@dataclass
class PortRecord:
    port: int
    state: str
    errno: int | None
    banner: str = ""
    service: str | None = None
    confidence: str = "none"
    method: str = "none"
    rtt_ms: float | None = None
    observed_at: datetime = field(default_factory=now)


@dataclass
class HostRecord:
    ip: str
    status: str = "unknown"  # "up" when a probe got any answer, otherwise "unknown"
    method: str = "none"
    hostname: str | None = None
    mac: str | None = None
    observed_at: datetime = field(default_factory=now)
    ports: list[PortRecord] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=lambda: {"open": 0, "closed": 0, "filtered": 0, "unknown": 0, "unreachable": 0})


class Progress:
    """Counters the worker copies to the database. They only move because of real work.

    ``units_done`` and ``units_total`` describe the current phase: addresses checked during discovery,
    connection attempts during the port scan. No overall percentage is invented across the two phases.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.phase = "queued"
        self.addresses_total = 0
        self.hosts_up = 0
        self.units_total = 0
        self.units_done = 0
        self.ports_checked = 0
        self.open_ports = 0
        self.stop_reason: str | None = None  # "cancelled" or "timeout"

    def add(self, **deltas: int) -> None:
        with self._lock:
            for name, delta in deltas.items():
                setattr(self, name, getattr(self, name) + delta)

    def start_phase(self, phase: str, units_total: int) -> None:
        with self._lock:
            self.phase, self.units_total, self.units_done = phase, units_total, 0

    def snapshot(self) -> dict:
        with self._lock:
            return {"phase": self.phase, "addresses_total": self.addresses_total, "hosts_up": self.hosts_up,
                    "units_total": self.units_total, "units_done": self.units_done,
                    "ports_checked": self.ports_checked, "open_ports": self.open_ports}


class Results:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.hosts: dict[str, HostRecord] = {}

    def host(self, ip: str) -> HostRecord:
        with self._lock:
            return self.hosts.setdefault(ip, HostRecord(ip=ip))

    def mark_up(self, ip: str, method: str) -> None:
        host = self.host(ip)
        with self._lock:
            # An answered connection is stronger evidence than a refusal, whichever probe finished first.
            if host.status != "up" or (host.method.startswith("tcp-refused") and method.startswith("tcp-connect")):
                host.status, host.method, host.observed_at = "up", method, now()

    def add_port(self, ip: str, record: PortRecord, keep: bool) -> None:
        """Count the result for the host. Keep the individual record only when ``keep`` is true."""
        host = self.host(ip)
        with self._lock:
            host.counts[record.state] = host.counts.get(record.state, 0) + 1
            if keep:
                host.ports.append(record)
        if record.state in {"open", "closed"}:
            self.mark_up(ip, f"tcp-{'connect' if record.state == 'open' else 'refused'}:{record.port}")


class RateLimiter:
    """Spaces connection attempts evenly: at most ``rate`` per second across the whole scan."""

    def __init__(self, rate: int) -> None:
        self._interval = 1.0 / max(1, rate)
        self._next = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, stop: threading.Event) -> bool:
        with self._lock:
            slot = max(self._next, time.monotonic())
            self._next = slot + self._interval
        while True:
            wait = slot - time.monotonic()
            if wait <= 0:
                return not stop.is_set()
            if stop.wait(min(wait, 0.25)):
                return False


def probe(ip: str, port: int, timeout: float, grab_banner: bool = True) -> PortRecord:
    """One TCP connection attempt. Never raises for network errors."""
    timeout = effective_timeout(timeout)
    family = socket.AF_INET6 if ipaddress.ip_address(ip).version == 6 else socket.AF_INET
    started = time.monotonic()
    banner = ""
    with _socket_budget:
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            try:
                code = sock.connect_ex((ip, port))
            except TimeoutError:
                code = errno.ETIMEDOUT
            except OSError as exc:
                code = exc.errno or -1
            rtt = round((time.monotonic() - started) * 1000, 1)
            if code == 0 and grab_banner:
                try:
                    sock.settimeout(min(timeout, BANNER_WAIT_SECONDS))
                    banner = sanitize_banner(sock.recv(BANNER_BYTES))
                except OSError:
                    banner = ""  # a service that stays silent or resets is normal, and not an error
        finally:
            sock.close()
    state = classify_errno(code)
    service, confidence, method = identify_service(port, banner) if state == "open" else (None, "none", "none")
    return PortRecord(port=port, state=state, errno=None if code == 0 else code, banner=banner, service=service,
                      confidence=confidence, method=method, rtt_ms=rtt if state in {"open", "closed"} else None)


def read_arp_table(text: str | None = None) -> dict[str, str]:
    """IPv4 addresses to MAC addresses from the local ARP cache. Only hosts on the same network segment
    appear there, so most remote hosts have no MAC. Only Linux exposes this without running a program."""
    if text is None:
        if not sys.platform.startswith("linux"):
            return {}
        try:
            with open("/proc/net/arp", encoding="ascii") as handle:
                text = handle.read()
        except OSError:
            return {}
    table: dict[str, str] = {}
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[2] != "0x0" and parts[3] != "00:00:00:00:00:00" and len(parts[3]) == 17:
            table[parts[0]] = parts[3].lower()
    return table


def reverse_dns(ip: str, wait: float = 2.0) -> str | None:
    future = _dns_pool.submit(socket.gethostbyaddr, ip)
    try:
        name = future.result(timeout=wait)[0]
    except (OSError, FutureTimeout):
        return None
    return name[:253] or None


def _run_pool(items, work, threads: int, stop: threading.Event, deadline: float, progress: Progress) -> None:
    """Run ``work(item)`` over a shared iterator with a fixed number of threads. Stops on cancel or deadline."""
    iterator = iter(items)
    lock = threading.Lock()

    def next_item():
        with lock:
            return next(iterator, None)

    def runner() -> None:
        while not stop.is_set():
            if time.monotonic() >= deadline:
                progress.stop_reason = progress.stop_reason or "timeout"
                stop.set()
                return
            item = next_item()
            if item is None:
                return
            try:
                work(item)
            except Exception:  # noqa: BLE001 - one bad probe must not end the scan
                log.debug("probe failed for %r", item, exc_info=True)

    workers = [threading.Thread(target=runner, daemon=True, name="netscan-probe") for _ in range(max(1, threads))]
    for thread in workers:
        thread.start()
    for thread in workers:
        thread.join()


def run(hosts: list[str], ports: list[int], *, timeout: float, rate: int, concurrency: int, discovery: bool,
        store_closed: bool, deadline: float, stop: threading.Event, progress: Progress, results: Results) -> None:
    """Scan ``hosts`` (already validated) and fill ``results``. Returns early, with partial results, when
    ``stop`` is set. ``progress.stop_reason`` then says whether it was a cancel or the time limit."""
    limiter = RateLimiter(rate)
    progress.addresses_total = len(hosts)
    to_scan = list(hosts)

    if discovery and len(hosts) > 1:
        progress.start_phase("discovery", len(hosts))
        alive: set[str] = set()
        alive_lock = threading.Lock()

        def discover(ip: str) -> None:
            for port in DISCOVERY_PORTS:
                if not limiter.acquire(stop):
                    return
                record = probe(ip, port, timeout, grab_banner=False)
                if record.state in {"open", "closed"}:
                    results.mark_up(ip, f"tcp-{'connect' if record.state == 'open' else 'refused'}:{port}")
                    with alive_lock:
                        alive.add(ip)
                    progress.add(hosts_up=1)
                    break
                if record.state == "unreachable":
                    break  # the network says the host cannot be reached, so more tries add nothing
            progress.add(units_done=1)

        _run_pool(hosts, discover, concurrency, stop, deadline, progress)
        to_scan = [ip for ip in hosts if ip in alive]

    if not stop.is_set():
        progress.start_phase("port_scan", len(to_scan) * len(ports))
        for ip in to_scan:
            results.host(ip)

        def scan_port(item: tuple[str, int]) -> None:
            ip, port = item
            if not limiter.acquire(stop):
                return
            record = probe(ip, port, timeout)
            # Closed and filtered ports are counted per host. Storing each one would make a /22 scan a million rows.
            results.add_port(ip, record, keep=store_closed or record.state not in {"closed", "filtered"})
            progress.add(units_done=1, ports_checked=1, **({"open_ports": 1} if record.state == "open" else {}))

        _run_pool(((ip, port) for ip in to_scan for port in ports), scan_port, concurrency, stop, deadline, progress)

    if progress.stop_reason is None and stop.is_set():
        progress.stop_reason = "cancelled"

    progress.start_phase("finalizing", 0)
    progress.hosts_up = sum(1 for host in results.hosts.values() if host.status == "up")
    arp = read_arp_table()
    for host in list(results.hosts.values()):
        if stop.is_set():
            break
        if host.ip in arp:
            host.mac = arp[host.ip]
        if host.status == "up":
            host.hostname = reverse_dns(host.ip)
