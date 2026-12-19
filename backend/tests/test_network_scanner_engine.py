"""Engine behaviour against real sockets on loopback, plus fakes for states loopback cannot produce."""
import errno
import socket
import threading
import time

import pytest

from backend.network_scanner import engine
from backend.network_scanner.models import NetworkScan, transition


class Server:
    """A tiny TCP server on loopback that sends ``banner`` when a client connects."""

    def __init__(self, banner: bytes = b"", host="127.0.0.1"):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind((host, 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.banner = banner
        self.running = True
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        self.sock.settimeout(0.2)
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            try:
                if self.banner:
                    conn.sendall(self.banner)
                time.sleep(0.05)
            finally:
                conn.close()

    def close(self):
        self.running = False
        self.sock.close()


@pytest.fixture
def server():
    made = []

    def make(banner=b""):
        s = Server(banner)
        made.append(s)
        return s
    yield make
    for s in made:
        s.close()


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---------------------------------------------------------------- state classification
@pytest.mark.parametrize("code,state", [
    (0, "open"), (errno.ECONNREFUSED, "closed"), (10061, "closed"), (errno.ETIMEDOUT, "filtered"), (errno.EAGAIN, "filtered"),
    (10035, "filtered"), (10060, "filtered"), (errno.EHOSTUNREACH, "unreachable"), (errno.ENETUNREACH, "unreachable"),
    (10065, "unreachable"), (errno.ECONNRESET, "unknown"), (errno.EPERM, "unknown"), (errno.EMFILE, "unknown"), (-1, "unknown")])
def test_errno_maps_to_exactly_one_state(code, state):
    assert engine.classify_errno(code) == state


def test_a_timeout_is_never_reported_as_open_or_closed():
    assert engine.classify_errno(errno.ETIMEDOUT) not in {"open", "closed"}


class FakeSocket:
    code = errno.ETIMEDOUT

    def __init__(self, *_a, **_k):
        pass

    def settimeout(self, _t):
        pass

    def connect_ex(self, _addr):
        if self.code == "raise-timeout":
            raise TimeoutError()
        return self.code

    def recv(self, _n):
        return b""

    def close(self):
        pass


@pytest.mark.parametrize("code,state", [(errno.ETIMEDOUT, "filtered"), (errno.EHOSTUNREACH, "unreachable"),
                                        ("raise-timeout", "filtered"), (errno.ECONNRESET, "unknown")])
def test_probe_reports_the_state_the_network_gave(monkeypatch, code, state):
    fake = type("F", (FakeSocket,), {"code": code})
    monkeypatch.setattr(engine.socket, "socket", fake)
    record = engine.probe("10.0.0.5", 80, 0.2)
    assert record.state == state and record.banner == "" and record.service is None


def test_probe_open_port_reads_the_announced_banner(server):
    srv = server(b"SSH-2.0-OpenSSH_9.6\r\n")
    record = engine.probe("127.0.0.1", srv.port, 1.0)
    assert record.state == "open" and record.banner == "SSH-2.0-OpenSSH_9.6"
    assert (record.service, record.confidence, record.method) == ("ssh", "high", "banner")
    assert record.rtt_ms is not None and record.errno is None


def test_probe_closed_port_is_closed_not_filtered():
    record = engine.probe("127.0.0.1", free_port(), 1.0)
    assert record.state == "closed" and record.errno in {errno.ECONNREFUSED, 10061}


def test_probe_silent_service_is_open_with_no_banner(server):
    srv = server(b"")
    record = engine.probe("127.0.0.1", srv.port, 0.3)
    assert record.state == "open" and record.banner == ""


def test_malformed_binary_response_is_sanitized(server):
    srv = server(bytes(range(256)) * 2)
    record = engine.probe("127.0.0.1", srv.port, 1.0)
    assert record.state == "open"
    assert all(32 <= ord(c) < 127 for c in record.banner) and len(record.banner) <= 200


def test_banner_and_service_helpers():
    assert engine.sanitize_banner(b"\x1b[31mHello\x00\r\nworld") == "[31mHello world"
    assert engine.identify_service(2222, "SSH-2.0-x")[:2] == ("ssh", "high")
    assert engine.identify_service(3306, "") == ("mysql", "low", "port-number")
    assert engine.identify_service(49999, "") == (None, "none", "none")
    assert engine.identify_service(80, "HTTP/1.1 200 OK")[:2] == ("http", "high")


def test_arp_table_parsing():
    text = ("IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.1      0x1         0x2         AA:BB:CC:DD:EE:FF     *        eth0\n"
            "192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n")
    assert engine.read_arp_table(text) == {"192.168.1.1": "aa:bb:cc:dd:ee:ff"}


# ---------------------------------------------------------------- rate limiting, cancel, deadline
def test_rate_limiter_spaces_attempts():
    limiter, stop = engine.RateLimiter(50), threading.Event()
    started = time.monotonic()
    assert all(limiter.acquire(stop) for _ in range(6))
    assert time.monotonic() - started >= 0.09  # five gaps of 20 ms


def test_rate_limiter_returns_false_when_stopped():
    limiter, stop = engine.RateLimiter(1), threading.Event()
    limiter.acquire(stop)
    stop.set()
    assert limiter.acquire(stop) is False


def run_engine(hosts, ports, **overrides):
    args = dict(timeout=0.5, rate=1000, concurrency=8, discovery=True, store_closed=False,
                deadline=time.monotonic() + 30, stop=threading.Event(), progress=engine.Progress(), results=engine.Results())
    args.update(overrides)
    engine.run(hosts, ports, **args)
    return args


def test_single_host_scan_finds_open_closed_and_counts(server):
    srv, closed = server(b"220 test ESMTP ready\r\n"), free_port()
    args = run_engine(["127.0.0.1"], [srv.port, closed])
    host = args["results"].hosts["127.0.0.1"]
    assert host.status == "up" and host.counts["open"] == 1 and host.counts["closed"] == 1
    assert [(p.port, p.state, p.service) for p in host.ports] == [(srv.port, "open", "smtp")]  # closed ports are counted, not stored
    snap = args["progress"].snapshot()
    assert snap["phase"] == "finalizing" and snap["ports_checked"] == 2 and snap["open_ports"] == 1
    assert snap["hosts_up"] == 1 and host.method == f"tcp-connect:{srv.port}"  # a single host counts as up when anything answered
    assert args["progress"].stop_reason is None


def test_store_closed_keeps_every_state(server):
    srv, closed = server(), free_port()
    args = run_engine(["127.0.0.1"], [srv.port, closed], store_closed=True)
    assert sorted(p.state for p in args["results"].hosts["127.0.0.1"].ports) == ["closed", "open"]


def test_discovery_skips_hosts_that_never_answer(monkeypatch, server):
    def fake_probe(ip, port, timeout, grab_banner=True):
        state = "closed" if ip == "10.0.0.1" else "filtered"
        return engine.PortRecord(port=port, state=state, errno=errno.ECONNREFUSED if state == "closed" else errno.ETIMEDOUT)
    monkeypatch.setattr(engine, "probe", fake_probe)
    args = run_engine(["10.0.0.1", "10.0.0.2", "10.0.0.3"], [22, 80])
    assert args["results"].hosts["10.0.0.1"].status == "up"
    assert args["results"].hosts["10.0.0.1"].method == f"tcp-refused:{engine.DISCOVERY_PORTS[0]}" or "tcp-refused" in args["results"].hosts["10.0.0.1"].method
    assert set(args["results"].hosts) == {"10.0.0.1"}  # the silent hosts were never port scanned
    snap = args["progress"].snapshot()
    assert snap["addresses_total"] == 3 and snap["hosts_up"] == 1 and snap["ports_checked"] == 2


def test_discovery_stops_early_on_unreachable(monkeypatch):
    calls = []

    def fake_probe(ip, port, timeout, grab_banner=True):
        calls.append((ip, port))
        return engine.PortRecord(port=port, state="unreachable", errno=errno.EHOSTUNREACH)
    monkeypatch.setattr(engine, "probe", fake_probe)
    run_engine(["10.0.0.1", "10.0.0.2"], [22])
    assert len(calls) == 2  # one probe per host, not nine


def test_skip_discovery_scans_every_host(monkeypatch):
    monkeypatch.setattr(engine, "probe", lambda ip, port, timeout, grab_banner=True: engine.PortRecord(port=port, state="filtered", errno=errno.ETIMEDOUT))
    args = run_engine(["10.0.0.1", "10.0.0.2"], [22, 80], discovery=False)
    assert args["progress"].snapshot()["ports_checked"] == 4
    assert all(h.status == "unknown" and h.counts["filtered"] == 2 for h in args["results"].hosts.values())


def test_cancel_stops_quickly_and_keeps_partial_results(monkeypatch):
    stop = threading.Event()

    def slow_probe(ip, port, timeout, grab_banner=True):
        time.sleep(0.05)
        return engine.PortRecord(port=port, state="open", errno=None, service="x")
    monkeypatch.setattr(engine, "probe", slow_probe)
    threading.Timer(0.3, stop.set).start()
    started = time.monotonic()
    args = run_engine(["10.0.0.1"], list(range(1, 2001)), concurrency=4, stop=stop)
    assert time.monotonic() - started < 3
    assert args["progress"].stop_reason == "cancelled"
    done = args["progress"].snapshot()["ports_checked"]
    assert 0 < done < 2000 and len(args["results"].hosts["10.0.0.1"].ports) == done


def test_deadline_stops_the_scan_and_says_timeout(monkeypatch):
    monkeypatch.setattr(engine, "probe", lambda *a, **k: engine.PortRecord(port=1, state="closed", errno=errno.ECONNREFUSED))
    args = run_engine(["10.0.0.1"], [1, 2, 3], deadline=time.monotonic() - 1)
    assert args["progress"].stop_reason == "timeout" and args["progress"].snapshot()["ports_checked"] == 0


def test_one_failing_probe_does_not_end_the_scan(monkeypatch):
    def flaky(ip, port, timeout, grab_banner=True):
        if port == 2:
            raise RuntimeError("boom")
        return engine.PortRecord(port=port, state="open", errno=None)
    monkeypatch.setattr(engine, "probe", flaky)
    args = run_engine(["10.0.0.1"], [1, 2, 3], discovery=False)
    assert sorted(p.port for p in args["results"].hosts["10.0.0.1"].ports) == [1, 3]


def test_state_machine_only_moves_forward():
    scan = NetworkScan(status="queued")
    transition(scan, "running")
    transition(scan, "completed")
    for bad in ("running", "queued", "cancelled", "failed"):
        with pytest.raises(ValueError):
            transition(scan, bad)
    queued = NetworkScan(status="queued")
    transition(queued, "cancelled")
    with pytest.raises(ValueError):
        transition(NetworkScan(status="queued"), "completed")


def test_windows_wait_floor_keeps_refusals_from_looking_like_timeouts(monkeypatch):
    """Windows reports a refused connection only after about two seconds. The floor makes the scanner wait that long."""
    assert engine.effective_timeout(0.5) == max(0.5, engine.CONNECT_FLOOR_SECONDS)
    monkeypatch.setattr(engine, "CONNECT_FLOOR_SECONDS", 2.2)
    assert engine.effective_timeout(0.5) == 2.2 and engine.effective_timeout(4.0) == 4.0
    waits = []

    class Recording(FakeSocket):
        code = errno.ECONNREFUSED

        def settimeout(self, value):
            waits.append(value)
    monkeypatch.setattr(engine.socket, "socket", Recording)
    assert engine.probe("10.0.0.5", 80, 0.3).state == "closed"
    assert waits[0] == 2.2
