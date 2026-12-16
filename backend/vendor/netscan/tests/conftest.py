"""Fixtures that start tiny real TCP servers on loopback so the scanner has something
real to connect to - no mocking of sockets, so these tests prove actual network
behavior, not just that the code calls what we expect it to call."""
from __future__ import annotations

import socket
import threading
import time

import pytest


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _Server:
    def __init__(self, port: int):
        self.port = port
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.listen(8)
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self, handler):
        self._handler = handler
        self._thread.start()
        return self

    def _serve(self):
        self._sock.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            try:
                self._handler(conn)
            except OSError:
                pass
            finally:
                conn.close()

    def stop(self):
        self._stop = True
        self._thread.join(timeout=2)
        self._sock.close()


@pytest.fixture
def plain_banner_server():
    """Sends a fixed line immediately on connect, like SSH/FTP/SMTP greeting banners."""
    port = _free_port()
    srv = _Server(port).start(lambda c: c.sendall(b"SSH-2.0-FakeServer_1.0\r\nextra line\r\n"))
    time.sleep(0.1)
    yield port
    srv.stop()


@pytest.fixture
def http_like_server():
    def handle(conn):
        conn.settimeout(1)
        conn.recv(1024)
        conn.sendall(b"HTTP/1.0 200 OK\r\nServer: TotallyRealServer/9.9\r\nContent-Length: 0\r\n\r\n")
    port = _free_port()
    srv = _Server(port).start(handle)
    time.sleep(0.1)
    yield port
    srv.stop()


def _fixed_port_server(port: int, handle):
    """The checks module deliberately keys its active probes to the real, standard port
    for each service (6379 for Redis, 21 for FTP) rather than guessing from a banner -
    that's correct for a tool that scans real networks, but means these tests need a
    fake server actually listening on that exact port. Skips (doesn't fail) if something
    else already owns the port, since that's an environment fact, not a bug in the tool."""
    try:
        srv = _Server(port).start(handle)
    except OSError:
        pytest.skip(f"port {port} is already in use in this test environment")
    time.sleep(0.1)
    return srv


@pytest.fixture
def redis_like_server():
    def handle(conn):
        conn.settimeout(1)
        conn.recv(64)
        conn.sendall(b"+PONG\r\n")
    srv = _fixed_port_server(6379, handle)
    yield 6379
    srv.stop()


@pytest.fixture
def redis_like_server_with_auth():
    """Simulates a Redis that requires auth: it doesn't answer PING with PONG."""
    def handle(conn):
        conn.settimeout(1)
        conn.recv(64)
        conn.sendall(b"-NOAUTH Authentication required.\r\n")
    srv = _fixed_port_server(6379, handle)
    yield 6379
    srv.stop()


@pytest.fixture
def ftp_anonymous_server():
    def handle(conn):
        conn.settimeout(1)
        conn.sendall(b"220 fake ftp ready\r\n")
        conn.recv(64)
        conn.sendall(b"331 please send password\r\n")
        conn.recv(64)
        conn.sendall(b"230 logged in\r\n")
    srv = _fixed_port_server(21, handle)
    yield 21
    srv.stop()


@pytest.fixture
def ftp_closed_anonymous_server():
    def handle(conn):
        conn.settimeout(1)
        conn.sendall(b"220 fake ftp ready\r\n")
        conn.recv(64)
        conn.sendall(b"530 anonymous login not allowed\r\n")
    srv = _fixed_port_server(21, handle)
    yield 21
    srv.stop()


@pytest.fixture
def free_port():
    """A port with nothing listening - for testing closed-port behavior."""
    return _free_port()
