"""Challenges that need a real running process: command injection shells out for real,
and SSRF makes a real HTTP request. The Flask test client can exercise both (it doesn't
need a bound TCP port for cmd injection, and Flask's test client *can* dispatch SSRF
requests to itself via werkzeug's test transport only when using requests against a real
socket - so here we spin up a real server in a background thread on an ephemeral port).
"""
import socket
import threading
import time

import pytest
import requests

from app import create_app
from app.db import FLAGS


@pytest.fixture(scope="module")
def live_server():
    app = create_app(testing=True)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    server_ready = threading.Event()

    def run():
        from werkzeug.serving import make_server
        srv = make_server("127.0.0.1", port, app, threaded=True)
        server_ready.set()
        run.srv = srv
        srv.serve_forever()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    server_ready.wait(timeout=5)
    time.sleep(0.3)
    base = f"http://127.0.0.1:{port}"
    for _ in range(20):
        try:
            requests.get(base + "/", timeout=1)
            break
        except requests.RequestException:
            time.sleep(0.2)
    yield base
    run.srv.shutdown()


def test_cmd_injection_plain_host_has_no_flag(live_server):
    r = requests.post(f"{live_server}/challenges/cmdi/ping", data={"host": "127.0.0.1"}, timeout=10)
    assert FLAGS["cmd_injection"] not in r.text


def test_cmd_injection_semicolon_runs_extra_command_and_captures_flag(live_server):
    r = requests.post(f"{live_server}/challenges/cmdi/ping", data={"host": "127.0.0.1; echo VULNLAB_CMDI_PROOF"}, timeout=10)
    assert "VULNLAB_CMDI_PROOF" in r.text  # proves a second command actually ran
    assert FLAGS["cmd_injection"] in r.text


def test_ssrf_arbitrary_external_style_host_does_not_itself_leak_flag(live_server):
    # Fetching a URL that will simply fail to connect shouldn't claim success.
    r = requests.post(f"{live_server}/challenges/ssrf/preview", data={"url": "http://127.0.0.1:1/nope"}, timeout=10)
    assert FLAGS["ssrf"] not in r.text


def test_ssrf_reaches_internal_endpoint_and_captures_flag(live_server):
    target = f"{live_server}/challenges/ssrf/internal/secret"
    r = requests.post(f"{live_server}/challenges/ssrf/preview", data={"url": target}, timeout=10)
    assert FLAGS["ssrf"] in r.text
