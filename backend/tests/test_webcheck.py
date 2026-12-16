import datetime as dt
import http.server
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from backend.main import app
from backend import webcheck

client = TestClient(app)


def _serve(headers, status=200, tls=None, server_name="srv"):
    class H(http.server.BaseHTTPRequestHandler):
        server_version = server_name
        sys_version = ""

        def do_GET(self):  # noqa: N802
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _cert(tmp_path, days_valid):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    start = now - dt.timedelta(days=max(2, -days_valid + 2))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start)
            .not_valid_after(now + dt.timedelta(days=days_valid)).sign(key, hashes.SHA256()))
    c, k = tmp_path / "c.pem", tmp_path / "k.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return str(c), str(k)


def ids(report):
    return {f["id"] for f in report["findings"]}


def test_plain_http_with_no_hardening_headers():
    srv = _serve([("Set-Cookie", "sid=abc; Path=/")], server_name="Apache/2.4.1")
    try:
        r = webcheck.check_url(f"http://127.0.0.1:{srv.server_port}/")
    finally:
        srv.shutdown()
    found = ids(r)
    assert {"http-no-redirect", "csp-missing", "nosniff-missing", "framing-open", "disclosure-server",
            "cookie-httponly-sid", "cookie-samesite-sid"} <= found
    assert "hsts-missing" not in found  # HSTS is only meaningful over HTTPS
    assert r["status"] == 200 and r["counts"]["medium"] >= 3
    assert r["findings"][0]["severity"] in ("high", "medium")


def test_well_configured_http_redirect_is_clean_on_redirect_rule():
    srv = _serve([("Location", "https://example.test/"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                  ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Permissions-Policy", "camera=()")], status=301)
    try:
        r = webcheck.check_url(f"http://127.0.0.1:{srv.server_port}/")
    finally:
        srv.shutdown()
    assert ids(r) == set()
    assert r["redirect_to"] == "https://example.test/"


def test_https_self_signed_certificate_is_reported(tmp_path):
    srv = _serve([("Strict-Transport-Security", "max-age=63072000")], tls=_cert(tmp_path, 365))
    try:
        r = webcheck.check_url(f"https://127.0.0.1:{srv.server_port}/")
    finally:
        srv.shutdown()
    assert "cert-untrusted" in ids(r)
    assert r["tls"]["version"] in ("TLSv1.2", "TLSv1.3")
    assert r["tls"]["self_signed"] is True and r["tls"]["certificate_verified"] is False
    assert "hsts-missing" not in ids(r)


def test_expired_and_expiring_certificates(tmp_path):
    for days, expected in ((-5, "cert-expired"), (10, "cert-expiring")):
        srv = _serve([], tls=_cert(tmp_path, days))
        try:
            r = webcheck.check_url(f"https://127.0.0.1:{srv.server_port}/")
        finally:
            srv.shutdown()
        assert expected in ids(r)


def test_public_targets_require_authorization(monkeypatch):
    from netscan import targets

    monkeypatch.setattr(targets, "resolve_target", lambda h: targets.Target(host=h, ip="93.184.216.34", is_private_or_loopback=False))
    with pytest.raises(webcheck.WebCheckError, match="refusing"):
        webcheck.check_url("http://example.test/")


@pytest.mark.parametrize("bad", ["ftp://x.test", "http://user:pw@127.0.0.1/", "http://", "http://127.0.0.1:99999/"])
def test_bad_urls_rejected(bad):
    with pytest.raises(webcheck.WebCheckError):
        webcheck.check_url(bad)


def test_link_local_metadata_address_refused():
    with pytest.raises(webcheck.WebCheckError):
        webcheck.check_url("http://169.254.169.254/latest/meta-data/", authorized=True)


def test_api_endpoint_ok_and_errors():
    srv = _serve([])
    try:
        ok = client.post("/api/webcheck", json={"url": f"http://127.0.0.1:{srv.server_port}/"})
    finally:
        srv.shutdown()
    assert ok.status_code == 200 and ok.json()["findings"]
    assert client.post("/api/webcheck", json={"url": ""}).status_code == 400
    assert client.post("/api/webcheck", json={"url": "ftp://x"}).status_code == 400
    assert client.post("/api/webcheck", json={"url": "http://127.0.0.1:1/"}).status_code == 400  # connection refused is a clean 400
