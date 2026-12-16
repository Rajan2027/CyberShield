"""HTTP-level tests for the Cryptography Lab technique library."""
import base64
import json

from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def run(technique, **params):
    return client.post("/api/cryptolab/run", json={"technique": technique, "params": params})


def test_catalog_lists_every_practical_and_never_leaks_callables():
    body = client.get("/api/cryptolab/catalog").json()
    assert body["count"] >= 90 and set(range(21, 81)) <= set(body["practicals"])
    assert all(set(t) >= {"id", "title", "params", "group"} and "run" not in t for t in body["techniques"])


def test_run_round_trip_with_a_very_long_key():
    key = "LEMON" * 20_000
    enc = run("vigenere", text="Attack at dawn", key=key, op="encrypt")
    assert enc.status_code == 200
    dec = run("vigenere", text=enc.json()["result"], key=key, op="decrypt")
    assert dec.json()["result"] == "Attack at dawn"


def test_run_symmetric_with_unlimited_passphrase_and_file_download_payload():
    pw = "x" * 300_000
    enc = run("aes-256", op="encrypt", mode="gcm", secret=pw, data="top secret", iterations=5).json()
    dec = run("aes-256", op="decrypt", mode="gcm", secret=pw, data=enc["result"], iterations=5).json()
    assert dec["result"] == "top secret"
    assert base64.b64decode(dec["files"][0]["base64"]) == b"top secret"


def test_errors_are_400_with_a_helpful_message_not_500():
    for tech, params in [("nope", {}), ("affine", {"text": "a", "a": "2", "b": "1", "op": "encrypt"}),
                         ("aes", {"op": "decrypt", "secret": "x", "data": "garbage"}),
                         ("rsa-crypt", {"op": "encrypt", "message": "x", "public_pem": "junk"})]:
        res = run(tech, **params)
        assert res.status_code == 400 and isinstance(res.json()["detail"], str) and res.json()["detail"], tech


def test_malformed_requests():
    assert client.post("/api/cryptolab/run", content=b"{bad").status_code == 400
    assert client.post("/api/cryptolab/run", json=[1, 2]).status_code == 400
    assert client.post("/api/cryptolab/run", json={"technique": "aes", "params": "x"}).status_code == 400
    assert client.post("/api/cryptolab/run", json={"params": {}}).status_code == 400


def test_oversized_bodies_are_rejected_before_parsing():
    big = json.dumps({"technique": "additive", "params": {"text": "a" * (33 * 1024 * 1024)}})
    assert client.post("/api/cryptolab/run", content=big, headers={"content-type": "application/json"}).status_code == 413


def test_hostile_token_cannot_force_huge_key_derivation():
    token = run("aes", op="encrypt", mode="cbc", secret="k", data="d", iterations=5).json()["result"]
    parts = token.split(":"); parts[4] = "999999999999"
    res = run("aes", op="decrypt", mode="cbc", secret="k", data=":".join(parts))
    assert res.status_code == 400 and "refuses" in res.json()["detail"]


def test_busy_lab_returns_429(monkeypatch):
    import threading
    import backend.main as main
    monkeypatch.setattr(main, "LAB_SLOTS", threading.BoundedSemaphore(0))
    assert run("sha256", data="x").status_code == 429


def test_network_demos_stay_on_loopback_and_work():
    assert "TLS handshake complete" in run("tls-handshake", version="1.3", message="hi").json()["summary"]
    assert run("https-demo").json()["summary"].startswith("HTTPS GET returned 200")


def test_front_end_files_are_served_and_csp_safe():
    html = client.get("/").text
    assert "/cryptolib.js" in html and "lib-panel" in html
    assert client.get("/cryptolib.js").status_code == 200
    js = client.get("/cryptolib.js").text
    assert "innerHTML" not in js and "eval(" not in js and "document.write" not in js
