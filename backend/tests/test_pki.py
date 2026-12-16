import hashlib

import pytest
from fastapi.testclient import TestClient

from backend import pki
from backend.main import app

client = TestClient(app)


@pytest.fixture(scope="module")
def keys():
    return {a: pki.generate_keypair(a) for a in ("rsa-2048", "ec-p256", "ed25519")}


def test_keypair_fields_and_no_weak_sizes(keys):
    for k in keys.values():
        assert "BEGIN PUBLIC KEY" in k["public_key_pem"] and "BEGIN PRIVATE KEY" in k["private_key_pem"]
        assert len(k["fingerprint_sha256"]) == 64
    with pytest.raises(pki.PkiError):
        pki.generate_keypair("rsa-512")


def test_sign_verify_roundtrip_and_tamper(keys):
    for k in keys.values():
        s = pki.sign(k["private_key_pem"], b"contract v1")
        assert pki.verify(k["public_key_pem"], b"contract v1", s["signature_b64"])["valid"] is True
        bad = pki.verify(k["public_key_pem"], b"contract v2", s["signature_b64"])
        assert bad["valid"] is False and "does not match" in bad["reason"]


def test_wrong_key_does_not_verify(keys):
    s = pki.sign(keys["ed25519"]["private_key_pem"], b"x")
    other = pki.generate_keypair("ed25519")
    assert pki.verify(other["public_key_pem"], b"x", s["signature_b64"])["valid"] is False


def test_rsa_encrypt_decrypt_and_limits(keys):
    k = keys["rsa-2048"]
    c = pki.rsa_encrypt(k["public_key_pem"], "secret é")
    assert pki.rsa_decrypt(k["private_key_pem"], c["ciphertext_b64"])["plaintext"] == "secret é"
    with pytest.raises(pki.PkiError):
        pki.rsa_encrypt(k["public_key_pem"], "x" * 400)
    with pytest.raises(pki.PkiError):
        pki.rsa_encrypt(keys["ed25519"]["public_key_pem"], "hi")
    with pytest.raises(pki.PkiError):
        pki.rsa_decrypt(k["private_key_pem"], "bm90IHJlYWw=")


def test_passphrase_protected_private_key():
    k = pki.generate_keypair("ec-p256", passphrase="correct horse")
    assert "ENCRYPTED" in k["private_key_pem"]
    with pytest.raises(pki.PkiError, match="passphrase"):
        pki.sign(k["private_key_pem"], b"x")
    with pytest.raises(pki.PkiError):
        pki.sign(k["private_key_pem"], b"x", "wrong")
    assert pki.sign(k["private_key_pem"], b"x", "correct horse")["scheme"].startswith("ECDSA")


def test_inspect_never_echoes_private_key(keys):
    out = pki.inspect_key(keys["rsa-2048"]["private_key_pem"])
    assert out["kind"] == "private" and "PRIVATE" not in str(out)
    with pytest.raises(pki.PkiError):
        pki.load_public(keys["rsa-2048"]["private_key_pem"])
    with pytest.raises(pki.PkiError):
        pki.load_public("not a key")


def test_hash_and_expected_match():
    data = b"hello"
    out = pki.hash_bytes(data, hashlib.sha256(data).hexdigest().upper())
    assert out["match"] and out["strong_match"] and out["matched_algorithms"] == ["sha256"]
    weak = pki.hash_bytes(data, hashlib.md5(data).hexdigest())
    assert weak["match"] and not weak["strong_match"]
    assert pki.hash_bytes(data, "0" * 64)["match"] is False


def test_api_roundtrip_with_files(keys):
    k = keys["ed25519"]
    r = client.post("/api/signature/sign", data={"private_key_pem": k["private_key_pem"]},
                    files={"file": ("doc.txt", b"agreement")})
    assert r.status_code == 200, r.text
    sig = r.json()["signature_b64"]
    ok = client.post("/api/signature/verify", data={"public_key_pem": k["public_key_pem"], "signature_b64": sig},
                     files={"file": ("doc.txt", b"agreement")})
    assert ok.json()["valid"] is True
    bad = client.post("/api/signature/verify", data={"public_key_pem": k["public_key_pem"], "signature_b64": sig, "text": "other"})
    assert bad.json()["valid"] is False
    assert client.post("/api/signature/verify", data={"public_key_pem": k["public_key_pem"], "signature_b64": sig}).status_code == 400
    r = client.post("/api/integrity/file", data={"expected": hashlib.sha256(b"abc").hexdigest()}, files={"file": ("a.bin", b"abc")})
    assert r.json()["match"] is True
    r = client.post("/api/integrity/compare", files={"file_a": ("a", b"1"), "file_b": ("b", b"1")})
    assert r.json()["identical"] is True


def test_api_keypair_and_errors():
    r = client.post("/api/pki/keypair", json={"algorithm": "ed25519"})
    assert r.status_code == 200 and "private_key_pem" in r.json()
    assert client.post("/api/pki/keypair", json={"algorithm": "des"}).status_code == 400
    assert client.post("/api/pki/inspect", json={"pem": "junk"}).status_code == 400


def test_private_key_functions_refused_in_production(monkeypatch):
    from backend.control_plane import identity

    monkeypatch.setattr(identity, "is_production", lambda: True)
    keys = pki.generate_keypair("ed25519")
    assert client.post("/api/pki/keypair", json={"algorithm": "ed25519"}).status_code in (401, 403)
    assert client.post("/api/signature/sign", data={"private_key_pem": keys["private_key_pem"], "text": "x"}).status_code in (401, 403)


def _make_cert(days=365, names=("example.test",), sha=None, started=1):
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes as h
    from cryptography.hazmat.primitives.asymmetric import rsa as r
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.x509.oid import NameOID

    key = r.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.test")])
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=started))
         .not_valid_after(now + dt.timedelta(days=days)))
    if names:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
    cert = b.sign(key, sha or h.SHA256())
    return cert.public_bytes(ser.Encoding.PEM).decode()


def test_certificate_reader_reports_facts_and_problems():
    good = pki.parse_certificate(_make_cert())
    assert good["dns_names"] == ["example.test"] and good["public_key"]["bits"] == 2048 and good["days_left"] >= 364
    assert any("Self-signed" in f for f in good["findings"])
    assert any("Expires in" in f for f in pki.parse_certificate(_make_cert(days=5))["findings"])
    assert any("subject alternative" in f for f in pki.parse_certificate(_make_cert(names=()))["findings"])
    assert any("Expired" in f for f in pki.parse_certificate(_make_cert(days=-3, started=10))["findings"])


def test_certificate_reader_rejects_bad_input_via_api():
    assert client.post("/api/pki/certificate", json={"pem": "nope"}).status_code == 400
    assert client.post("/api/pki/certificate", json={"pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}).status_code == 400
    r = client.post("/api/pki/certificate", json={"pem": _make_cert()})
    assert r.status_code == 200 and r.json()["subject"] == "CN=example.test"
