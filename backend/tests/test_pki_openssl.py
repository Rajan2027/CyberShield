"""Interoperability with the openssl command line (skipped when openssl is not installed)."""
import base64
import shutil
import subprocess

import pytest

from backend import pki

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")


def _run(*args):
    return subprocess.run(["openssl", *args], capture_output=True, check=False)  # noqa: S603


@pytest.mark.parametrize("algo", ["rsa-2048", "ec-p256", "ed25519"])
def test_openssl_and_cybershield_accept_each_others_signatures(tmp_path, algo):
    keys = pki.generate_keypair(algo)
    doc = tmp_path / "doc.txt"; doc.write_bytes(b"agreement v1")
    (tmp_path / "k.pub").write_text(keys["public_key_pem"]); (tmp_path / "k.key").write_text(keys["private_key_pem"])
    # CyberShield signs, openssl verifies
    sig = base64.b64decode(pki.sign(keys["private_key_pem"], b"agreement v1")["signature_b64"])
    (tmp_path / "a.sig").write_bytes(sig)
    if algo == "rsa-2048":
        ok = _run("dgst", "-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:-1", "-verify", str(tmp_path / "k.pub"), "-signature", str(tmp_path / "a.sig"), str(doc))
        mine = _run("dgst", "-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32", "-sign", str(tmp_path / "k.key"), "-out", str(tmp_path / "b.sig"), str(doc))
    elif algo == "ec-p256":
        ok = _run("dgst", "-sha256", "-verify", str(tmp_path / "k.pub"), "-signature", str(tmp_path / "a.sig"), str(doc))
        mine = _run("dgst", "-sha256", "-sign", str(tmp_path / "k.key"), "-out", str(tmp_path / "b.sig"), str(doc))
    else:
        ok = _run("pkeyutl", "-verify", "-pubin", "-inkey", str(tmp_path / "k.pub"), "-rawin", "-in", str(doc), "-sigfile", str(tmp_path / "a.sig"))
        mine = _run("pkeyutl", "-sign", "-inkey", str(tmp_path / "k.key"), "-rawin", "-in", str(doc), "-out", str(tmp_path / "b.sig"))
    assert ok.returncode == 0, ok.stderr
    assert mine.returncode == 0, mine.stderr
    # openssl signs, CyberShield verifies
    b64 = base64.b64encode((tmp_path / "b.sig").read_bytes()).decode()
    assert pki.verify(keys["public_key_pem"], b"agreement v1", b64)["valid"] is True


def test_rsa_oaep_and_fingerprint_match_openssl(tmp_path):
    keys = pki.generate_keypair("rsa-2048")
    (tmp_path / "k.key").write_text(keys["private_key_pem"]); (tmp_path / "k.pub").write_text(keys["public_key_pem"])
    (tmp_path / "c.bin").write_bytes(base64.b64decode(pki.rsa_encrypt(keys["public_key_pem"], "top secret")["ciphertext_b64"]))
    out = _run("pkeyutl", "-decrypt", "-inkey", str(tmp_path / "k.key"), "-in", str(tmp_path / "c.bin"),
               "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256")
    assert out.stdout == b"top secret"
    der = _run("pkey", "-pubin", "-in", str(tmp_path / "k.pub"), "-outform", "DER").stdout
    import hashlib
    assert hashlib.sha256(der).hexdigest() == keys["fingerprint_sha256"]
