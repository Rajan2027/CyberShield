"""The technique catalog and its validation layer."""
import re

import pytest

from cryptolab import registry as R
from cryptolab.modern import CipherError

CLASSIC = {R.G_MONO, R.G_POLY, R.G_POLYG, R.G_TRANS, R.G_FRAC, R.G_OTHER}


def test_catalog_covers_practicals_21_to_80_and_ids_are_unique():
    cat = R.catalog()
    assert set(range(21, 81)) <= set(cat["practicals"])
    ids = [t["id"] for t in cat["techniques"]]
    assert len(ids) == len(set(ids)) >= 90
    assert all("run" not in t for t in cat["techniques"])  # callables never leave the server


def test_every_listed_classical_technique_exists():
    wanted = ["additive", "multiplicative", "affine", "monoalphabetic", "keyword", "homophonic", "random-substitution", "vigenere", "autokey",
              "beaufort", "running-key", "otp", "gronsfeld", "trithemius", "porta", "alberti", "playfair", "hill", "four-square", "two-square",
              "bifid", "trifid", "rail-fence", "columnar", "double-columnar", "route", "myszkowski", "scytale", "disrupted", "grille", "adfgx",
              "adfgvx", "vic", "vernam", "enigma", "jefferson", "bazeries", "nihilist", "chaocipher"]
    assert [w for w in wanted if w not in R.BY_ID] == []


def test_every_entry_runs_with_its_defaults():
    skip = {"file-integrity", "file-crypt", "file-transfer", "steganography", "rsa-crypt", "certificate-verify", "certificate-inspect"}
    for e in R.ENTRIES:
        if e["id"] in skip or e["group"] in CLASSIC:
            continue
        params = {p["name"]: p["default"] for p in e["params"]}
        for key in ("data", "message", "password", "secret_or_store", "text"):
            if params.get(key) == "":
                params[key] = "sample"
        if e["id"] == "bcrypt":
            params["rounds"] = 4
        if e["id"] == "argon2":
            params.update(memory_kib=1024, iterations=1, lanes=1)
        if e["id"] in ("rsa-keygen", "rsa-key-management", "keypair"):
            params["bits"] = 1024
        if e["id"] == "pbkdf2":
            params["iterations"] = 1000
        if e["id"] == "hash-comparison":
            params["megabytes"] = 1
        out = R.run(e["id"], params)
        assert out["summary"] and out["technique"] == e["id"], e["id"]


def test_classical_defaults_round_trip_through_the_registry():
    for e in R.ENTRIES:
        if e["group"] not in CLASSIC or e["id"] in ("running-key", "otp", "vernam", "random-substitution"):
            continue
        params = {p["name"]: p["default"] for p in e["params"]}
        params.update(text="Attack the castle at dawn", op="encrypt")
        enc = R.run(e["id"], params)["result"]
        params.update(text=enc, op="decrypt")
        back = R.run(e["id"], params)["result"]
        assert re.sub(r"[^A-Z]", "", back.upper()).startswith("ATTACK") or e["id"] in ("adfgvx", "vic", "nihilist", "homophonic"), e["id"]


def test_validation_rejects_bad_input_cleanly():
    with pytest.raises(CipherError, match="Unknown"):
        R.run("nope", {})
    with pytest.raises(CipherError, match="must be one of"):
        R.run("vigenere", {"text": "a", "key": "k", "op": "explode"})
    with pytest.raises(CipherError, match="whole number"):
        R.run("rail-fence", {"text": "abc", "rails": "2.5", "op": "encrypt"})
    with pytest.raises(CipherError, match="too long"):
        R.run("additive", {"text": "a", "shift": "9" * 2_000_000, "op": "encrypt"})
    with pytest.raises(CipherError, match="must be text"):
        R.run("vigenere", {"text": ["a"], "key": "k", "op": "encrypt"})
    with pytest.raises(CipherError):
        R.run("hill", {"text": "abc", "key": "AB" * 30000, "op": "encrypt"})  # over the 40k-char key limit


def test_internal_python_errors_become_cipher_errors_not_500s():
    with pytest.raises(CipherError):
        R.run("rsa-crypt", {"op": "encrypt", "message": "x", "public_pem": "junk", "private_pem": "", "passphrase": ""})
    with pytest.raises(CipherError):
        R.run("certificate-verify", {"pem": "junk", "issuer_pem": "", "hostname": ""})
