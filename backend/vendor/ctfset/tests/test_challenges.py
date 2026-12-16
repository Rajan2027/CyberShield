"""End-to-end solvability tests: each test solves its challenge the way a player
would (decode the encoding chain, factor the RSA modulus, extract and brute-force the
XOR'd binary strings, read stego bits back out of pixels, etc.) using only the
published challenge artifacts - never by importing the generator's own answer. A
passing suite is proof every challenge is actually solvable as intended, not just that
it was built without crashing.
"""
from __future__ import annotations

import base64
import codecs
import re
import subprocess
from math import isqrt
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
CHALLENGES = ROOT / "challenges"

FLAG_RE = re.compile(rb"CTFSET\{[^}]*\}")


# --------------------------------------------------------------------------- web ----
@pytest.fixture()
def client():
    from app import create_app

    app = create_app()
    app.testing = True
    with app.test_client() as c:
        yield c


def test_web1_hidden_route_via_robots_txt(client):
    robots = client.get("/robots.txt")
    assert robots.status_code == 200
    m = re.search(r"Disallow:\s*(\S+)", robots.get_data(as_text=True))
    assert m, "robots.txt should list a disallowed path"
    hidden_path = m.group(1)

    resp = client.get(hidden_path)
    assert resp.status_code == 200
    flag = resp.get_json()["flag"]
    assert flag == "CTFSET{robots_dot_txt_is_a_signpost_not_a_lock}"


def test_web2_key_leak_chain(client):
    # Without the key, the admin endpoint refuses.
    denied = client.get("/api/admin/flag")
    assert denied.status_code == 403

    status = client.get("/api/status").get_json()
    note = base64.b64decode(status["support_contact"]).decode()
    m = re.search(r"API key for this environment is (\S+)", note, flags=re.IGNORECASE)
    assert m, "leaked note should contain the api key"
    key = m.group(1)

    allowed = client.get("/api/admin/flag", headers={"X-Api-Key": key})
    assert allowed.status_code == 200
    assert allowed.get_json()["flag"] == "CTFSET{leaked_api_keys_beat_any_firewall}"


# ------------------------------------------------------------------------ crypto ----
def test_crypto1_peel_the_layers():
    text = (CHALLENGES / "crypto1_layers" / "layers.txt").read_text()
    blob = text.strip().splitlines()[-1].strip()

    step2 = bytes.fromhex(blob).decode()
    step1 = codecs.decode(step2, "rot13")
    flag = base64.b64decode(step1).decode()

    assert flag == "CTFSET{layers_of_encoding_arent_encryption}"


def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    for d in range(2, isqrt(n) + 1):
        if n % d == 0:
            return False
    return True


def _factor_small(n: int) -> tuple[int, int]:
    for p in range(2, isqrt(n) + 1):
        if n % p == 0 and _is_prime(p):
            q = n // p
            if _is_prime(q):
                return p, q
    raise AssertionError(f"could not factor {n} by trial division")


def _egcd(a: int, b: int):
    if a == 0:
        return b, 0, 1
    g, x1, y1 = _egcd(b % a, a)
    return g, y1 - (b // a) * x1, x1


def _modinv(a: int, m: int) -> int:
    g, x, _ = _egcd(a, m)
    assert g == 1
    return x % m


def test_crypto2_factor_and_decrypt():
    text = (CHALLENGES / "crypto2_small_primes" / "ciphertext.txt").read_text()
    n = int(re.search(r"n\s*=\s*(\d+)", text).group(1))
    e = int(re.search(r"e\s*=\s*(\d+)", text).group(1))
    cts = [int(x) for x in re.search(r"ciphertext\s*=\s*([\d,]+)", text).group(1).split(",")]

    p, q = _factor_small(n)
    assert p * q == n
    phi = (p - 1) * (q - 1)
    d = _modinv(e, phi)

    flag = bytes(pow(c, d, n) for c in cts).decode()
    assert flag == "CTFSET{rsa_needs_big_primes_not_small_ones}"


# ---------------------------------------------------------------------- reverse -----
def _rodata_bytes(binary: Path) -> bytes:
    hdr = subprocess.run(["objdump", "-h", str(binary)], capture_output=True, text=True, check=True).stdout
    m = re.search(r"\.rodata\s+([0-9a-f]+)\s+([0-9a-f]+)", hdr)
    assert m, "binary should have a .rodata section"
    size = int(m.group(1), 16)

    dump = subprocess.run(
        ["objdump", "-s", "-j", ".rodata", str(binary)], capture_output=True, text=True, check=True
    ).stdout
    out = bytearray()
    for line in dump.splitlines():
        m2 = re.match(r"\s*[0-9a-f]+\s+((?:[0-9a-f]{2,8}\s*){1,4})", line)
        if not m2:
            continue
        hexpart = m2.group(1).replace(" ", "")
        out += bytes.fromhex(hexpart)
    return bytes(out[:size])


def test_rev1_extract_and_bruteforce_xor():
    binary = CHALLENGES / "rev1_xor_strings" / "strings_chal"
    assert binary.exists() and binary.stat().st_mode & 0o111, "binary should be present and executable"

    # The program must never print the flag at runtime - it's a static-analysis-only
    # challenge.
    run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=5)
    assert b"CTFSET{" not in run.stdout.encode()

    data = _rodata_bytes(binary)
    found = None
    for key in range(256):
        candidate = bytes(b ^ key for b in data)
        m = FLAG_RE.search(candidate)
        if m:
            found = m.group(0).decode()
            break
    assert found == "CTFSET{reversing_is_just_patient_reading}"


def test_rev2_recover_password_from_binary_and_unlock_flag():
    binary = CHALLENGES / "rev2_crackme" / "crackme"
    assert binary.exists() and binary.stat().st_mode & 0o111

    nm = subprocess.run(["nm", str(binary)], capture_output=True, text=True, check=True).stdout
    syms = dict(re.findall(r"([0-9a-f]+)\s+\S+\s+(\w+)$", nm, flags=re.MULTILINE))
    addr = {name: int(a, 16) for a, name in syms.items()}

    hdr = subprocess.run(["objdump", "-h", str(binary)], capture_output=True, text=True, check=True).stdout
    m = re.search(r"\.rodata\s+[0-9a-f]+\s+([0-9a-f]+)", hdr)
    rodata_base = int(m.group(1), 16)
    rodata = _rodata_bytes(binary)

    expected_off = addr["expected"] - rodata_base
    expected_len = len("unlockme1337")  # length of the intended password
    expected = rodata[expected_off:expected_off + expected_len]

    # Invert the transform read out of the disassembly: expected[i] = (c + 7*i) % 128
    recovered = "".join(chr((e - 7 * i) % 128) for i, e in enumerate(expected))
    assert recovered == "unlockme1337"

    run = subprocess.run(
        [str(binary)], input=recovered + "\n", capture_output=True, text=True, timeout=5
    )
    assert "CTFSET{patience_plus_disassembly_wins}" in run.stdout

    wrong = subprocess.run([str(binary)], input="not-it\n", capture_output=True, text=True, timeout=5)
    assert "Nope." in wrong.stdout
    assert "CTFSET{" not in wrong.stdout


# -------------------------------------------------------------------- forensics -----
def test_forensics1_metadata_comment():
    img = Image.open(CHALLENGES / "forensics1_metadata" / "photo.png")
    comment = img.text.get("Comment", "")
    m = FLAG_RE.search(comment.encode())
    assert m and m.group(0).decode() == "CTFSET{metadata_tells_more_than_pixels}"


def test_forensics2_lsb_stego():
    img = Image.open(CHALLENGES / "forensics2_stego" / "hidden.png").convert("RGB")
    w, h = img.size
    pixels = img.load()

    bits = []
    for y in range(h):
        for x in range(w):
            r, _, _ = pixels[x, y]
            bits.append(r & 1)
            if len(bits) >= 32 and len(bits) % 8 == 0:
                # Stop as soon as we've read the declared length plus its payload.
                length_bits = bits[:32]
                length = int("".join(map(str, length_bits)), 2)
                needed = 32 + length * 8
                if len(bits) >= needed:
                    bits = bits[:needed]
                    break
        else:
            continue
        break

    byte_vals = []
    for i in range(0, len(bits), 8):
        chunk = bits[i:i + 8]
        if len(chunk) < 8:
            break
        byte_vals.append(int("".join(map(str, chunk)), 2))

    length = int.from_bytes(bytes(byte_vals[:4]), "big")
    flag = bytes(byte_vals[4:4 + length]).decode()
    assert flag == "CTFSET{lsb_steganography_hides_in_plain_sight}"
