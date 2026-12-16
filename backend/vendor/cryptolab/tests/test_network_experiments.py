"""Network demonstrations and experiments."""
import base64
import io
import struct

import pytest

from cryptolab import experiments as X
from cryptolab import network as N
from cryptolab.modern import CipherError


# ---- TLS / HTTPS ----------------------------------------------------------------------------
@pytest.mark.parametrize("version,expect", [("1.2", "TLSv1.2"), ("1.3", "TLSv1.3")])
def test_tls_handshake_negotiates_the_requested_version(version, expect):
    res = N.tls_handshake(version, "ping")
    assert res["fields"]["Protocol"] == expect
    assert res["fields"]["Client received"] == "Echo: ping"
    assert "ClientHello" in res["result"] and "ServerHello" in res["result"]


def test_https_demo_round_trip_on_loopback():
    res = N.https_demo("/x")
    assert "200" in res["summary"] and '"path": "/x"' in res["result"]


def test_secure_channel_detects_tamper_and_replay():
    res = N.secure_channel("one\ntwo", tamper=True, replay=True)["result"]
    assert "REJECTED: authentication tag mismatch" in res and "replay" in res and "read 'two'" in res


# ---- files ----------------------------------------------------------------------------------
def test_file_crypt_round_trip_and_name_sanitising():
    data = base64.b64encode(bytes(range(256)) * 20).decode()
    enc = N.file_crypt("encrypt", "pw" * 1000, data, "../../etc/passwd", "aes", "gcm", 256, 5)
    assert enc["files"][0]["name"] == "passwd.cs1"
    dec = N.file_crypt("decrypt", "pw" * 1000, enc["files"][0]["base64"], "passwd.cs1", "aes", "gcm", 256)
    assert dec["files"][0]["base64"] == data and dec["files"][0]["name"] == "passwd"


def test_file_transfer_verifies_and_aborts_on_corruption():
    data = base64.b64encode(b"A" * 300_000).decode()
    ok = N.file_transfer(data, "f.bin", 64, -1)
    assert "VERIFIED" in ok["summary"] and ok["files"][0]["base64"] == data
    bad = N.file_transfer(data, "f.bin", 64, 2)
    assert "ABORTED" in bad["summary"] and not bad["files"]
    with pytest.raises(CipherError):
        N.file_transfer("", "f")


# ---- packet analysis ------------------------------------------------------------------------
def tls_client_hello(sni=b"example.test"):
    ext_sni = struct.pack(">HHHBH", 0, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni
    ext_ver = struct.pack(">HHB", 43, 3, 2) + b"\x03\x04"
    exts = ext_sni + ext_ver
    body = b"\x03\x03" + bytes(32) + b"\x00" + struct.pack(">H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def make_pcap(payload: bytes) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", 50000, 443, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])) + tcp
    frame = bytes(12) + b"\x08\x00" + ip
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame


def test_packet_analysis_reads_sni_and_flags_cleartext_http():
    res = N.packet_analysis(base64.b64encode(make_pcap(tls_client_hello())).decode())
    assert "server name (SNI)=example.test" in res["result"] and "TLS 1.3" in res["result"]
    http = N.packet_analysis(base64.b64encode(make_pcap(b"GET /login HTTP/1.1\r\nHost: x\r\n\r\n")).decode())
    assert "GET /login" in http["result"] and any("unencrypted HTTP" in n for n in http["notes"])


def test_packet_analysis_rejects_non_pcap_and_pcapng():
    with pytest.raises(CipherError):
        N.packet_analysis(base64.b64encode(b"hello world, not a capture").decode())
    with pytest.raises(CipherError, match="pcapng"):
        N.packet_analysis(base64.b64encode(b"\x0a\x0d\x0d\x0a" + bytes(40)).decode())
    assert N.parse_tls(b"\x00" * 50) == []  # garbage never raises


def test_sample_script_is_valid_python():
    compile(N.SAMPLE_CODE, "secure_chat.py", "exec")


# ---- experiments ----------------------------------------------------------------------------
def test_caesar_brute_force_finds_the_key():
    cipher = "".join(chr((ord(c) - 97 + 5) % 26 + 97) if c.isalpha() else c for c in "the quick brown fox jumps over the lazy dog")
    assert X.brute_force_caesar(cipher)["fields"]["Most likely key"] == "5"


def test_frequency_analysis_and_empty_input():
    assert "Index of coincidence" in X.frequency_analysis("Hello there general Kenobi")["fields"]
    with pytest.raises(CipherError):
        X.frequency_analysis("123")


def test_dictionary_attack_succeeds_unsalted_and_fails_when_salted_hash_is_used_without_the_salt():
    assert X.dictionary_attack("sha256", "", "Summer24", "", "")["result"] == "Summer24"
    salted = X.M.hash_data("sha256", b"pepperletmein")
    assert X.dictionary_attack("sha256", salted, "", "", "")["result"] == "(no match)"
    assert X.dictionary_attack("sha256", salted, "", "pepper", "")["result"] == "letmein"
    with pytest.raises(CipherError):
        X.dictionary_attack("sha256", "zz", "", "", "")


def test_avalanche_is_near_fifty_percent():
    res = X.avalanche("hello world", 64)["result"]
    for line in res.splitlines()[:6]:
        pct = float(line.split("average")[1].split("%")[0])
        assert 44 < pct < 56


def test_steganography_embed_extract_and_limits():
    from PIL import Image
    buf = io.BytesIO(); Image.effect_noise((120, 120), 50).convert("RGB").save(buf, "PNG")
    src = base64.b64encode(buf.getvalue()).decode()
    emb = X.stego("embed", src, "héllo secret " * 10, 2)
    assert X.stego("extract", emb["files"][0]["base64"], "", 2)["result"] == "héllo secret " * 10
    with pytest.raises(CipherError):
        X.stego("extract", emb["files"][0]["base64"], "", 1)  # wrong bits setting
    with pytest.raises(CipherError, match="holds only"):
        X.stego("embed", src, "x" * 100_000, 1)
    with pytest.raises(CipherError):
        X.stego("embed", base64.b64encode(b"not an image").decode(), "m", 1)


@pytest.mark.parametrize("pw,label", [("a" * 500, "very weak"), ("password1", "very weak"), ("correct horse battery staple vault", "very strong")])
def test_password_strength_labels(pw, label):
    assert label in X.password_strength(pw)["summary"]


def test_comparisons_run():
    assert "faster than RSA" in X.symmetric_vs_asymmetric()["summary"]
    assert "SHA256" in X.hash_comparison(1)["result"]
