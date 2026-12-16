"""Known-answer and round-trip tests for the modern cryptography module."""
import base64
import re

import pytest

from cryptolab import modern as M
from cryptolab.modern import CipherError
from cryptolab.twofish import Twofish, rc4


def pem_pair(result):
    return tuple(base64.b64decode(f["base64"]).decode() for f in result["files"][:2])


# ---- published vectors ----------------------------------------------------------------------
def test_hash_vectors():
    assert M.hash_data("sha256", b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert M.hash_data("md5", b"abc") == "900150983cd24fb0d6963f7d28e17f72"
    assert M.hash_data("sha1", b"abc") == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert M.hash_data("sha3-256", b"abc") == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    assert M.hash_data("blake2b", b"abc", 64).startswith("ba80a53f981c4d0d6a2797b69f12f6e9")


def test_hmac_pbkdf2_cmac_rfc_vectors():
    assert M.hmac_run("sha256", "Jefe", "what do ya want for nothing?")["result"] == \
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    assert M.pbkdf2_run("password", "salt", 4096, 20, "sha1")["result"] == "4b007901b765489abead49d926f721d065a429c1"
    assert M.cmac_run("2b7e151628aed2a6abf7158809cf4f3c", "")["result"] == "bb1d6929e95937287fa37d129b756746"


def test_aes_fips197_and_twofish_and_rc4_vectors():
    res = M.symmetric("aes", "ecb", "encrypt", "000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
                      key_format="hex", key_bits=128, data_format="hex")
    assert res["fields"]["Ciphertext (hex)"].startswith("69c4e0d86a7b0430d8cdb78070b4c55a")
    tf = Twofish(bytes(16))
    assert tf.encrypt_block(bytes(16)).hex() == "9f589f5cf6122c32b6bfec2f2ae8c35a"
    assert rc4(b"Key", b"Plaintext").hex().upper() == "BBF316E8D940AF0AD3"


def test_textbook_rsa_classic_example():
    assert M.rsa_textbook("61", "53", "17", "65")["fields"]["Ciphertext c = m^e mod n"] == "2790"


# ---- symmetric matrix -----------------------------------------------------------------------
CASES = [("aes", 128), ("aes", 192), ("aes", 256), ("des", 64), ("3des", 128), ("3des", 192), ("blowfish", 32), ("blowfish", 448),
         ("twofish", 128), ("twofish", 192), ("twofish", 256)]


@pytest.mark.parametrize("cipher,bits", CASES)
@pytest.mark.parametrize("mode", ["ecb", "cbc", "cfb", "ofb", "ctr"])
def test_every_cipher_and_mode_round_trips_with_a_huge_passphrase(cipher, bits, mode):
    secret = "long passphrase " * 5000  # 80,000 characters
    text = "héllo wörld " * 30
    token = M.symmetric(cipher, mode, "encrypt", secret, text, key_bits=bits, iterations=5)["result"]
    assert M.symmetric(cipher, mode, "decrypt", secret, token)["result"] == text


@pytest.mark.parametrize("bits", [128, 192, 256])
def test_gcm_round_trip_and_tamper_detection(bits):
    token = M.symmetric("aes", "gcm", "encrypt", "pw", "authentic", key_bits=bits, iterations=5)["result"]
    assert M.symmetric("aes", "gcm", "decrypt", "pw", token)["result"] == "authentic"
    parts = token.split(":"); parts[-1] = ("0" if parts[-1][0] != "0" else "1") + parts[-1][1:]
    with pytest.raises(CipherError):
        M.symmetric("aes", "gcm", "decrypt", "pw", ":".join(parts))


def test_wrong_key_and_hostile_tokens_are_refused():
    token = M.symmetric("aes", "cbc", "encrypt", "right", "data", iterations=5)["result"]
    with pytest.raises(CipherError):
        M.symmetric("aes", "cbc", "decrypt", "wrong", token)
    parts = token.split(":"); parts[4] = "99999999999"
    with pytest.raises(CipherError, match="refuses"):
        M.symmetric("aes", "cbc", "decrypt", "right", ":".join(parts))
    for bad in ("", "cs1:aes", "cs1:xx:cbc:128:5:00:00:00", "cs1:aes:cbc:abc:5:00:00:00"):
        with pytest.raises(CipherError):
            M.symmetric("aes", "cbc", "decrypt", "x", bad)


def test_raw_key_must_have_the_exact_size():
    with pytest.raises(CipherError):
        M.symmetric("aes", "cbc", "encrypt", "00" * 10, "x", key_format="hex", key_bits=128)
    with pytest.raises(CipherError):
        M.symmetric("aes", "cbc", "encrypt", "x", "x", key_bits=100)


def test_binary_file_round_trip_keeps_every_byte():
    blob = bytes(range(256)) * 50
    token = M.symmetric("aes", "gcm", "encrypt", "k", base64.b64encode(blob).decode(), data_format="base64", key_bits=256, iterations=5)["result"]
    res = M.symmetric("aes", "gcm", "decrypt", "k", token)
    assert base64.b64decode(res["files"][0]["base64"]) == blob


# ---- password hashing and key derivation ----------------------------------------------------
def test_bcrypt_does_not_truncate_long_passwords():
    h = M.bcrypt_run("hash", "a" * 200, 4)["result"]
    assert M.bcrypt_run("check", "a" * 200, hashed=h)["result"] == "match"
    assert M.bcrypt_run("check", "a" * 199 + "b", hashed=h)["result"] == "no match"  # raw bcrypt would ignore byte 73+


def test_argon2_round_trip_and_limits():
    h = M.argon2_run("hash", "b" * 300, 1024, 1, 1)["result"]
    assert h.startswith("$argon2id$")
    assert M.argon2_run("check", "b" * 300, hashed=h)["result"] == "match"
    assert M.argon2_run("check", "x", hashed=h)["result"] == "no match"
    with pytest.raises(CipherError):
        M.argon2_run("hash", "x", memory_kib=10 ** 9)
    with pytest.raises(CipherError):
        M.argon2_run("check", "x", hashed="garbage")


def test_hkdf_pbkdf2_keystore_and_limits():
    assert len(M.hkdf_run("k", "s", "i", 42, "sha256")["result"]) == 84
    with pytest.raises(CipherError):
        M.hkdf_run("k", "", "", 255 * 32 + 1, "sha256")
    with pytest.raises(CipherError):
        M.pbkdf2_run("p", "s", M.MAX_ITERATIONS + 1, 32, "sha256")
    store = M.keystore_run("store", "p" * 5000, "the secret")["result"]
    assert M.keystore_run("open", "p" * 5000, store)["result"] == "the secret"
    with pytest.raises(CipherError):
        M.keystore_run("open", "nope", store)


def test_random_and_symmetric_key_sizes():
    assert len(M.random_run("bytes-hex", 64)["result"]) == 128
    assert len(M.random_run("password", 40)["result"]) == 40
    assert len(M.symmetric_key_run(100_000, "hex")["result"]) == 25_000
    with pytest.raises(CipherError):
        M.random_run("bytes-hex", 10 ** 9)


# ---- public key -----------------------------------------------------------------------------
def test_rsa_encrypt_decrypt_direct_and_hybrid_with_passphrase():
    pub, priv = pem_pair(M.keygen_run("rsa", 2048, "", "pass" * 100))
    assert "ENCRYPTED" in priv
    assert M.rsa_decrypt(priv, M.rsa_encrypt(pub, "short")["result"], "pass" * 100)["result"] == "short"
    big = "x" * 100_000
    assert M.rsa_decrypt(priv, M.rsa_encrypt(pub, big)["result"], "pass" * 100)["result"] == big
    with pytest.raises(CipherError):
        M.rsa_decrypt(priv, M.rsa_encrypt(pub, "short")["result"], "wrong")


@pytest.mark.parametrize("kind", ["rsa", "ec", "dsa", "ed25519"])
def test_sign_verify_and_tamper(kind):
    res = M.sign_run(kind, "message", bits=2048)
    pub = res["fields"]["Public key (PEM)"]
    assert M.verify_run(pub, "message", res["result"])["result"] == "valid"
    assert M.verify_run(pub, "messagE", res["result"])["result"] == "invalid"


def test_dh_elgamal_ecc_and_ecdh():
    assert M.diffie_hellman("", "", 64, "", "")["fields"]["Both agree"] == "yes"
    assert M.diffie_hellman("23", "5", 0, "6", "15")["fields"]["Alice computes B^a"] == "2"  # classic textbook numbers
    g = M.elgamal("generate", "", "", "", 64, "", "")
    p_, g_, y_, x_ = re.findall(r"\d+", g["result"])[:4]
    token = M.elgamal("encrypt", "hello elgamal", p_, g_, 0, "", y_)["result"]
    assert M.elgamal("decrypt", token, p_, g_, 0, x_, "")["result"] == "hello elgamal"
    pub, priv = pem_pair(M.ecc_run("generate", "secp256r1", "", "", ""))
    assert M.ecc_run("decrypt", "", M.ecc_run("encrypt", "", "ecies", pub, "")["result"], "", priv)["result"] == "ecies"
    for curve in ("x25519", "secp256r1", "secp384r1"):
        assert M.ecdh_run(curve)["fields"]["Both agree"] == "yes"


def test_huge_textbook_rsa_numbers():
    res = M.rsa_textbook("", "", "", "a long-ish message", generate_bits=512)
    assert res["fields"]["Round trip"] == "correct"
    with pytest.raises(CipherError):
        M.rsa_textbook("9" * 5000, "7", "3", "5")


# ---- certificates ---------------------------------------------------------------------------
def split_chain(pem):
    end = "-----END CERTIFICATE-----"
    first, rest = pem.split(end, 1)
    return first + end + "\n", rest.strip() + "\n" + end + "\n"


def test_certificate_chain_validation():
    res = M.certificate_run("example.test", "Org", "example.test, *.example.test, 127.0.0.1", 30, "ec", 0, "secp256r1", True)
    leaf, ca = split_chain(res["result"])
    assert M.certificate_verify(leaf, ca, "example.test")["result"] == "valid"
    assert M.certificate_verify(leaf, ca, "www.example.test")["result"] == "valid"
    assert M.certificate_verify(leaf, ca, "a.b.example.test")["result"] == "invalid"
    assert M.certificate_verify(leaf, ca, "evil.test")["result"] == "invalid"
    other_ca = M.certificate_run("o", "", "", 5, "ec", 0, "secp256r1", False)["result"]
    assert M.certificate_verify(leaf, other_ca, "example.test")["result"] == "invalid"
    assert "currently valid" in M.certificate_inspect(leaf)["summary"]


def test_self_signed_rsa_and_garbage_input():
    res = M.certificate_run("a.test", "", "", 10, "rsa", 2048, "", False)
    assert M.certificate_verify(res["result"], "", "a.test")["result"] == "valid"
    with pytest.raises(CipherError):
        M.certificate_inspect("not a certificate")


def test_integrity_checks():
    data = base64.b64encode(b"abc").decode()
    assert "OK" in M.integrity_check(data, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")["summary"]
    assert "FAILED" in M.integrity_check(data, "00" * 32)["summary"]
    assert M.message_integrity("hello", "sha256", "k", True)["result"] == "MODIFIED IN TRANSIT"
    assert M.message_integrity("hello", "sha256", "k", False)["result"] == "intact"
