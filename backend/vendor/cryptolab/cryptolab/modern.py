"""Modern cryptography for the lab: symmetric ciphers and modes, hashing, password hashing, key derivation,
RSA / ElGamal / Diffie-Hellman / elliptic curves, signatures, certificates and key management.

Real primitives come from the `cryptography` package (OpenSSL) and the standard library. Twofish and RC4
are the pure-Python teaching versions from twofish.py. Passphrases and keys can be ANY length: when an
algorithm needs a fixed-size key the lab derives one with PBKDF2-HMAC-SHA256 and shows the salt it used.
Every function returns a plain dict: {"summary", "result", "fields", "notes", "files"}.
"""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import hmac as _hmac
import ipaddress
import json
import math
import secrets
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.decrepit.ciphers.algorithms import Blowfish, TripleDES
from cryptography.hazmat.primitives import cmac, hashes, serialization
from cryptography.hazmat.primitives import padding as sympad
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.asymmetric import padding as apad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .substitution import CipherError
from .twofish import Twofish, rc4

MAX_ITERATIONS = 5_000_000


def out(summary: str, result: str | None = None, fields: dict[str, Any] | None = None,
        notes: list[str] | None = None, files: list[dict[str, str]] | None = None) -> dict[str, Any]:
    return {"summary": summary, "result": result, "fields": {k: str(v) for k, v in (fields or {}).items()},
            "notes": notes or [], "files": files or []}


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    try:
        return base64.b64decode("".join(text.split()), validate=True)
    except (binascii.Error, ValueError):
        raise CipherError("That is not valid base64") from None


def unhex(text: str, what: str = "hex value") -> bytes:
    try:
        return bytes.fromhex("".join(text.split()).removeprefix("0x"))
    except ValueError:
        raise CipherError(f"The {what} must be hexadecimal (0-9, a-f)") from None


def data_bytes(text: str, fmt: str = "text") -> bytes:
    if fmt == "hex":
        return unhex(text)
    if fmt == "base64":
        return b64d(text)
    return text.encode("utf-8")


def need_int(value: Any, name: str, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise CipherError(f"{name} must be a whole number") from None
    if not low <= number <= high:
        raise CipherError(f"{name} must be between {low} and {high}")
    return number


HASHES = {
    "md5": hashlib.md5, "sha1": hashlib.sha1, "sha224": hashlib.sha224, "sha256": hashlib.sha256,
    "sha384": hashlib.sha384, "sha512": hashlib.sha512, "sha512-256": lambda d=b"": hashlib.new("sha512_256", d),
    "sha3-224": hashlib.sha3_224, "sha3-256": hashlib.sha3_256, "sha3-384": hashlib.sha3_384,
    "sha3-512": hashlib.sha3_512, "blake2b": hashlib.blake2b, "blake2s": hashlib.blake2s,
}
CRYPTO_HASH = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512,
               "sha224": hashes.SHA224, "sha3-256": hashes.SHA3_256, "sha3-512": hashes.SHA3_512, "md5": hashes.MD5}


def crypto_hash(name: str) -> hashes.HashAlgorithm:
    if name not in CRYPTO_HASH:
        raise CipherError(f"Unsupported hash {name}")
    return CRYPTO_HASH[name]()


# ============================================================ symmetric ciphers
_KEY_BYTES = {"aes": (16, 24, 32), "des": (8,), "3des": (16, 24), "twofish": (16, 24, 32)}
BLOCK = {"aes": 16, "des": 8, "3des": 8, "blowfish": 8, "twofish": 16}


def derive_key(secret: bytes, size: int, salt: bytes, iterations: int, algorithm: str = "sha256") -> bytes:
    return PBKDF2HMAC(algorithm=crypto_hash(algorithm), length=size, salt=salt, iterations=iterations).derive(secret)


def _key_size(cipher: str, bits: int) -> int:
    size = bits // 8
    if cipher == "blowfish":
        if not 4 <= size <= 56:
            raise CipherError("Blowfish keys are 32 to 448 bits")
    elif size not in _KEY_BYTES[cipher]:
        raise CipherError(f"{cipher.upper()} key size must be one of {[8 * s for s in _KEY_BYTES[cipher]]} bits")
    return size


def _primitive(cipher: str, key: bytes):
    if cipher == "aes":
        return algorithms.AES(key)
    if cipher == "3des":
        return TripleDES(key + key[:8] if len(key) == 16 else key)  # two-key 3DES == K1,K2,K1
    if cipher == "des":
        return TripleDES(key * 3)  # K1 = K2 = K3 makes 3DES behave exactly like single DES
    if cipher == "blowfish":
        return Blowfish(key)
    raise CipherError("unknown cipher")


class _Block:
    """Single-block encrypt/decrypt adapter so CFB/OFB/CTR work for any block cipher, including ones OpenSSL lacks."""

    def __init__(self, cipher: str, key: bytes):
        self.block_size = BLOCK[cipher]
        prim = _primitive(cipher, key)
        self._enc = Cipher(prim, modes.ECB()).encryptor()  # nosec B305
        self._dec = Cipher(prim, modes.ECB()).decryptor()  # nosec B305

    def encrypt_block(self, b: bytes) -> bytes:
        return self._enc.update(b)

    def decrypt_block(self, b: bytes) -> bytes:
        return self._dec.update(b)


def _generic_modes(block_cipher: Twofish, mode: str, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    n = block_cipher.block_size
    xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b, strict=False))  # noqa: E731
    out_ = bytearray()
    if mode == "ecb":
        for i in range(0, len(data), n):
            blk = data[i:i + n]
            out_ += block_cipher.encrypt_block(blk) if encrypt else block_cipher.decrypt_block(blk)
    elif mode == "cbc":
        prev = iv
        for i in range(0, len(data), n):
            blk = data[i:i + n]
            if encrypt:
                prev = block_cipher.encrypt_block(xor(blk, prev)); out_ += prev
            else:
                out_ += xor(block_cipher.decrypt_block(blk), prev); prev = blk
    elif mode == "cfb":
        prev = iv
        for i in range(0, len(data), n):
            blk = data[i:i + n]
            ks = block_cipher.encrypt_block(prev)
            res = xor(blk, ks)
            out_ += res
            prev = res if encrypt else blk
            if len(blk) < n:
                break
    elif mode == "ofb":
        ks = iv
        for i in range(0, len(data), n):
            ks = block_cipher.encrypt_block(ks)
            out_ += xor(data[i:i + n], ks)
    elif mode == "ctr":
        counter = int.from_bytes(iv, "big")
        for i in range(0, len(data), n):
            out_ += xor(data[i:i + n], block_cipher.encrypt_block(counter.to_bytes(n, "big")))
            counter = (counter + 1) % (1 << (8 * n))
    else:
        raise CipherError("Twofish supports ECB, CBC, CFB, OFB and CTR")
    return bytes(out_)


def _run_mode(cipher: str, key: bytes, mode: str, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    n = BLOCK[cipher]
    padded = mode in ("ecb", "cbc")
    if encrypt and padded:
        padder = sympad.PKCS7(8 * n).padder()
        data = padder.update(data) + padder.finalize()
    if not encrypt and padded and (len(data) % n or not data):
        raise CipherError(f"Ciphertext length must be a multiple of {n} bytes")
    if cipher == "twofish":
        result = _generic_modes(Twofish(key), mode, iv, data, encrypt)
    elif mode in ("cfb", "ofb", "ctr"):
        result = _generic_modes(_Block(cipher, key), mode, iv, data, encrypt)
    else:
        mode_obj = modes.ECB() if mode == "ecb" else modes.CBC(iv)  # nosec B305
        c = Cipher(_primitive(cipher, key), mode_obj)
        ctx = c.encryptor() if encrypt else c.decryptor()
        result = ctx.update(data) + ctx.finalize()
    if not encrypt and padded:
        unpadder = sympad.PKCS7(8 * n).unpadder()
        try:
            result = unpadder.update(result) + unpadder.finalize()
        except ValueError:
            raise CipherError("Decryption failed: wrong key or corrupted data (bad padding)") from None
    return result


def symmetric(cipher: str, mode: str, op: str, secret: str, data: str, key_format: str = "passphrase",
              key_bits: int = 128, data_format: str = "text", iterations: int = 200_000) -> dict:
    cipher, mode = cipher.lower(), mode.lower()
    if cipher not in BLOCK:
        raise CipherError("cipher must be aes, des, 3des, blowfish or twofish")
    if mode not in ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm"):
        raise CipherError("mode must be ecb, cbc, cfb, ofb, ctr or gcm")
    if mode == "gcm" and cipher not in ("aes",):
        raise CipherError("GCM is offered for AES only")
    n = BLOCK[cipher]
    if op == "decrypt":
        parts = data.strip().split(":")
        if len(parts) != 8 or parts[0] != "cs1":
            raise CipherError("Paste the full encrypted token that begins with cs1:")
        _, c_in, m_in, bits_in, iters_in, salt_hex, iv_hex, ct_hex = parts
        if c_in not in BLOCK or m_in not in ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm") or (m_in == "gcm" and c_in != "aes"):
            raise CipherError("The token names an unsupported cipher or mode")
        try:
            key_bits, iterations = int(bits_in), int(iters_in)
        except ValueError:
            raise CipherError("The token is damaged (settings are not numbers)") from None
        if not 0 <= iterations <= MAX_ITERATIONS:
            raise CipherError(f"The token asks for more than {MAX_ITERATIONS:,} key-derivation iterations, which this lab refuses")
        cipher, mode = c_in, m_in
        salt, iv, ct = unhex(salt_hex), unhex(iv_hex), unhex(ct_hex)
        n = BLOCK[cipher]
        if key_format == "passphrase" and iterations == 0:
            raise CipherError("This token was made with a raw key: set the key format to hex or base64")
    else:
        iterations = need_int(iterations, "iterations", 1, MAX_ITERATIONS)
        salt = secrets.token_bytes(16) if key_format == "passphrase" else b""
        iv = b"" if mode == "ecb" else secrets.token_bytes(12 if mode == "gcm" else n)
    size = _key_size(cipher, key_bits)
    if key_format == "passphrase":
        key = derive_key(secret.encode("utf-8"), size, salt, iterations)
    else:
        key = data_bytes(secret, key_format)
        if len(key) != size:
            raise CipherError(f"A {key_bits}-bit key is {size} bytes; you gave {len(key)}")
        iterations = 0
    if op == "encrypt":
        plain = data_bytes(data, data_format)
        if mode == "gcm":
            ct = AESGCM(key).encrypt(iv, plain, None)
        else:
            ct = _run_mode(cipher, key, mode, iv, plain, True)
        token = ":".join(["cs1", cipher, mode, str(key_bits), str(iterations), salt.hex(), iv.hex(), ct.hex()])
        return out(f"{cipher.upper()}-{key_bits} {mode.upper()} encryption complete", token,
                   {"Ciphertext (hex)": ct.hex(), "IV / nonce (hex)": iv.hex() or "(none: ECB has no IV)",
                    "Salt (hex)": salt.hex() or "(none: raw key)", "Key derivation":
                    f"PBKDF2-HMAC-SHA256, {iterations:,} iterations" if salt else "raw key supplied",
                    "Plaintext bytes": len(plain), "Ciphertext bytes": len(ct)},
                   ["Copy the whole token above to decrypt later; it carries the salt, IV and settings."]
                   + (["ECB encrypts equal blocks to equal ciphertext. Never use it for real data."] if mode == "ecb" else []))
    try:
        if mode == "gcm":
            plain = AESGCM(key).decrypt(iv, ct, None)
        else:
            plain = _run_mode(cipher, key, mode, iv, ct, False)
    except InvalidTag:
        raise CipherError("Decryption failed: wrong key or the data was modified (authentication tag mismatch)") from None
    try:
        text = plain.decode("utf-8")
    except UnicodeDecodeError:
        text = "(binary data) hex: " + plain.hex()
    return out(f"{cipher.upper()}-{key_bits} {mode.upper()} decryption complete", text, {"Plaintext bytes": len(plain)},
               files=[{"name": "decrypted.bin", "mime": "application/octet-stream", "base64": b64e(plain)}])


def rc4_demo(key: str, data: str, op: str, key_format: str = "text", data_format: str = "text") -> dict:
    k = data_bytes(key, key_format)
    if op == "encrypt":
        ct = rc4(k, data_bytes(data, data_format))
        return out("RC4 encryption complete", ct.hex(), {"Key bytes": len(k)},
                   ["RC4 is broken (biased keystream, key-recovery attacks); it exists here to show why it was retired.",
                    "Encrypting and decrypting are the same operation."])
    plain = rc4(k, unhex(data))
    return out("RC4 decryption complete", plain.decode("utf-8", "replace"), {"Key bytes": len(k)})


# ================================================================== hashing
def hash_data(algorithm: str, data: bytes, digest_size: int = 0, key: bytes = b"") -> str:
    if algorithm not in HASHES:
        raise CipherError(f"Unsupported algorithm {algorithm}")
    if algorithm.startswith("blake2"):
        limit = 64 if algorithm == "blake2b" else 32
        size = digest_size or limit
        if not 1 <= size <= limit:
            raise CipherError(f"{algorithm.upper()} digest size must be 1 to {limit} bytes")
        if len(key) > limit:
            key = HASHES[algorithm](key).digest()[:limit]
        return HASHES[algorithm](data, digest_size=size, key=key).hexdigest()
    return HASHES[algorithm](data).hexdigest()


def hash_run(algorithm: str, data: str, data_format: str = "text", digest_size: int = 0, key: str = "") -> dict:
    raw = data_bytes(data, data_format)
    digest = hash_data(algorithm, raw, digest_size, key.encode())
    notes = {"md5": ["MD5 is broken for security: collisions can be produced in seconds."],
             "sha1": ["SHA-1 is broken for signatures: practical collisions exist (SHAttered, 2017)."]}.get(algorithm, [])
    if algorithm.startswith("blake2") and key and len(key.encode()) > (64 if algorithm == "blake2b" else 32):
        notes.append("BLAKE2 keys are at most 64 (or 32) bytes, so your longer key was hashed down first.")
    return out(f"{algorithm.upper()} digest", digest, {"Digest bits": len(digest) * 4, "Input bytes": len(raw)}, notes)


def integrity_check(data_b64: str, expected: str, algorithm: str = "sha256") -> dict:
    raw = b64d(data_b64)
    rows = {name: hash_data(name, raw) for name in ("md5", "sha1", "sha256", "sha512", "sha3-256", "blake2b")}
    fields = {f"{name} ": value for name, value in rows.items()}
    expected = expected.strip().lower().replace(" ", "")
    if not expected:
        return out("File digests computed", rows[algorithm], fields, ["Paste the published checksum to verify the file."])
    hit = [n for n, v in rows.items() if _hmac.compare_digest(v, expected)]
    if hit:
        return out(f"INTEGRITY OK: matches {hit[0].upper()}", rows[hit[0]], fields)
    return out("INTEGRITY FAILED: no algorithm produced that digest", rows[algorithm], fields,
               ["The file differs from the one the checksum was made for, or the wrong checksum was pasted."])


def hmac_run(algorithm: str, key: str, data: str, key_format: str = "text", data_format: str = "text",
             verify: str = "") -> dict:
    if algorithm not in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3-256", "sha3-512"):
        raise CipherError("Unsupported HMAC hash")
    k = data_bytes(key, key_format)
    if not k:
        raise CipherError("The HMAC key must not be empty")
    digest = _hmac.new(k, data_bytes(data, data_format), algorithm.replace("-", "_")).hexdigest()
    fields = {"Key bytes": len(k)}
    if verify.strip():
        ok = _hmac.compare_digest(digest, verify.strip().lower())
        return out("HMAC VALID" if ok else "HMAC INVALID: message or key differs", digest, fields,
                   ["Compared in constant time."])
    return out(f"HMAC-{algorithm.upper()}", digest, fields, ["HMAC keys may be any length; long keys are hashed first."])


def cmac_run(key_hex: str, data: str, data_format: str = "text", verify: str = "") -> dict:
    key = unhex(key_hex, "key")
    if len(key) not in (16, 24, 32):
        raise CipherError("An AES-CMAC key is 16, 24 or 32 bytes (32, 48 or 64 hex digits)")
    c = cmac.CMAC(algorithms.AES(key))
    c.update(data_bytes(data, data_format))
    tag = c.finalize().hex()
    if verify.strip():
        ok = _hmac.compare_digest(tag, verify.strip().lower())
        return out("CMAC VALID" if ok else "CMAC INVALID", tag)
    return out("AES-CMAC tag", tag, {"Tag bits": 128})


def message_integrity(message: str, algorithm: str, shared_key: str, tamper: bool) -> dict:
    msg = message.encode()
    tag = _hmac.new(shared_key.encode(), msg, algorithm.replace("-", "_")).hexdigest()
    digest = hash_data(algorithm, msg)
    received = (message[:-1] + chr(ord(message[-1]) ^ 1)).encode() if tamper and message else msg
    ok_hash = hmac_ok = False
    if received:
        ok_hash = _hmac.compare_digest(hash_data(algorithm, received), digest)
        hmac_ok = _hmac.compare_digest(_hmac.new(shared_key.encode(), received, algorithm.replace("-", "_")).hexdigest(), tag)
    return out("Message integrity verification", "intact" if hmac_ok else "MODIFIED IN TRANSIT",
               {"Sent message": message, "Received message": received.decode("utf-8", "replace"),
                f"{algorithm.upper()} digest": digest, "HMAC tag": tag,
                "Plain hash check": "pass" if ok_hash else "FAIL", "HMAC check": "pass" if hmac_ok else "FAIL"},
               ["A plain hash detects accidental damage only: an attacker who changes the message can recompute it.",
                "An HMAC needs the shared key, so a forger cannot produce a matching tag."])


def bcrypt_run(op: str, password: str, rounds: int = 12, hashed: str = "") -> dict:
    import bcrypt
    # bcrypt reads at most 72 bytes, so long passwords are first compressed with SHA-256 (base64 keeps it text).
    pre = base64.b64encode(hashlib.sha256(password.encode()).digest())
    if op == "hash":
        rounds = need_int(rounds, "cost", 4, 16)
        h = bcrypt.hashpw(pre, bcrypt.gensalt(rounds)).decode()
        return out("bcrypt hash created", h, {"Cost factor": f"{rounds} (2^{rounds} = {2 ** rounds:,} rounds)",
                                              "Password length": f"{len(password.encode())} bytes (no limit: pre-hashed with SHA-256)"},
                   ["Each +1 on the cost doubles the work. Pick the largest cost your server tolerates (12+ today)."])
    if not hashed.strip():
        raise CipherError("Paste the bcrypt hash to check against")
    try:
        ok = bcrypt.checkpw(pre, hashed.strip().encode())
    except ValueError:
        raise CipherError("That is not a valid bcrypt hash") from None
    return out("PASSWORD MATCHES" if ok else "PASSWORD DOES NOT MATCH", "match" if ok else "no match")


def _b64np(b: bytes) -> str:
    return base64.b64encode(b).decode().rstrip("=")


def _b64np_dec(s: str) -> bytes:
    return base64.b64decode(s + "=" * (-len(s) % 4))


def argon2_run(op: str, password: str, memory_kib: int = 65536, iterations: int = 3, lanes: int = 4, hashed: str = "") -> dict:
    if op == "hash":
        memory_kib = need_int(memory_kib, "memory (KiB)", 8, 262_144)
        iterations = need_int(iterations, "iterations", 1, 100)
        lanes = need_int(lanes, "lanes", 1, 64)
        if memory_kib < 8 * lanes:
            raise CipherError("Memory must be at least 8 KiB per lane")
        salt = secrets.token_bytes(16)
        raw = Argon2id(salt=salt, length=32, iterations=iterations, lanes=lanes, memory_cost=memory_kib).derive(password.encode())
        phc = f"$argon2id$v=19$m={memory_kib},t={iterations},p={lanes}${_b64np(salt)}${_b64np(raw)}"
        return out("Argon2id hash created", phc, {"Memory": f"{memory_kib / 1024:.1f} MiB", "Passes": iterations, "Lanes": lanes,
                                                  "Password length": f"{len(password.encode())} bytes (no limit)"},
                   ["Argon2id is the current OWASP-recommended password hash: memory-hard, so GPUs and ASICs gain little."])
    try:
        _, algo, _, params, salt, digest = hashed.strip().split("$")
        values = dict(p.split("=") for p in params.split(","))
        raw = Argon2id(salt=_b64np_dec(salt), length=len(_b64np_dec(digest)), iterations=int(values["t"]),
                       lanes=int(values["p"]), memory_cost=int(values["m"])).derive(password.encode())
    except (ValueError, KeyError):
        raise CipherError("That is not a valid Argon2id hash string") from None
    ok = _hmac.compare_digest(_b64np(raw), digest)
    return out("PASSWORD MATCHES" if ok else "PASSWORD DOES NOT MATCH", "match" if ok else "no match")


# ============================================================== key derivation
def pbkdf2_run(password: str, salt: str, iterations: int, length: int, algorithm: str, salt_format: str = "text") -> dict:
    iterations = need_int(iterations, "iterations", 1, MAX_ITERATIONS)
    length = need_int(length, "output length", 1, 1_000_000)
    s = data_bytes(salt, salt_format) if salt else secrets.token_bytes(16)
    key = derive_key(password.encode(), length, s, iterations, algorithm)
    return out("PBKDF2 key derived", key.hex(), {"Salt (hex)": s.hex(), "Iterations": f"{iterations:,}", "Hash": algorithm.upper(),
                                                "Password bytes": len(password.encode())},
               ["The same password, salt, iterations and hash always give the same key."]
               + ([] if salt else ["No salt was given, so a random one was created. Keep it: you need it to derive the key again."]))


def hkdf_run(ikm: str, salt: str, info: str, length: int, algorithm: str, ikm_format: str = "text") -> dict:
    h = crypto_hash(algorithm)
    length = need_int(length, "output length", 1, 255 * h.digest_size)
    key = HKDF(algorithm=h, length=length, salt=salt.encode() or None, info=info.encode()).derive(data_bytes(ikm, ikm_format))
    return out("HKDF key derived", key.hex(), {"Output bytes": length, "Maximum for this hash": 255 * h.digest_size},
               ["HKDF expands already-strong secrets (such as a Diffie-Hellman result). It is NOT for passwords: use PBKDF2, scrypt or Argon2."])


def keystore_run(op: str, passphrase: str, secret_or_store: str) -> dict:
    """Secure key storage demonstration: wrap a secret under a key-encryption key (scrypt + AES-256-GCM)."""
    if op == "store":
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        kek = Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode())
        blob = AESGCM(kek).encrypt(nonce, secret_or_store.encode(), b"cybershield-keystore-v1")
        store = json.dumps({"v": 1, "kdf": "scrypt", "n": 32768, "r": 8, "p": 1, "salt": salt.hex(), "nonce": nonce.hex(),
                            "ciphertext": blob.hex()}, indent=2)
        return out("Secret sealed in a keystore", store, {"Passphrase bytes": len(passphrase.encode())},
                   ["Only the passphrase-derived key can open it. The passphrase itself is never stored.",
                    "scrypt makes every passphrase guess expensive; the GCM tag detects tampering."])
    try:
        d = json.loads(secret_or_store)
        kek = Scrypt(salt=unhex(d["salt"]), length=32, n=d["n"], r=d["r"], p=d["p"]).derive(passphrase.encode())
        plain = AESGCM(kek).decrypt(unhex(d["nonce"]), unhex(d["ciphertext"]), b"cybershield-keystore-v1")
    except InvalidTag:
        raise CipherError("Could not open the keystore: wrong passphrase or modified data") from None
    except (ValueError, KeyError, TypeError):
        raise CipherError("That is not a valid keystore") from None
    return out("Keystore opened", plain.decode("utf-8", "replace"))


# ------------------------------------------------------------- random & keys
def random_run(kind: str, count: int) -> dict:
    kinds = {"bytes-hex": 1_000_000, "bytes-base64": 1_000_000, "integer-bits": 100_000, "password": 10_000,
             "uuid": 1_000, "digits": 100_000}
    if kind not in kinds:
        raise CipherError("Unknown random type")
    count = need_int(count, "count", 1, kinds[kind])
    if kind == "bytes-hex":
        value = secrets.token_hex(count)
    elif kind == "bytes-base64":
        value = base64.b64encode(secrets.token_bytes(count)).decode()
    elif kind == "integer-bits":
        value = str(secrets.randbits(count))
    elif kind == "digits":
        value = "".join(secrets.choice("0123456789") for _ in range(count))
    elif kind == "password":
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+"
        value = "".join(secrets.choice(alphabet) for _ in range(count))
    else:
        import uuid
        value = "\n".join(str(uuid.uuid4()) for _ in range(count))
    raw = secrets.token_bytes(min(125_000, max(count, 4_096)))
    ones = sum(bin(b).count("1") for b in raw)
    bits = len(raw) * 8
    z = abs(ones - bits / 2) / math.sqrt(bits / 4)
    return out("Secure random values (operating-system CSPRNG)", value,
               {"Source": "Python secrets -> os.urandom (kernel CSPRNG)", "Self-check (monobit)": f"{ones / bits:.4f} ones, z = {z:.2f} ("
                f"{'pass' if z < 3.5 else 'investigate'})"},
               ["Never use random.random() for keys, tokens or passwords: it is predictable."])


def symmetric_key_run(bits: int, fmt: str) -> dict:
    bits = need_int(bits, "bits", 8, 8_000_000)
    n = (bits + 7) // 8
    raw = secrets.token_bytes(n)
    shown = raw.hex() if fmt == "hex" else b64e(raw)
    return out(f"{n * 8}-bit random symmetric key", shown, {"Bytes": n, "Format": fmt}, ["Generated from the operating-system CSPRNG."])


# ================================================================ RSA family
def _pem_private(key, passphrase: str = "") -> str:
    enc = serialization.BestAvailableEncryption(passphrase.encode()) if passphrase else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc).decode()


def _pem_public(key) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode() \
        if hasattr(key, "public_key") else key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def load_private(pem: str, passphrase: str = ""):
    try:
        return serialization.load_pem_private_key(pem.strip().encode(), passphrase.encode() or None)
    except (ValueError, TypeError) as exc:
        raise CipherError("Could not read that private key (wrong passphrase, or not a PEM private key): " + str(exc)[:80]) from None


def load_public(pem: str):
    text = pem.strip()
    try:
        if "PRIVATE KEY" in text:
            return serialization.load_pem_private_key(text.encode(), None).public_key()
        if "CERTIFICATE" in text:
            return x509.load_pem_x509_certificate(text.encode()).public_key()
        return serialization.load_pem_public_key(text.encode())
    except (ValueError, TypeError):
        raise CipherError("Could not read that public key. Paste a PEM block starting with -----BEGIN PUBLIC KEY-----") from None


def fingerprint(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashlib.sha256(der).hexdigest()
    return ":".join(h[i:i + 2] for i in range(0, 64, 2))


_CURVES = {"secp256r1": ec.SECP256R1, "secp384r1": ec.SECP384R1, "secp521r1": ec.SECP521R1, "secp256k1": ec.SECP256K1}


def generate_key(kind: str, bits: int = 2048, curve: str = "secp256r1"):
    if kind == "rsa":
        return rsa.generate_private_key(65537, need_int(bits, "RSA key size", 1024, 8192))
    if kind == "dsa":
        if int(bits) not in (1024, 2048, 3072):
            raise CipherError("DSA key size must be 1024, 2048 or 3072 bits")
        return dsa.generate_private_key(int(bits))
    if kind == "ec":
        if curve not in _CURVES:
            raise CipherError("curve must be one of " + ", ".join(_CURVES))
        return ec.generate_private_key(_CURVES[curve]())
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if kind == "x25519":
        return x25519.X25519PrivateKey.generate()
    raise CipherError("kind must be rsa, dsa, ec, ed25519 or x25519")


def describe_key(key) -> dict[str, str]:
    pub = key.public_key() if hasattr(key, "public_key") else key
    info: dict[str, str] = {"Fingerprint (SHA-256 of public key)": fingerprint(pub)}
    if isinstance(pub, rsa.RSAPublicKey):
        info["Type"] = f"RSA {pub.key_size}-bit"
        info["Public exponent e"] = str(pub.public_numbers().e)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        info["Type"] = f"Elliptic curve {pub.curve.name}"
    elif isinstance(pub, dsa.DSAPublicKey):
        info["Type"] = f"DSA {pub.key_size}-bit"
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        info["Type"] = "Ed25519"
    elif isinstance(pub, x25519.X25519PublicKey):
        info["Type"] = "X25519"
    return info


def keygen_run(kind: str, bits: int, curve: str, passphrase: str) -> dict:
    key = generate_key(kind, bits, curve)
    fields = describe_key(key)
    notes = ["Keep the private key secret. Share only the public key."]
    if isinstance(key, rsa.RSAPrivateKey):
        n = key.public_key().public_numbers().n
        nums = key.private_numbers()
        fields["Modulus n (decimal digits)"] = str(len(str(n)))
        fields["p (first prime)"] = str(nums.p)
        fields["q (second prime)"] = str(nums.q)
        fields["Private exponent d"] = str(nums.d)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        nums = key.private_numbers()
        fields["Private scalar d"] = str(nums.private_value)
        fields["Public point x"] = str(nums.public_numbers.x)
        fields["Public point y"] = str(nums.public_numbers.y)
    if passphrase:
        notes.append("The private key PEM is encrypted with your passphrase (any length).")
    private, public = _pem_private(key, passphrase), _pem_public(key)
    return out(f"{fields.get('Type', kind)} key pair generated", public + "\n" + private, fields, notes,
               [{"name": "public_key.pem", "mime": "application/x-pem-file", "base64": b64e(public.encode())},
                {"name": "private_key.pem", "mime": "application/x-pem-file", "base64": b64e(private.encode())}])


def rsa_encrypt(public_pem: str, message: str) -> dict:
    """RSA-OAEP. Messages longer than one OAEP block use a hybrid envelope (random AES-256-GCM key wrapped by RSA)."""
    pub = load_public(public_pem)
    if not isinstance(pub, rsa.RSAPublicKey):
        raise CipherError("That is not an RSA public key")
    oaep = apad.OAEP(mgf=apad.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    data = message.encode()
    limit = pub.key_size // 8 - 2 * 32 - 2
    if len(data) <= limit:
        ct = pub.encrypt(data, oaep)
        return out("RSA-OAEP encryption complete", "rsa-oaep:" + b64e(ct), {"Ciphertext bytes": len(ct), "Direct limit": f"{limit} bytes"})
    key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    body = AESGCM(key).encrypt(nonce, data, None)
    wrapped = pub.encrypt(key, oaep)
    token = f"rsa-hybrid:{b64e(wrapped)}:{b64e(nonce)}:{b64e(body)}"
    return out("RSA hybrid encryption complete", token, {"Message bytes": len(data), "Direct RSA limit": f"{limit} bytes"},
               ["The message was longer than RSA can encrypt directly, so a one-time AES-256-GCM key encrypted it and RSA wrapped that key."])


def rsa_decrypt(private_pem: str, token: str, passphrase: str = "") -> dict:
    key = load_private(private_pem, passphrase)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CipherError("That is not an RSA private key")
    oaep = apad.OAEP(mgf=apad.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    parts = token.strip().split(":")
    try:
        if parts[0] == "rsa-oaep" and len(parts) == 2:
            plain = key.decrypt(b64d(parts[1]), oaep)
        elif parts[0] == "rsa-hybrid" and len(parts) == 4:
            plain = AESGCM(key.decrypt(b64d(parts[1]), oaep)).decrypt(b64d(parts[2]), b64d(parts[3]), None)
        else:
            raise CipherError("Paste the full token that begins with rsa-oaep: or rsa-hybrid:")
    except (ValueError, InvalidTag):
        raise CipherError("Decryption failed: wrong private key or damaged ciphertext") from None
    return out("RSA decryption complete", plain.decode("utf-8", "replace"))


# ------------------------------------------------------- textbook number theory
_SMALL_PRIMES = [p for p in range(2, 2000) if all(p % q for q in range(2, int(p ** 0.5) + 1))]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits: int) -> int:
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(c):
            return c


def parse_bigint(text: str, name: str) -> int:
    t = text.strip().replace("_", "").replace(" ", "")
    if len(t) > 4000:
        raise CipherError(f"{name} is too long: at most 4000 digits (about 13,000 bits) are accepted")
    try:
        return int(t, 16) if t.lower().startswith("0x") else int(t)
    except ValueError:
        raise CipherError(f"{name} must be a whole number (decimal, or hex starting with 0x)") from None


def rsa_textbook(p: str, q: str, e: str, message: str, generate_bits: int = 0) -> dict:
    """Textbook RSA with numbers of ANY size, so every step of the maths can be followed."""
    if generate_bits:
        bits = need_int(generate_bits, "prime size", 8, 1024)
        pi, qi = random_prime(bits), random_prime(bits)
        while qi == pi:
            qi = random_prime(bits)
    else:
        pi, qi = parse_bigint(p, "p"), parse_bigint(q, "q")
    if pi == qi or not is_probable_prime(pi) or not is_probable_prime(qi):
        raise CipherError("p and q must be two different primes")
    n, phi = pi * qi, (pi - 1) * (qi - 1)
    ei = parse_bigint(e, "e") if e.strip() else 65537
    if math.gcd(ei, phi) != 1:
        raise CipherError("e must be coprime with (p-1)(q-1); try 65537 or 3")
    d = pow(ei, -1, phi)
    raw = message.strip()
    m = parse_bigint(raw, "message") if raw.isdigit() else int.from_bytes(raw.encode(), "big")
    if m >= n:
        raise CipherError(f"The message number ({m.bit_length()} bits) must be smaller than n ({n.bit_length()} bits). Use bigger primes.")
    c = pow(m, ei, n)
    back = pow(c, d, n)
    fields = {"p": pi, "q": qi, "n = p x q": n, "phi = (p-1)(q-1)": phi, "e": ei, "d = e^-1 mod phi": d,
              "Message m": m, "Ciphertext c = m^e mod n": c, "Decrypted m = c^d mod n": back,
              "Round trip": "correct" if back == m else "WRONG"}
    return out("Textbook RSA worked example", f"c = {c}", fields,
               ["Textbook RSA is deterministic and malleable: real systems use OAEP padding (see RSA Encryption)."])


# --------------------------------------------------------- Diffie-Hellman, ElGamal
def _group(p_text: str, g_text: str, bits: int) -> tuple[int, int]:
    if p_text.strip():
        p, g = parse_bigint(p_text, "p"), parse_bigint(g_text or "2", "g")
        if not is_probable_prime(p):
            raise CipherError("p must be prime")
    else:
        p, g = random_prime(need_int(bits, "prime size", 16, 1024)), 2
    if not 1 < g < p - 1:
        raise CipherError("g must satisfy 1 < g < p-1")
    return p, g


def diffie_hellman(p: str, g: str, bits: int, a: str, b: str) -> dict:
    prime, gen = _group(p, g, bits)
    pa = parse_bigint(a, "Alice's secret") if a.strip() else secrets.randbelow(prime - 3) + 2
    pb = parse_bigint(b, "Bob's secret") if b.strip() else secrets.randbelow(prime - 3) + 2
    A, B = pow(gen, pa, prime), pow(gen, pb, prime)
    s1, s2 = pow(B, pa, prime), pow(A, pb, prime)
    key = hashlib.sha256(s1.to_bytes((s1.bit_length() + 7) // 8 or 1, "big")).hexdigest()
    return out("Diffie-Hellman key agreement", f"shared secret = {s1}",
               {"Public prime p": prime, "Generator g": gen, "Alice secret a": pa, "Bob secret b": pb, "Alice sends A = g^a mod p": A,
                "Bob sends B = g^b mod p": B, "Alice computes B^a": s1, "Bob computes A^b": s2,
                "Both agree": "yes" if s1 == s2 else "NO", "Derived 256-bit key (SHA-256 of secret)": key},
               ["An eavesdropper sees p, g, A and B but cannot feasibly get the secret (discrete logarithm problem).",
                "Unauthenticated Diffie-Hellman is open to a man-in-the-middle attack: sign or authenticate the exchange.",
                "Parameters here are for learning: real deployments use 2048-bit+ standard groups or X25519."])


def _text_blocks(data: bytes, size: int) -> list[int]:
    return [int.from_bytes(data[i:i + size], "big") for i in range(0, len(data), size)]


def elgamal(op: str, message: str, p: str, g: str, bits: int, private: str, public: str) -> dict:
    if op == "generate":
        prime, gen = _group(p, g, bits)
        x = parse_bigint(private, "private x") if private.strip() else secrets.randbelow(prime - 3) + 2
        y = pow(gen, x, prime)
        return out("ElGamal key pair", f"public (p, g, y) = ({prime}, {gen}, {y})\nprivate x = {x}",
                   {"p": prime, "g": gen, "y = g^x mod p": y, "x (private)": x}, ["Use these numbers in encrypt and decrypt."])
    prime, gen = parse_bigint(p, "p"), parse_bigint(g or "2", "g")
    size = (prime.bit_length() - 1) // 8
    if size < 1:
        raise CipherError("p is too small to hold even one byte")
    if op == "encrypt":
        y = parse_bigint(public, "public y")
        blocks = []
        for m in _text_blocks(message.encode(), size):
            k = secrets.randbelow(prime - 3) + 2
            blocks.append((pow(gen, k, prime), (m * pow(y, k, prime)) % prime))
        token = f"elgamal:{len(message.encode())}:" + ";".join(f"{c1},{c2}" for c1, c2 in blocks)
        return out("ElGamal encryption complete", token, {"Blocks": len(blocks), "Bytes per block": size},
                   ["Each block uses a fresh random k, so encrypting the same text twice gives different ciphertext."])
    x = parse_bigint(private, "private x")
    try:
        _, length, body = message.strip().split(":", 2)
        raw = b""
        for pair in body.split(";"):
            c1, c2 = (int(v) for v in pair.split(","))
            m = (c2 * pow(pow(c1, x, prime), -1, prime)) % prime
            raw += m.to_bytes(size, "big").lstrip(b"\x00") if len(raw) + size < int(length) else m.to_bytes(int(length) - len(raw), "big")
    except (ValueError, OverflowError):
        raise CipherError("Decryption failed: check the token, p and your private key") from None
    return out("ElGamal decryption complete", raw.decode("utf-8", "replace"))


# ------------------------------------------------------------ elliptic curves
def ecc_run(op: str, curve: str, message: str, public_pem: str, private_pem: str, passphrase: str = "") -> dict:
    if op == "generate":
        return keygen_run("ec", 0, curve, passphrase)
    if op == "encrypt":
        peer = load_public(public_pem)
        if not isinstance(peer, ec.EllipticCurvePublicKey):
            raise CipherError("That is not an elliptic-curve public key")
        eph = ec.generate_private_key(peer.curve)
        shared = eph.exchange(ec.ECDH(), peer)
        key = HKDF(hashes.SHA256(), 32, None, b"cybershield-ecies").derive(shared)
        nonce = secrets.token_bytes(12)
        ct = AESGCM(key).encrypt(nonce, message.encode(), None)
        eph_pub = eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        return out("ECIES encryption complete", f"ecies:{b64e(eph_pub)}:{b64e(nonce)}:{b64e(ct)}", {"Curve": peer.curve.name},
                   ["ECIES = ephemeral ECDH + HKDF + AES-256-GCM. Only the holder of the private key can decrypt."])
    key = load_private(private_pem, passphrase)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise CipherError("That is not an elliptic-curve private key")
    try:
        _, e_pub, nonce, ct = message.strip().split(":")
        peer = ec.EllipticCurvePublicKey.from_encoded_point(key.curve, b64d(e_pub))
        sym = HKDF(hashes.SHA256(), 32, None, b"cybershield-ecies").derive(key.exchange(ec.ECDH(), peer))
        plain = AESGCM(sym).decrypt(b64d(nonce), b64d(ct), None)
    except (ValueError, InvalidTag):
        raise CipherError("Decryption failed: wrong key or damaged ciphertext") from None
    return out("ECIES decryption complete", plain.decode("utf-8", "replace"))


def ecdh_run(curve: str) -> dict:
    if curve == "x25519":
        a, b = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
        s1, s2 = a.exchange(b.public_key()), b.exchange(a.public_key())
        names = ("X25519", fingerprint(a.public_key()), fingerprint(b.public_key()))
    else:
        if curve not in _CURVES:
            raise CipherError("Unknown curve")
        a, b = ec.generate_private_key(_CURVES[curve]()), ec.generate_private_key(_CURVES[curve]())
        s1, s2 = a.exchange(ec.ECDH(), b.public_key()), b.exchange(ec.ECDH(), a.public_key())
        names = (curve, fingerprint(a.public_key()), fingerprint(b.public_key()))
    key = HKDF(hashes.SHA256(), 32, None, b"cybershield-ecdh").derive(s1)
    return out("Elliptic Curve Diffie-Hellman", f"shared secret = {s1.hex()}",
               {"Curve": names[0], "Alice public fingerprint": names[1], "Bob public fingerprint": names[2],
                "Both agree": "yes" if s1 == s2 else "NO", "Session key (HKDF-SHA256)": key.hex()},
               ["Each side combines its own private key with the other's public key and reaches the same secret."])


# ================================================================== signatures
def sign_run(kind: str, message: str, private_pem: str = "", passphrase: str = "", bits: int = 2048,
             curve: str = "secp256r1", hash_name: str = "sha256") -> dict:
    h = crypto_hash(hash_name)
    key = load_private(private_pem, passphrase) if private_pem.strip() else generate_key(kind, bits, curve)
    data = message.encode()
    if isinstance(key, rsa.RSAPrivateKey):
        sig = key.sign(data, apad.PSS(mgf=apad.MGF1(h), salt_length=apad.PSS.MAX_LENGTH), h); scheme = f"RSA-PSS with {hash_name.upper()}"
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        sig = key.sign(data, ec.ECDSA(h)); scheme = f"ECDSA with {hash_name.upper()}"
    elif isinstance(key, dsa.DSAPrivateKey):
        sig = key.sign(data, h); scheme = f"DSA with {hash_name.upper()}"
    elif isinstance(key, ed25519.Ed25519PrivateKey):
        sig = key.sign(data); scheme = "Ed25519"
    else:
        raise CipherError("That key type cannot sign")
    fields = {"Scheme": scheme, "Signature bytes": len(sig), **describe_key(key)}
    notes = ["Anyone with the public key can verify; only the private-key holder can sign."]
    result = b64e(sig)
    files = []
    if not private_pem.strip():
        pub = _pem_public(key)
        fields["Public key (PEM)"] = pub
        notes.append("No private key was given, so a fresh demonstration key pair was generated. Copy the public key to verify.")
        files.append({"name": "public_key.pem", "mime": "application/x-pem-file", "base64": b64e(pub.encode())})
    return out(f"{scheme}: message signed", result, fields, notes, files)


def verify_run(public_pem: str, message: str, signature: str, hash_name: str = "sha256") -> dict:
    pub = load_public(public_pem)
    h = crypto_hash(hash_name)
    sig, data = b64d(signature), message.encode()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, data, apad.PSS(mgf=apad.MGF1(h), salt_length=apad.PSS.MAX_LENGTH), h)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig, data, ec.ECDSA(h))
        elif isinstance(pub, dsa.DSAPublicKey):
            pub.verify(sig, data, h)
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(sig, data)
        else:
            raise CipherError("That key type cannot verify signatures")
    except InvalidSignature:
        return out("SIGNATURE INVALID", "invalid", describe_key(pub),
                   ["Either the message was changed, the signature is damaged, or a different key signed it."])
    return out("SIGNATURE VALID", "valid", describe_key(pub), ["The message is exactly what the private-key holder signed."])


# ================================================================ certificates
def _name(cn: str, org: str = "") -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn[:64] or "localhost")]
    if org:
        attrs.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, org[:64]))
    return x509.Name(attrs)


def _san_list(text: str, default: str) -> list[x509.GeneralName]:
    items = [s.strip() for s in text.replace(",", "\n").splitlines() if s.strip()] or [default]
    names: list[x509.GeneralName] = []
    for item in items:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(item)))
        except ValueError:
            names.append(x509.DNSName(item))
    return names


def make_certificate(cn: str, org: str, sans: str, days: int, key, issuer_key=None, issuer_cert=None, ca: bool = False):
    now = dt.datetime.now(dt.timezone.utc)
    subject = _name(cn, org)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_cert.subject if issuer_cert else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if not ca:
        builder = builder.add_extension(x509.SubjectAlternativeName(_san_list(sans, cn)), critical=False)
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    signer = issuer_key or key
    algo = None if isinstance(signer, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return builder.sign(signer, algo)


def certificate_run(cn: str, org: str, sans: str, days: int, key_type: str, bits: int, curve: str, issue_from_demo_ca: bool,
                    passphrase: str = "") -> dict:
    days = need_int(days, "validity days", 1, 36500)
    key = generate_key(key_type, bits, curve)
    files, fields = [], {}
    if issue_from_demo_ca:
        ca_key = generate_key("ec", 0, "secp256r1")
        ca_cert = make_certificate(f"{cn} Demo CA"[:64], org, "", days, ca_key, ca=True)
        cert = make_certificate(cn, org, sans, days, key, ca_key, ca_cert)
        ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode()
        files.append({"name": "demo_ca.pem", "mime": "application/x-pem-file", "base64": b64e(ca_pem.encode())})
        fields["Issuer"] = ca_cert.subject.rfc4514_string() + " (demo CA, created just now)"
    else:
        cert = make_certificate(cn, org, sans, days, key)
        ca_pem = ""
        fields["Issuer"] = cert.issuer.rfc4514_string() + " (self-signed)"
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    priv = _pem_private(key, passphrase)
    files += [{"name": "certificate.pem", "mime": "application/x-pem-file", "base64": b64e(pem.encode())},
              {"name": "private_key.pem", "mime": "application/x-pem-file", "base64": b64e(priv.encode())}]
    fields.update({"Subject": cert.subject.rfc4514_string(), "Valid from": cert.not_valid_before_utc.isoformat(),
                   "Valid to": cert.not_valid_after_utc.isoformat(), "SHA-256 fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
                   "Subject alternative names": ", ".join(str(n.value) for n in _san_list(sans, cn)), **describe_key(key)})
    return out("X.509 certificate generated", pem + (("\n" + ca_pem) if ca_pem else ""), fields,
               ["A self-signed certificate is trusted only by people who choose to trust it. Browsers need one issued by a public CA."],
               files)


def _verify_sig(cert: x509.Certificate, issuer_pub) -> bool:
    try:
        if isinstance(issuer_pub, rsa.RSAPublicKey):
            issuer_pub.verify(cert.signature, cert.tbs_certificate_bytes, apad.PKCS1v15(), cert.signature_hash_algorithm)
        elif isinstance(issuer_pub, ec.EllipticCurvePublicKey):
            issuer_pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        elif isinstance(issuer_pub, ed25519.Ed25519PublicKey):
            issuer_pub.verify(cert.signature, cert.tbs_certificate_bytes)
        else:
            return False
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _host_matches(pattern: str, host: str) -> bool:
    pattern, host = pattern.lower(), host.lower()
    if pattern.startswith("*."):
        return "." in host and host.split(".", 1)[1] == pattern[2:] and host.count(".") == pattern.count(".")
    return pattern == host


def _load_cert(pem: str) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(pem.strip().encode())
    except ValueError:
        raise CipherError("Paste a certificate in PEM form (-----BEGIN CERTIFICATE-----)") from None


def certificate_info(cert: x509.Certificate) -> dict[str, str]:
    info = {"Subject": cert.subject.rfc4514_string(), "Issuer": cert.issuer.rfc4514_string(), "Serial number": hex(cert.serial_number),
            "Valid from": cert.not_valid_before_utc.isoformat(), "Valid to": cert.not_valid_after_utc.isoformat(),
            "Signature algorithm": cert.signature_algorithm_oid._name,
            "SHA-256 fingerprint": cert.fingerprint(hashes.SHA256()).hex(), **describe_key(cert.public_key())}
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        info["Subject alternative names"] = ", ".join(str(v) for v in san.get_values_for_type(x509.DNSName)
                                                       + [str(i) for i in san.get_values_for_type(x509.IPAddress)])
    except x509.ExtensionNotFound:
        info["Subject alternative names"] = "(none)"
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        info["Is a CA"] = "yes" if bc.ca else "no"
    except x509.ExtensionNotFound:
        info["Is a CA"] = "(no basic constraints)"
    info["Self-issued"] = "yes" if cert.subject == cert.issuer else "no"
    return info


def certificate_inspect(pem: str) -> dict:
    cert = _load_cert(pem)
    now = dt.datetime.now(dt.timezone.utc)
    state = "EXPIRED" if now > cert.not_valid_after_utc else "NOT YET VALID" if now < cert.not_valid_before_utc else "currently valid"
    days = (cert.not_valid_after_utc - now).days
    return out(f"Certificate is {state}", cert.subject.rfc4514_string(), certificate_info(cert),
               [f"{days} days until expiry." if days >= 0 else f"Expired {-days} days ago."])


def certificate_verify(pem: str, issuer_pem: str, hostname: str) -> dict:
    cert = _load_cert(pem)
    now = dt.datetime.now(dt.timezone.utc)
    checks: dict[str, str] = {}
    issuer = _load_cert(issuer_pem) if issuer_pem.strip() else cert
    checks["Signature verifies against " + ("the issuer certificate" if issuer_pem.strip() else "its own key (self-signed)")] = \
        "pass" if _verify_sig(cert, issuer.public_key()) else "FAIL"
    checks["Issuer name matches the issuer certificate subject"] = "pass" if cert.issuer == issuer.subject else "FAIL"
    checks["Within validity period"] = "pass" if cert.not_valid_before_utc <= now <= cert.not_valid_after_utc else "FAIL"
    if issuer_pem.strip():
        try:
            ca_ok = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            ca_ok = False
        checks["Issuer is allowed to sign certificates (CA:TRUE)"] = "pass" if ca_ok else "FAIL"
        checks["Issuer within validity period"] = "pass" if issuer.not_valid_before_utc <= now <= issuer.not_valid_after_utc else "FAIL"
    if hostname.strip():
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names = san.get_values_for_type(x509.DNSName) + [str(i) for i in san.get_values_for_type(x509.IPAddress)]
        except x509.ExtensionNotFound:
            names = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
        checks[f"Covers host name {hostname.strip()}"] = "pass" if any(_host_matches(n, hostname.strip()) for n in names) else "FAIL"
    ok = all(v == "pass" for v in checks.values())
    notes = ["This checks the signature, names and dates. It does not check revocation (CRL/OCSP) or whether you trust the issuer."]
    if not issuer_pem.strip():
        notes.append("Self-signed: nothing independent vouches for it.")
    return out("CERTIFICATE VERIFIED" if ok else "CERTIFICATE FAILED VERIFICATION", "valid" if ok else "invalid", checks, notes)
