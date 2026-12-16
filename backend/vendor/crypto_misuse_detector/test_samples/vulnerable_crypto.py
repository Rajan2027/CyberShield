"""Deliberately vulnerable crypto usage — one issue per rule this tool checks for."""

import hashlib
import random
import ssl
import requests
from Crypto.Cipher import AES, DES, ARC4
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def hash_password(password):
    # VULNERABLE: weak-hash — MD5 is not a password hash
    return hashlib.md5(password.encode()).hexdigest()


def generate_session_token():
    # VULNERABLE: insecure-random — predictable PRNG for a security token
    secret_token = random.randint(100000, 999999)
    return secret_token


# VULNERABLE: hardcoded-key — a real-looking key committed to source
api_key = "sk_live_51Hc8xKJ3nM9pQr2TuVwXyZaBcDeFgHiJkLmNoPq"

# VULNERABLE: hardcoded-iv — the same IV reused for every encryption
encryption_iv = b"0123456789abcdef"


def encrypt_ecb(key, data):
    # VULNERABLE: ecb-mode — no semantic security, patterns leak through
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)


def encrypt_legacy(key, data):
    # VULNERABLE: weak-cipher — DES is broken (56-bit effective key)
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(data)


def encrypt_stream_legacy(key):
    # VULNERABLE: weak-cipher — RC4/ARC4 has known biases
    cipher = ARC4.new(key)
    return cipher


def encrypt_modern_but_weak(key, nonce, data):
    # VULNERABLE: weak-cipher via the `cryptography` library's algorithms module
    cipher = Cipher(algorithms.TripleDES(key), modes.CBC(nonce))
    return cipher


def fetch_insecurely(url):
    # VULNERABLE: tls-verification-disabled
    return requests.get(url, verify=False)


def make_insecure_ssl_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # VULNERABLE: tls-verification-disabled (attribute form)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def generate_weak_rsa_key():
    # VULNERABLE: weak-key-size — 1024-bit RSA is below modern security margins
    return RSA.generate(1024)
