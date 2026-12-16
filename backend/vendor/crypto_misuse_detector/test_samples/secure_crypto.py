"""The secure equivalent of vulnerable_crypto.py — every issue fixed, used to
confirm the detector doesn't false-positive on correct crypto usage."""

import hashlib
import os
import secrets
import ssl
import requests
import bcrypt
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def hash_password(password):
    # FIXED: use a dedicated slow KDF, not a general-purpose hash
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())


def generate_session_token():
    # FIXED: cryptographically secure randomness
    return secrets.token_hex(32)


def load_api_key():
    # FIXED: loaded from the environment, never hardcoded
    return os.environ["API_KEY"]


def encrypt_authenticated(key, data):
    # FIXED: a fresh random nonce per encryption, authenticated GCM mode
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return nonce, ciphertext, tag


def encrypt_modern(key, data):
    nonce = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
    return cipher


def fetch_securely(url):
    # FIXED: verification left enabled (the default — not even passed explicitly)
    return requests.get(url)


def make_secure_ssl_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # FIXED: verification stays on
    return ctx


def generate_strong_rsa_key():
    # FIXED: 4096-bit key, well above modern minimums
    return RSA.generate(4096)


def hash_for_cache_key(data):
    # Legitimate non-security use of MD5 (a cache key), included to confirm
    # it's still FLAGGED (the tool can't fully distinguish security from
    # non-security use of a weak hash) — see the generic analyzer test for
    # how this is handled: flagged at MEDIUM confidence with a note to
    # review the context, not silently ignored.
    return hashlib.md5(data).hexdigest()
