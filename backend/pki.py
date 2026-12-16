"""Public-key toolkit, digital signatures and file integrity, built on the `cryptography` package.

Everything here is educational and local. Operations that handle a private key (generate, decrypt, sign) are
refused when the server runs in production mode, because a private key must not travel to a shared server.
Private keys are never echoed back and never logged.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa


class PkiError(ValueError):
    """A problem the person can fix; the message is safe to show."""


KEY_TYPES = {"rsa-2048": 2048, "rsa-3072": 3072, "rsa-4096": 4096, "ec-p256": None, "ed25519": None}
HASHES = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "sha384": "sha384", "sha512": "sha512",
          "sha3-256": "sha3_256", "blake2b": "blake2b"}
WEAK_HASHES = {"md5", "sha1"}
_PEM_LIMIT = 20_000
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)
_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _passphrase(value: str | None) -> bytes | None:
    return value.encode() if value else None


def fingerprint(public_key) -> str:
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def key_summary(public_key) -> dict:
    if isinstance(public_key, rsa.RSAPublicKey):
        kind, bits = "RSA", public_key.key_size
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        kind, bits = f"EC ({public_key.curve.name})", public_key.curve.key_size
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        kind, bits = "Ed25519", 256
    else:
        raise PkiError("Unsupported key type. Use RSA, EC (P-256) or Ed25519 keys.")
    notes = []
    if kind == "RSA" and bits < 2048:
        notes.append("RSA keys under 2048 bits are considered weak.")
    return {"type": kind, "bits": bits, "fingerprint_sha256": fingerprint(public_key), "notes": notes}


def generate_keypair(algorithm: str, passphrase: str | None = None) -> dict:
    if algorithm not in KEY_TYPES:
        raise PkiError("Choose one of: " + ", ".join(KEY_TYPES))
    if algorithm.startswith("rsa"):
        private = rsa.generate_private_key(public_exponent=65537, key_size=KEY_TYPES[algorithm])
    elif algorithm == "ec-p256":
        private = ec.generate_private_key(ec.SECP256R1())
    else:
        private = ed25519.Ed25519PrivateKey.generate()
    enc = (serialization.BestAvailableEncryption(passphrase.encode()) if passphrase else serialization.NoEncryption())
    private_pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc).decode()
    public = private.public_key()
    public_pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return {"algorithm": algorithm, "public_key_pem": public_pem, "private_key_pem": private_pem,
            "private_key_encrypted": bool(passphrase), **key_summary(public),
            "warning": "The private key is shown only now. Store it safely and never share it."}


def load_public(pem: str):
    if not isinstance(pem, str) or not pem.strip() or len(pem) > _PEM_LIMIT:
        raise PkiError("Paste a public key in PEM format (-----BEGIN PUBLIC KEY-----).")
    if "PRIVATE KEY" in pem:
        raise PkiError("That is a private key. Paste the public key instead.")
    try:
        key = serialization.load_pem_public_key(pem.encode())
    except (ValueError, TypeError) as exc:
        raise PkiError("Could not read the public key. It must be a PEM block starting with BEGIN PUBLIC KEY.") from exc
    key_summary(key)  # rejects unsupported types
    return key


def load_private(pem: str, passphrase: str | None = None):
    if not isinstance(pem, str) or not pem.strip() or len(pem) > _PEM_LIMIT:
        raise PkiError("Paste a private key in PEM format (-----BEGIN PRIVATE KEY-----).")
    try:
        key = serialization.load_pem_private_key(pem.encode(), password=_passphrase(passphrase))
    except TypeError as exc:
        raise PkiError("This private key is encrypted. Enter its passphrase.") from exc
    except ValueError as exc:
        raise PkiError("Could not read the private key. Check the PEM text and the passphrase.") from exc
    key_summary(key.public_key())
    return key


def inspect_key(pem: str, passphrase: str | None = None) -> dict:
    if "PRIVATE KEY" in (pem or ""):
        key = load_private(pem, passphrase)
        return {"kind": "private", **key_summary(key.public_key())}
    return {"kind": "public", **key_summary(load_public(pem))}


def rsa_encrypt(public_pem: str, message: str) -> dict:
    key = load_public(public_pem)
    if not isinstance(key, rsa.RSAPublicKey):
        raise PkiError("Encryption in this toolkit uses RSA keys. EC and Ed25519 keys are for signatures.")
    data = message.encode("utf-8")
    limit = key.key_size // 8 - 2 * hashes.SHA256.digest_size - 2
    if not data or len(data) > limit:
        raise PkiError(f"Message must be 1 to {limit} bytes for this key. RSA encrypts short secrets, not documents.")
    return {"ciphertext_b64": base64.b64encode(key.encrypt(data, _OAEP)).decode(), "scheme": "RSA-OAEP (SHA-256)"}


def rsa_decrypt(private_pem: str, ciphertext_b64: str, passphrase: str | None = None) -> dict:
    key = load_private(private_pem, passphrase)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise PkiError("Decryption needs an RSA private key.")
    try:
        raw = base64.b64decode(ciphertext_b64, validate=True)
        plain = key.decrypt(raw, _OAEP)
    except (binascii.Error, ValueError) as exc:
        raise PkiError("Decryption failed. The ciphertext or the key is wrong.") from exc
    return {"plaintext": plain.decode("utf-8", "replace")}


def sign(private_pem: str, data: bytes, passphrase: str | None = None) -> dict:
    key = load_private(private_pem, passphrase)
    if isinstance(key, rsa.RSAPrivateKey):
        sig, scheme = key.sign(data, _PSS, hashes.SHA256()), "RSA-PSS (SHA-256)"
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        sig, scheme = key.sign(data, ec.ECDSA(hashes.SHA256())), "ECDSA (SHA-256)"
    else:
        sig, scheme = key.sign(data), "Ed25519"
    pub = key.public_key()
    return {"signature_b64": base64.b64encode(sig).decode(), "scheme": scheme,
            "document_sha256": hashlib.sha256(data).hexdigest(), "signer_fingerprint_sha256": fingerprint(pub),
            "document_bytes": len(data)}


def verify(public_pem: str, data: bytes, signature_b64: str) -> dict:
    key = load_public(public_pem)
    try:
        sig = base64.b64decode((signature_b64 or "").strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PkiError("The signature must be base64 text.") from exc
    result = {"document_sha256": hashlib.sha256(data).hexdigest(), "signer_fingerprint_sha256": fingerprint(key),
              "document_bytes": len(data)}
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, data, _PSS, hashes.SHA256())
            result["scheme"] = "RSA-PSS (SHA-256)"
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
            result["scheme"] = "ECDSA (SHA-256)"
        else:
            key.verify(sig, data)
            result["scheme"] = "Ed25519"
    except InvalidSignature:
        return {**result, "valid": False, "reason": "The signature does not match this document and key. "
                "Either the document changed, the signature is wrong, or a different key signed it."}
    return {**result, "valid": True, "reason": "The signature is valid for this exact document and this key. "
            "It does not prove who owns the key; compare the fingerprint with one you trust."}


def hash_bytes(data: bytes, expected: str | None = None) -> dict:
    digests, notes = {}, []
    for label, name in HASHES.items():
        digests[label] = hashlib.new(name, data).hexdigest()
    result = {"bytes": len(data), "digests": digests,
              "notes": ["MD5 and SHA-1 are broken for collision resistance. Use SHA-256 or stronger to verify files."]}
    if expected is not None and expected.strip():
        want = expected.strip().lower().replace(" ", "").removeprefix("sha256:")
        hits = [label for label, value in digests.items() if hmac.compare_digest(value, want)]
        result["expected"] = want
        result["match"] = bool(hits)
        result["matched_algorithms"] = hits
        result["strong_match"] = any(h not in WEAK_HASHES for h in hits)
        if hits and not result["strong_match"]:
            notes.append("Only a weak hash matched; this does not rule out a deliberately crafted file.")
        if not hits:
            result["reason"] = "No algorithm produced this value. The file differs, or the expected value is for another file."
        result["notes"] += notes
    return result


def parse_certificate(pem: str) -> dict:
    """Describe an X.509 certificate (public data only). Does not contact anyone or check revocation."""
    from datetime import datetime, timezone

    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID

    if not isinstance(pem, str) or "BEGIN CERTIFICATE" not in pem or len(pem) > _PEM_LIMIT:
        raise PkiError("Paste a certificate in PEM format (-----BEGIN CERTIFICATE-----).")
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except ValueError as exc:
        raise PkiError("Could not read the certificate. Paste one complete PEM block.") from exc
    now = datetime.now(timezone.utc)
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    findings: list[str] = []
    if now < start:
        findings.append("Not valid yet.")
    if now > end:
        findings.append("Expired.")
    elif (end - now).days < 30:
        findings.append(f"Expires in {(end - now).days} days.")
    try:
        public = cert.public_key()
        key = key_summary(public)
        if key["notes"]:
            findings.extend(key["notes"])
    except PkiError:
        key = {"type": "unsupported", "bits": None, "fingerprint_sha256": None, "notes": []}
    sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "none"
    if sig_hash in {"md5", "sha1"}:
        findings.append(f"Signed with {sig_hash.upper()}, which is no longer trusted.")
    self_signed = cert.issuer == cert.subject
    if self_signed:
        findings.append("Self-signed: browsers and clients will not trust it unless you add it manually.")
    names, ca, key_usage = [], None, None
    try:
        names = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        findings.append("No subject alternative names; modern browsers ignore the common name alone.")
    try:
        ca = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca
    except x509.ExtensionNotFound:
        pass
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        key_usage = [n for n in ("digital_signature", "key_encipherment", "key_cert_sign", "crl_sign") if getattr(ku, n)]
    except x509.ExtensionNotFound:
        pass
    return {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(), "self_signed": self_signed,
            "serial_number": format(cert.serial_number, "x"), "not_before": start.isoformat(), "not_after": end.isoformat(),
            "days_left": (end - now).days, "dns_names": names, "is_ca": ca, "key_usage": key_usage,
            "signature_hash": sig_hash, "public_key": key,
            "certificate_sha256": cert.fingerprint(hashes.SHA256()).hex(), "findings": findings,
            "note": "Only the certificate itself was read. Chain trust and revocation were not checked."}
