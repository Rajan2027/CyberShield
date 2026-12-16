"""Static text (titles, descriptions, remediation, CWE ids) for each rule, kept
separate from the AST-walking logic in analyzer.py for readability."""

from .models import Severity

SECURITY_NAME_KEYWORDS = (
    "secret", "password", "passwd", "pwd", "credential",
    "api_key", "apikey", "private_key", "privatekey", "auth_key", "authkey",
    "session_key", "secret_key", "secretkey", "encryption_key", "signing_key",
    "access_token", "auth_token", "api_token", "secret_token", "session_token",
    "refresh_token", "bearer_token", "csrf_token",
)

IV_NAME_KEYWORDS = ("iv", "initialization_vector", "init_vector", "nonce")

# Deliberately NOT including bare "key" or bare "token": both are extremely
# common for non-crypto purposes in real code (dict/ORM/pagination/cache
# keys; lexer/parser tokens), and testing against realistic code samples
# confirmed this produces noisy false positives (e.g. `sort_key`,
# `cache_key`, `primary_key` all getting flagged as hardcoded crypto keys).
# The compound terms above capture the genuinely crypto-specific cases
# without the bare generic word.
KEY_NAME_KEYWORDS = SECURITY_NAME_KEYWORDS

WEAK_CIPHER_NAMES = {"DES", "DES3", "TripleDES", "3DES", "ARC4", "RC4", "Blowfish"}

RULES = {
    "weak-hash": dict(
        title_tpl="Weak hash algorithm ({algo}) in a possibly security-sensitive context",
        severity=Severity.MEDIUM,
        cwe="CWE-327",
        description=(
            "{algo} is cryptographically broken (collision attacks are practical) and must "
            "never be used for passwords, signatures, or any security-relevant integrity check. "
            "It's still fine for non-security uses (e.g. a cache key or a checksum for accidental "
            "corruption) — review the usage context; this rule can't fully distinguish the two cases."
        ),
        remediation=(
            "For password hashing, use a dedicated slow KDF (bcrypt, scrypt, or Argon2) — never a "
            "general-purpose hash, even a strong one like SHA-256, on its own. For integrity/signatures, "
            "use SHA-256 or better."
        ),
    ),
    "insecure-random": dict(
        title_tpl="Insecure randomness used for a security-sensitive value ({var})",
        severity=Severity.HIGH,
        cwe="CWE-330",
        description=(
            "The `random` module is a deterministic, seedable PRNG (Mersenne Twister) — not "
            "cryptographically secure. Its output is predictable to an attacker who can observe "
            "enough samples or guess the seed, which matters a great deal for anything named like "
            "a token, key, password, or nonce."
        ),
        remediation="Use the `secrets` module (`secrets.token_hex()`, `secrets.token_urlsafe()`, "
                    "`secrets.choice()`) or `os.urandom()` for anything security-sensitive.",
    ),
    "ecb-mode": dict(
        title_tpl="ECB cipher mode in use",
        severity=Severity.HIGH,
        cwe="CWE-327",
        description=(
            "ECB mode encrypts each block independently with no randomization, so identical "
            "plaintext blocks always produce identical ciphertext blocks — patterns in the "
            "plaintext (famously, images) remain visible in the ciphertext. It provides no "
            "semantic security."
        ),
        remediation="Use an authenticated mode such as AES-GCM, or at minimum CBC with a random, "
                    "unique IV per encryption, combined with a MAC.",
    ),
    "weak-cipher": dict(
        title_tpl="Weak/broken cipher algorithm in use ({algo})",
        severity=Severity.HIGH,
        cwe="CWE-327",
        description=(
            "{algo} is considered cryptographically broken or far too weak for modern use "
            "(small key/block size, or known practical attacks)."
        ),
        remediation="Use AES-256 (preferably in an authenticated mode like GCM) instead.",
    ),
    "hardcoded-key": dict(
        title_tpl="Hardcoded cryptographic key/secret ({var})",
        severity=Severity.CRITICAL,
        cwe="CWE-321",
        description=(
            "A literal value is assigned directly to a variable whose name suggests it holds a "
            "cryptographic key or secret. Anyone with read access to the source (or a decompiled "
            "binary, or a public repo) has the key — it provides no protection at all, and it can't "
            "be rotated without a code change and redeploy."
        ),
        remediation="Load secrets from environment variables, a secrets manager (AWS Secrets Manager, "
                    "HashiCorp Vault, etc.), or a config file that is excluded from version control "
                    "and has restricted file permissions — never commit a real key/secret to source.",
    ),
    "hardcoded-iv": dict(
        title_tpl="Hardcoded IV/nonce ({var})",
        severity=Severity.HIGH,
        cwe="CWE-329",
        description=(
            "A fixed IV/nonce is used for every encryption. For CBC mode, this makes identical "
            "plaintext prefixes produce identical ciphertext prefixes across different messages, "
            "leaking information. For CTR/GCM, REUSING a nonce with the same key is catastrophic — "
            "it can fully break confidentiality (and, for GCM, integrity too)."
        ),
        remediation="Generate a fresh, random IV/nonce for every single encryption operation "
                    "(os.urandom() for CBC; a counter or random value for CTR/GCM, never reused "
                    "with the same key) and store/transmit it alongside the ciphertext — an IV "
                    "doesn't need to be secret, only unpredictable and non-repeating.",
    ),
    "tls-verification-disabled": dict(
        title_tpl="TLS certificate verification disabled",
        severity=Severity.HIGH,
        cwe="CWE-295",
        description=(
            "Disabling certificate verification means the connection will accept ANY certificate, "
            "including one presented by an attacker performing a man-in-the-middle attack — the "
            "entire point of TLS (knowing who you're actually talking to) is defeated."
        ),
        remediation="Never disable certificate verification, including in development/testing — use "
                    "a properly-signed cert (e.g. via mkcert for local dev) or pin a specific CA "
                    "bundle instead.",
    ),
    "weak-key-size": dict(
        title_tpl="Undersized key for {algo} ({bits}-bit)",
        severity=Severity.HIGH,
        cwe="CWE-326",
        description=(
            "{bits}-bit {algo} keys fall well short of modern security margins and may be "
            "feasible to break with enough resources."
        ),
        remediation="Use at least 2048-bit (preferably 3072+ or 4096-bit) for RSA/DSA, or a 256-bit "
                    "curve (e.g. P-256/secp256r1 or better) for ECC.",
    ),
}
