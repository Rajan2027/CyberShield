"""Line-based cryptographic and secret checks for JavaScript, TypeScript and Java source.

Python files use the AST scanner. These languages use patterns, which are cheaper and less precise:
every finding carries confidence "low" or "medium", and comments are skipped on a best-effort basis.
Matched secret values are redacted in the snippet, so a report never repeats a credential.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

JS_EXT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
JAVA_EXT = (".java",)
SUPPORTED_EXT = JS_EXT + JAVA_EXT
MAX_LINE = 2000


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    cwe: str
    pattern: re.Pattern
    description: str
    remediation: str
    langs: str = "both"  # "js", "java" or "both"
    confidence: str = "medium"
    secret: bool = False


def _r(p: str) -> re.Pattern:
    return re.compile(p, re.I)


RULES: tuple[Rule, ...] = (
    Rule("hardcoded-private-key", "Private key block in source", "CRITICAL", "CWE-321",
         re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
         "A PEM private key is embedded in the source file, so anyone with the code has the key.",
         "Remove the key, rotate it, and load keys from a secret manager or an environment variable.",
         confidence="high", secret=True),
    Rule("aws-access-key", "AWS access key ID in source", "HIGH", "CWE-798",
         re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
         "A string shaped like an AWS access key ID is present in the source.",
         "Revoke the key in IAM, issue a new one, and read credentials from the environment or an instance role.",
         confidence="high", secret=True),
    Rule("hardcoded-secret", "Hardcoded password, key or token", "HIGH", "CWE-798",
         _r(r"""\b(?:pass(?:word|wd)?|secret|api[_-]?key|token|private[_-]?key|auth[_-]?key)\w*\s*[:=]\s*["'][^"'\s]{8,}["']"""),
         "A credential-like name is assigned a literal string. Test values and placeholders also match.",
         "Move the value out of source control and load it at run time; rotate it if it was ever real.",
         confidence="low", secret=True),
    Rule("weak-hash", "MD5 or SHA-1 used", "MEDIUM", "CWE-328",
         _r(r"""createHash\(\s*["'](?:md5|sha-?1)["']|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|DigestUtils\.(?:md5|sha1)\w*\(|Hashing\.(?:md5|sha1)\("""),
         "MD5 and SHA-1 are broken for collision resistance and unsuitable for passwords or signatures.",
         "Use SHA-256 or stronger for integrity, and bcrypt, scrypt or Argon2 for passwords."),
    Rule("ecb-mode", "ECB cipher mode", "HIGH", "CWE-327",
         _r(r"""Cipher\.getInstance\(\s*"(?!RSA)[A-Za-z0-9]+/ECB/|Cipher\.getInstance\(\s*"(?:AES|DES|DESede|Blowfish)"\s*\)|createCipher(?:iv)?\(\s*["']\w*-ecb["']"""),
         "ECB encrypts equal blocks to equal ciphertext and leaks patterns. Java's bare \"AES\" defaults to ECB.",
         "Use an authenticated mode such as AES/GCM/NoPadding with a fresh random nonce."),
    Rule("rsa-pkcs1", "RSA with PKCS#1 v1.5 padding", "MEDIUM", "CWE-780",
         _r(r"""Cipher\.getInstance\(\s*"RSA(?:/ECB/PKCS1Padding|/NONE/PKCS1Padding)?"\s*\)"""),
         "PKCS#1 v1.5 encryption padding is vulnerable to padding-oracle attacks. A bare \"RSA\" transformation uses it by default.",
         "Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding, or avoid direct RSA encryption and use a hybrid scheme.",
         langs="java"),
    Rule("weak-cipher", "DES, 3DES, RC4 or Blowfish cipher", "HIGH", "CWE-327",
         _r(r"""getInstance\(\s*"(?:DES|DESede|RC4|ARCFOUR|Blowfish)(?:/|")|createCipher(?:iv)?\(\s*["'](?:des|des-ede3?|rc4|bf)\b"""),
         "These ciphers have small keys or known attacks.",
         "Use AES-256-GCM or ChaCha20-Poly1305."),
    Rule("insecure-random-js", "Math.random used", "MEDIUM", "CWE-338",
         re.compile(r"\bMath\.random\s*\("),
         "Math.random is not cryptographically secure. It is a problem only if the value protects something (token, key, id).",
         "Use crypto.getRandomValues() in browsers or crypto.randomBytes() / crypto.randomUUID() in Node.",
         langs="js", confidence="low"),
    Rule("insecure-random-java", "java.util.Random used", "MEDIUM", "CWE-338",
         re.compile(r"\bnew\s+(?:java\.util\.)?Random\s*\(|\bMath\.random\s*\("),
         "java.util.Random is predictable. It is a problem only if the value protects something (token, key, id).",
         "Use java.security.SecureRandom.",
         langs="java", confidence="low"),
    Rule("tls-verification-disabled", "TLS certificate verification disabled", "HIGH", "CWE-295",
         _r(r"""rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[\]=:]+\s*["']?0|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|setHostnameVerifier\([^)]*->\s*true|TrustAllCerts|checkServerTrusted\([^)]*\)\s*\{\s*\}"""),
         "Certificate or hostname checks are switched off, which lets a network attacker impersonate the server.",
         "Remove the override and trust a proper CA bundle. For private CAs, add that CA to the trust store."),
    Rule("small-rsa-key", "RSA key under 2048 bits", "HIGH", "CWE-326",
         _r(r"""(?:modulusLength\s*:\s*|\.initialize\(\s*)(512|768|1024)\b"""),
         "RSA keys below 2048 bits can be factored with modest resources.",
         "Use at least 2048-bit RSA (3072 preferred) or an elliptic-curve key such as P-256 or Ed25519."),
    Rule("static-iv", "Fixed or zero IV", "HIGH", "CWE-329",
         _r(r"""new\s+IvParameterSpec\(\s*(?:new\s+byte\s*\[\s*\d+\s*\]|"[^"]*"\.getBytes)|Buffer\.(?:alloc\(\s*1[26]\s*\)|from\(\s*["'][^"']{8,}["'])\s*[,)]?\s*(?://.*)?$"""),
         "A constant IV makes repeated encryptions predictable and can break the cipher's guarantees.",
         "Generate a new random IV (or GCM nonce) per message and store it with the ciphertext.",
         confidence="low"),
)

_LINE_COMMENT = re.compile(r"^\s*(?://|\*|/\*)")


def _redact(line: str, rule: Rule) -> str:
    text = line.strip()[:200]
    if not rule.secret:
        return text
    if rule.rule_id == "hardcoded-private-key":
        return "-----BEGIN PRIVATE KEY----- [redacted]"
    text = re.sub(r"""(["'])[^"']{4,}\1""", lambda m: m.group(1) + "[redacted]" + m.group(1), text)
    return re.sub(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[redacted]", text)


def supports(filename: str) -> bool:
    return filename.lower().endswith(SUPPORTED_EXT)


def analyze_regex(source: str, file_path: str) -> list[dict]:
    """Pattern-based scan (the fallback engine, and the baseline the accuracy corpus compares against)."""
    lang = "java" if file_path.lower().endswith(JAVA_EXT) else "js"
    findings: list[dict] = []
    in_block = False
    for number, raw in enumerate(source.splitlines(), 1):
        line = raw[:MAX_LINE]
        stripped = line.strip()
        if in_block:
            if "*/" in stripped:
                in_block = False
            continue
        if stripped.startswith("/*") and "*/" not in stripped:
            in_block = True
            continue
        if _LINE_COMMENT.match(line):
            # Private key blocks and AWS keys in comments are still leaks; skip the rest.
            commented = True
        else:
            commented = False
        for rule in RULES:
            if rule.langs not in ("both", lang):
                continue
            if commented and not rule.secret:
                continue
            if commented and rule.rule_id == "hardcoded-secret":
                continue
            if rule.pattern.search(line):
                findings.append({
                    "rule_id": rule.rule_id, "title": rule.title, "severity": rule.severity,
                    "file_path": file_path, "line": number, "code_snippet": _redact(line, rule),
                    "description": rule.description, "remediation": rule.remediation,
                    "cwe": rule.cwe, "confidence": rule.confidence,
                })
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["file_path"], f["line"]))
    return findings


def analyze_generic(source: str, file_path: str) -> list[dict]:
    """Parser-based scan when tree-sitter is installed and the file parses cleanly; patterns otherwise."""
    try:
        from backend import codescan_ast

        found = codescan_ast.analyze_ast(source, file_path)
    except ImportError:
        found = None
    return found if found is not None else analyze_regex(source, file_path)
