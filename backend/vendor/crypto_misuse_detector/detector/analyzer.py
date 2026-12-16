"""
AST-based analyzer for a single Python source file. Uses Python's `ast`
module — real parsing of real syntax — so it understands actual call
structure (which function is being called, with which keyword arguments,
what a name refers to lexically) rather than guessing from text patterns
the way a regex-based scanner would.

Each visit_* method implements one or more rules; rule metadata (title,
severity, remediation) lives in rule_defs.py to keep this file focused on
the AST logic itself.
"""

from __future__ import annotations

import ast

from .models import Finding
from .rule_defs import RULES, SECURITY_NAME_KEYWORDS, IV_NAME_KEYWORDS, KEY_NAME_KEYWORDS, WEAK_CIPHER_NAMES


def _name_matches(name: str, keywords) -> bool:
    lowered = name.lower()
    return any(kw in lowered for kw in keywords)


def _string_entropy_confidence(value: str) -> str:
    """A rough, explicitly-heuristic signal for how 'key-like' a literal
    looks, used only to set a finding's confidence level — never to
    suppress a finding outright (a hardcoded key named `api_key` is a
    problem regardless of how random-looking the value is)."""
    if len(value) < 6:
        return "low"
    distinct_ratio = len(set(value)) / len(value)
    has_mixed = any(c.isdigit() for c in value) and any(c.isalpha() for c in value)
    if len(value) >= 16 and distinct_ratio > 0.5 and has_mixed:
        return "high"
    if len(value) >= 10:
        return "medium"
    return "low"


class CryptoMisuseVisitor(ast.NodeVisitor):
    def __init__(self, source_lines: list, file_path: str):
        self.source_lines = source_lines
        self.file_path = file_path
        self.findings: list[Finding] = []

    def _snippet(self, node) -> str:
        try:
            return self.source_lines[node.lineno - 1].strip()
        except IndexError:
            return ""

    def _add(self, rule_id: str, node, **format_kwargs):
        rule = RULES[rule_id]
        self.findings.append(Finding(
            rule_id=rule_id,
            title=rule["title_tpl"].format(**format_kwargs),
            severity=rule["severity"],
            file_path=self.file_path,
            line=node.lineno,
            code_snippet=self._snippet(node),
            description=rule["description"].format(**format_kwargs),
            remediation=rule["remediation"],
            cwe=rule["cwe"],
            confidence=format_kwargs.get("confidence", "medium"),
        ))

    # ------------------------------------------------------------------
    # Calls: hashing, random, cipher construction, TLS verification, key generation
    # ------------------------------------------------------------------

    def visit_Call(self, node: ast.Call):
        func = node.func

        # hashlib.md5(...) / hashlib.sha1(...) — also bare md5()/sha1() if imported directly
        if isinstance(func, ast.Attribute) and func.attr in ("md5", "sha1"):
            self._add("weak-hash", node, algo=func.attr.upper())
        elif isinstance(func, ast.Name) and func.id in ("md5", "sha1"):
            self._add("weak-hash", node, algo=func.id.upper())

        # Weak cipher constructors: DES.new(...), ARC4.new(...), etc. (pycryptodome-style)
        if isinstance(func, ast.Attribute) and func.attr == "new":
            base = func.value
            if isinstance(base, ast.Name) and base.id in WEAK_CIPHER_NAMES:
                self._add("weak-cipher", node, algo=base.id)

        # cryptography library: algorithms.TripleDES(...)/ARC4(...)/Blowfish(...)
        if isinstance(func, ast.Attribute) and func.attr in WEAK_CIPHER_NAMES:
            if isinstance(func.value, ast.Name) and func.value.id == "algorithms":
                self._add("weak-cipher", node, algo=func.attr)

        # ECB mode: any MODE_ECB attribute reference anywhere in the call's
        # args/keywords (covers AES.new(key, AES.MODE_ECB) and similar).
        for arg in list(node.args) + [kw.value for kw in node.keywords]:
            if isinstance(arg, ast.Attribute) and arg.attr == "MODE_ECB":
                self._add("ecb-mode", node)
                break
            if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "ECB":
                self._add("ecb-mode", node)
                break

        # TLS verification disabled: requests.get/post/request(..., verify=False)
        for kw in node.keywords:
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                self._add("tls-verification-disabled", node)

        # Weak RSA/DSA key size: RSA.generate(1024) or generate_private_key(key_size=1024, ...)
        if isinstance(func, ast.Attribute) and func.attr == "generate":
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int):
                bits = node.args[0].value
                if bits < 2048:
                    self._add("weak-key-size", node, algo="RSA/DSA", bits=bits)
        if isinstance(func, ast.Attribute) and func.attr == "generate_private_key":
            for kw in node.keywords:
                if kw.arg == "key_size" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                    if kw.value.value < 2048:
                        self._add("weak-key-size", node, algo="RSA/DSA", bits=kw.value.value)

        self.generic_visit(node)

    # ------------------------------------------------------------------
    # Assignments: hardcoded keys/IVs, insecure randomness feeding a security-sounding name
    # ------------------------------------------------------------------

    def visit_Assign(self, node: ast.Assign):
        for target in node.targets:
            # ssl.SSLContext-style attribute assignments: ctx.check_hostname = False
            # or ctx.verify_mode = ssl.CERT_NONE
            if isinstance(target, ast.Attribute):
                if target.attr == "check_hostname" and self._is_constant(node.value, False):
                    self._add("tls-verification-disabled", node)
                elif target.attr == "verify_mode" and self._is_cert_none(node.value):
                    self._add("tls-verification-disabled", node)
                continue

            if not isinstance(target, ast.Name):
                continue
            var_name = target.id

            # Hardcoded key/secret literal
            if _name_matches(var_name, KEY_NAME_KEYWORDS):
                literal_value = self._literal_str_or_bytes(node.value)
                if literal_value is not None and literal_value != "":
                    confidence = _string_entropy_confidence(literal_value)
                    self._add("hardcoded-key", node, var=var_name, confidence=confidence)

            # Hardcoded IV/nonce literal
            if _name_matches(var_name, IV_NAME_KEYWORDS):
                literal_value = self._literal_str_or_bytes(node.value)
                if literal_value is not None and literal_value != "":
                    self._add("hardcoded-iv", node, var=var_name)

            # Insecure randomness feeding a security-sounding variable name
            if _name_matches(var_name, SECURITY_NAME_KEYWORDS) and self._is_insecure_random_call(node.value):
                self._add("insecure-random", node, var=var_name)

        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        # Same checks as visit_Assign, for annotated assignments (x: str = "...")
        if isinstance(node.target, ast.Name) and node.value is not None:
            var_name = node.target.id
            if _name_matches(var_name, KEY_NAME_KEYWORDS):
                literal_value = self._literal_str_or_bytes(node.value)
                if literal_value is not None and literal_value != "":
                    confidence = _string_entropy_confidence(literal_value)
                    self._add("hardcoded-key", node, var=var_name, confidence=confidence)
        self.generic_visit(node)

    @staticmethod
    def _is_constant(value_node, expected) -> bool:
        return isinstance(value_node, ast.Constant) and value_node.value == expected

    @staticmethod
    def _is_cert_none(value_node) -> bool:
        return isinstance(value_node, ast.Attribute) and value_node.attr == "CERT_NONE"

    @staticmethod
    def _literal_str_or_bytes(value_node) -> str | None:
        if isinstance(value_node, ast.Constant) and isinstance(value_node.value, (str, bytes)):
            v = value_node.value
            return v.decode(errors="replace") if isinstance(v, bytes) else v
        return None

    @staticmethod
    def _is_insecure_random_call(value_node) -> bool:
        if not isinstance(value_node, ast.Call):
            return False
        func = value_node.func
        insecure_funcs = {"random", "randint", "choice", "randrange", "uniform", "getrandbits", "sample"}
        if isinstance(func, ast.Attribute) and func.attr in insecure_funcs:
            # Heuristically require the module-ish prefix to look like the
            # `random` module, not e.g. `self.random(...)` on an unrelated class.
            if isinstance(func.value, ast.Name) and func.value.id == "random":
                return True
        if isinstance(func, ast.Name) and func.id in insecure_funcs:
            return True  # covers `from random import randint` style bare calls
        return False


def analyze_source(source: str, file_path: str = "<string>") -> list:
    tree = ast.parse(source, filename=file_path)
    visitor = CryptoMisuseVisitor(source.splitlines(), file_path)
    visitor.visit(tree)
    return visitor.findings


def analyze_file(path: str) -> list:
    with open(path, "r", encoding="utf-8") as f:
        source = f.read()
    return analyze_source(source, file_path=path)
