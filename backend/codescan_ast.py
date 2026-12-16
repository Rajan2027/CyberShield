"""Parser-based cryptographic and secret checks for JavaScript, TypeScript and Java (tree-sitter).

Compared with the pattern rules this understands comments, strings, call arguments and the names around a call,
so `createHash("sha256")`, a commented-out `md5`, an RSA transformation, or `Math.random()` used for an animation do not
raise false alarms. If tree-sitter is not installed, or a file does not parse cleanly, analyze_ast returns None and the
caller falls back to the pattern rules.
"""
from __future__ import annotations

import re

from tree_sitter import Language, Parser

from backend import codescan_generic as cg

_RULES = {r.rule_id: r for r in cg.RULES}
_PARSERS: dict[str, Parser] = {}
_AWS = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_PEM = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
_SECRET_NAME = re.compile(r"password|passwd|pwd|secret|apikey|accesskey|privatekey|authkey|credential|token", re.I)
_PLACEHOLDER = ("example", "changeme", "change-me", "placeholder", "your_", "your-", "<", ">", "xxxx", "****", "dummy",
                "sample", "todo", "replace", "fixme", "undefined", "null")
_CONTEXT_WORDS = {"token", "secret", "password", "passwd", "pwd", "session", "nonce", "salt", "otp", "csrf", "key", "iv",
                  "auth", "credential", "pin", "reset", "verification", "uuid", "guid", "signature"}
_FUNCTIONS = {"function_declaration", "method_definition", "method_declaration", "function_expression", "arrow_function",
              "constructor_declaration", "lambda_expression"}
_CONFIDENCE = {"insecure-random-js": "medium", "insecure-random-java": "medium", "hardcoded-secret": "medium"}


def _parser(lang_key: str) -> Parser:
    if lang_key not in _PARSERS:
        if lang_key == "java":
            import tree_sitter_java as mod
            lang = Language(mod.language())
        elif lang_key in ("ts", "tsx"):
            import tree_sitter_typescript as mod
            lang = Language(mod.language_typescript() if lang_key == "ts" else mod.language_tsx())
        else:
            import tree_sitter_javascript as mod
            lang = Language(mod.language())
        _PARSERS[lang_key] = Parser(lang)
    return _PARSERS[lang_key]


def _language_of(path: str) -> str:
    low = path.lower()
    if low.endswith(".java"):
        return "java"
    if low.endswith(".tsx"):
        return "tsx"
    if low.endswith(".ts"):
        return "ts"
    return "js"


def _t(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _str(node) -> str | None:
    """Literal value of a plain string node, or None when it is not a plain string."""
    if node is None:
        return None
    if node.type in ("string", "string_literal"):
        raw = _t(node)
        if raw.startswith('"""') or len(raw) < 2:
            return None
        return raw[1:-1]
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.children):
            return None
        return _t(node)[1:-1]
    return None


def _args(node) -> list:
    a = node.child_by_field_name("arguments")
    return [c for c in a.children if c.is_named and c.type != "comment"] if a is not None else []


def _segments(name: str) -> set[str]:
    parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name)
    return {p.lower() for p in parts}


def _security_context(node) -> bool:
    """True when the nearest named declarations around `node` suggest a token, key, password, nonce or similar."""
    seen = 0
    cur = node.parent
    while cur is not None and seen < 4:
        name = None
        if cur.type in ("variable_declarator", "public_field_definition", "field_definition"):
            name = _t(cur.child_by_field_name("name"))
        elif cur.type == "assignment_expression":
            left = _t(cur.child_by_field_name("left"))
            name = re.split(r"[.\[\]]", left)[-1] or left
        elif cur.type == "pair":
            name = _t(cur.child_by_field_name("key"))
        elif cur.type in _FUNCTIONS:
            n = cur.child_by_field_name("name")
            name = _t(n) if n is not None else None
        if name:
            seen += 1
            if _segments(name) & _CONTEXT_WORDS:
                return True
            if cur.type in _FUNCTIONS and cur.type != "arrow_function":
                break
        cur = cur.parent
    return False


_HEADER_NAME = re.compile(r"^[A-Z][a-z0-9]*(-[A-Z][A-Za-z0-9]*)+$")
_CLASS_NAME = re.compile(r"^([a-z_][a-z0-9_]*\.)+[A-Z]\w*$")
_TEST_PATH = re.compile(r"(^|[\\/])(tests?|__tests__|spec|testing)[\\/]|(Test|Tests|IT)\.java$|\.(test|spec)\.[jt]sx?$", re.I)


def _looks_like_secret(value: str | None) -> bool:
    if not value or len(value) < 8 or re.search(r"\s", value):
        return False
    low = value.lower()
    if any(p in low for p in _PLACEHOLDER) or low.startswith(("http://", "https://", "/", "./", "${")):
        return False
    if _HEADER_NAME.match(value) or _CLASS_NAME.match(value):
        return False  # an HTTP header name or a Java class name, not a secret
    return len(set(value)) >= 5 and not _AWS.search(value)


class _Scan:
    def __init__(self, source: str, path: str):
        self.lines = source.splitlines()
        self.path = path
        self.java = path.lower().endswith(".java")
        self.out: dict[tuple[str, int], dict] = {}

    def add(self, rule_id: str, node_or_line) -> None:
        line = node_or_line if isinstance(node_or_line, int) else node_or_line.start_point[0] + 1
        if (rule_id, line) in self.out:
            return
        rule = _RULES[rule_id]
        raw = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        self.out[(rule_id, line)] = {
            "rule_id": rule_id, "title": rule.title, "severity": rule.severity, "file_path": self.path, "line": line,
            "code_snippet": cg._redact(raw, rule), "description": rule.description, "remediation": rule.remediation,
            "cwe": rule.cwe,
            "confidence": "low" if _TEST_PATH.search(self.path) else _CONFIDENCE.get(rule_id, "high")}

    # ---- shared rules
    def secret(self, name_node, value_node, report_node) -> None:
        if _SECRET_NAME.search(_t(name_node)) and _looks_like_secret(_str(value_node)):
            self.add("hardcoded-secret", report_node)

    def visit(self, node) -> None:
        t = node.type
        if t == "call_expression":
            self.js_call(node)
        elif t == "pair":
            self.js_pair(node)
        elif t == "assignment_expression":
            self.js_assignment(node)
        elif t in ("variable_declarator",):
            self.secret(node.child_by_field_name("name"), node.child_by_field_name("value"), node)
        elif t in ("public_field_definition", "field_definition"):
            self.secret(node.child_by_field_name("name"), node.child_by_field_name("value"), node)
        elif t == "method_invocation":
            self.java_call(node)
        elif t == "object_creation_expression":
            self.java_new(node)
        elif t == "method_declaration":
            self.java_trust_manager(node)
        elif t == "lambda_expression" and self.java:
            body = node.child_by_field_name("body")
            params = node.child_by_field_name("parameters")
            if (body is not None and body.type == "true" and params is not None and len([c for c in params.children if c.is_named]) == 2
                    and "HostnameVerifier" in "\n".join(self.lines)):
                self.add("tls-verification-disabled", node)
        elif t == "identifier" and _t(node) in ("NoopHostnameVerifier", "ALLOW_ALL_HOSTNAME_VERIFIER"):
            if not self._inside(node, "import_declaration"):
                self.add("tls-verification-disabled", node)

    @staticmethod
    def _inside(node, kind: str) -> bool:
        cur = node.parent
        while cur is not None:
            if cur.type == kind:
                return True
            cur = cur.parent
        return False

    # ---- JavaScript / TypeScript
    def js_call(self, node) -> None:
        fn = node.child_by_field_name("function")
        fn_text = _t(fn)
        name = fn_text.rsplit(".", 1)[-1]
        args = _args(node)
        first = (_str(args[0]) or "").lower() if args else ""
        if name == "createHash" and first in ("md5", "sha1", "sha-1", "md4"):
            self.add("weak-hash", node)
        elif fn_text.endswith("subtle.digest") and first.replace("-", "") == "sha1":
            self.add("weak-hash", node)
        elif name in ("createCipheriv", "createDecipheriv", "createCipher", "createDecipher") and first:
            if "ecb" in first:
                self.add("ecb-mode", node)
            if first.startswith(("des", "rc4", "rc2", "bf", "blowfish")):
                self.add("weak-cipher", node)
            if name.endswith("iv") and len(args) >= 3:
                iv = args[2]
                value = _str(iv)
                if (value and len(value) >= 8) or (iv.type == "call_expression" and _t(iv).startswith(("Buffer.alloc(", "Buffer.from(\"", "Buffer.from('"))):
                    self.add("static-iv", node)
        elif fn_text == "Math.random" and _security_context(node):
            self.add("insecure-random-js", node)

    def js_pair(self, node) -> None:
        key = _t(node.child_by_field_name("key")).strip("\"'`")
        value = node.child_by_field_name("value")
        if key == "rejectUnauthorized" and value is not None and value.type == "false":
            self.add("tls-verification-disabled", node)
        elif key == "modulusLength" and value is not None and value.type == "number":
            try:
                if int(_t(value)) < 2048:
                    self.add("small-rsa-key", node)
            except ValueError:
                pass
        else:
            self.secret(node.child_by_field_name("key"), value, node)

    def js_assignment(self, node) -> None:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        left_text = _t(left)
        if left_text.endswith("NODE_TLS_REJECT_UNAUTHORIZED") or "NODE_TLS_REJECT_UNAUTHORIZED" in left_text:
            if (_str(right) == "0") or (right is not None and right.type == "number" and _t(right) == "0"):
                self.add("tls-verification-disabled", node)
            return
        self.secret(left.child_by_field_name("property") if left is not None and left.type == "member_expression" else left, right, node)

    # ---- Java
    def java_call(self, node) -> None:
        name = _t(node.child_by_field_name("name"))
        obj = _t(node.child_by_field_name("object"))
        args = _args(node)
        first = _str(args[0]) if args else None
        if name == "getInstance" and obj.endswith("MessageDigest") and first and first.upper().replace("-", "") in ("MD5", "MD2", "SHA1"):
            self.add("weak-hash", node)
        elif name == "getInstance" and obj.endswith("Cipher") and first:
            self.java_transformation(node, first)
        elif obj.endswith("DigestUtils") and name.lower().startswith(("md5", "md2", "sha1", "shahex", "sha(")) or (obj.endswith("DigestUtils") and name in ("sha", "shaHex")):
            self.add("weak-hash", node)
        elif name == "initialize" and args and args[0].type == "decimal_integer_literal" and "KeyPairGenerator" in "\n".join(self.lines):
            if int(_t(args[0]).replace("_", "")) < 2048:
                self.add("small-rsa-key", node)
        elif name in ("setDefaultHostnameVerifier", "setHostnameVerifier") and args:
            a = args[0]
            if a.type == "lambda_expression":
                body = a.child_by_field_name("body")
                if body is not None and body.type == "true":
                    self.add("tls-verification-disabled", node)
        elif obj == "Math" and name == "random" and _security_context(node):
            self.add("insecure-random-java", node)

    def java_transformation(self, node, transformation: str) -> None:
        parts = transformation.split("/")
        alg = parts[0].upper()
        mode = parts[1].upper() if len(parts) > 1 else None
        if alg == "RSA":
            if len(parts) == 1 or (len(parts) > 2 and parts[2].upper() == "PKCS1PADDING"):
                self.add("rsa-pkcs1", node)
            return
        if alg in ("DES", "DESEDE", "RC4", "ARCFOUR", "BLOWFISH", "RC2"):
            self.add("weak-cipher", node)
        if mode == "ECB" or (mode is None and alg in ("AES", "DES", "DESEDE", "BLOWFISH")):
            self.add("ecb-mode", node)

    def java_new(self, node) -> None:
        type_name = _t(node.child_by_field_name("type"))
        args = _args(node)
        if type_name in ("Random", "java.util.Random") and not args and _security_context(node):
            self.add("insecure-random-java", node)
        elif type_name.endswith("IvParameterSpec") and args:
            a = args[0]
            if a.type == "array_creation_expression" or (a.type == "method_invocation" and _str(a.child_by_field_name("object")) is not None):
                self.add("static-iv", node)

    def java_trust_manager(self, node) -> None:
        if _t(node.child_by_field_name("name")) in ("checkServerTrusted", "checkClientTrusted"):
            body = node.child_by_field_name("body")
            if body is not None and not [c for c in body.children if c.is_named and c.type not in ("comment", "line_comment", "block_comment")]:
                self.add("tls-verification-disabled", node)


def analyze_ast(source: str, file_path: str) -> list[dict] | None:
    """Findings from the parser, or None when this file should fall back to the pattern rules."""
    if len(source) > 1_000_000:
        return None
    tree = _parser(_language_of(file_path)).parse(source.encode("utf-8", "replace"))
    if tree.root_node.has_error:
        return None
    scan = _Scan(source, file_path)
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        scan.visit(node)
        stack.extend(reversed(node.children))
    for number, line in enumerate(scan.lines, 1):  # leaks count even inside comments
        if _AWS.search(line):
            scan.add("aws-access-key", number)
        if _PEM.search(line):
            scan.add("hardcoded-private-key", number)
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    return sorted(scan.out.values(), key=lambda f: (order.get(f["severity"], 9), f["file_path"], f["line"]))
