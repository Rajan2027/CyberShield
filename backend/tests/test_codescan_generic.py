import io
import zipfile

from fastapi.testclient import TestClient

from backend import codescan_generic as cg
from backend.main import app

client = TestClient(app)

JS = '''const crypto = require("crypto");
const h = crypto.createHash("md5").update(x).digest("hex");
const token = Math.random().toString(36);
const agent = new https.Agent({ rejectUnauthorized: false });
const awsKey = "AKIAABCDEFGHIJKLMNOP";
const password = "hunter2hunter2";
crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
// const old = crypto.createHash("sha1");
'''

JAVA = '''import java.security.*;
class A {
  void f() throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA-1");
    Cipher c = Cipher.getInstance("AES");
    Cipher d = Cipher.getInstance("DES/CBC/PKCS5Padding");
    Random tokenRng = new Random();
    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(1024);
    String apiKey = "sk_live_abcdefgh12345";
  }
}
'''


def ids(findings):
    return {f["rule_id"] for f in findings}


def test_js_rules_fire_and_comments_are_skipped():
    found = cg.analyze_generic(JS, "a.js")
    assert {"weak-hash", "insecure-random-js", "tls-verification-disabled", "aws-access-key",
            "hardcoded-secret", "small-rsa-key"} <= ids(found)
    assert not any(f["line"] == 8 for f in found)  # commented-out sha1


def test_java_rules_fire():
    found = cg.analyze_generic(JAVA, "A.java")
    assert {"weak-hash", "ecb-mode", "weak-cipher", "insecure-random-java", "small-rsa-key",
            "hardcoded-secret"} <= ids(found)
    assert "insecure-random-js" not in ids(found)


def test_secrets_are_redacted_in_snippets():
    found = cg.analyze_generic(JS + '-----BEGIN RSA PRIVATE KEY-----\n', "a.js")
    text = " ".join(f["code_snippet"] for f in found)
    assert "AKIAABCDEFGHIJKLMNOP" not in text and "hunter2hunter2" not in text
    assert any(f["rule_id"] == "hardcoded-private-key" for f in found)


def test_safe_code_is_clean():
    safe = 'const id = crypto.randomUUID();\nconst h = crypto.createHash("sha256");\nconst msg = "password reset";\n'
    assert cg.analyze_generic(safe, "ok.js") == []
    assert cg.analyze_generic('Cipher.getInstance("AES/GCM/NoPadding");\nnew SecureRandom();\n', "Ok.java") == []


def test_dispatch_by_extension_on_api():
    r = client.post("/api/crypto-scan", json={"source": JS, "filename": "a.js"})
    assert r.status_code == 200 and r.json()["finding_count"] >= 6
    r = client.post("/api/crypto-scan", json={"source": "import hashlib\nhashlib.md5(b'x')\n", "filename": "a.py"})
    assert r.status_code == 200 and r.json()["finding_count"] >= 1


def test_files_and_archive_accept_js_and_java():
    r = client.post("/api/crypto-scan/files", files=[("files", ("a.js", JS.encode())), ("files", ("A.java", JAVA.encode())),
                                                    ("files", ("n.txt", b"x"))])
    body = r.json()
    assert r.status_code == 200 and body["file_count"] == 2 and any("skipped" in e for e in body["errors"])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("src/a.js", JS)
        z.writestr("src/A.java", JAVA)
        z.writestr("readme.md", "x")
    r = client.post("/api/crypto-scan/archive", files={"file": ("p.zip", buf.getvalue())})
    assert r.status_code == 200 and r.json()["files_scanned"] == 2
