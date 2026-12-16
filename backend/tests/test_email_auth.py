from fastapi.testclient import TestClient

from backend import email_auth
from backend.main import app

GOOD = b"""Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=news.example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel1; h=from:to; bh=x; b=y
From: Alice <alice@example.com>
Return-Path: <bounce@news.example.com>
To: bob@example.net
Subject: hi

Hello
"""

BAD = b"""Authentication-Results: mx.example.net; spf=fail smtp.mailfrom=evil.test; dkim=none; dmarc=fail header.from=bank.example
DKIM-Signature: v=1; a=rsa-sha1; d=evil.test; s=k; bh=x; b=y
From: Bank <support@bank.example>
Reply-To: help@evil.test
Return-Path: <x@evil.test>
To: bob@example.net
Subject: urgent

Click
"""


def ids(r):
    return {f["id"] for f in r["findings"]}


def test_passing_message_is_authenticated():
    r = email_auth.analyze(GOOD)
    assert r["verdict"] == "authenticated" and r["results"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert r["from_domain"] == "example.com" and r["findings"] == []


def test_failing_and_misaligned_message_is_flagged():
    r = email_auth.analyze(BAD)
    assert r["verdict"] == "concerns"
    assert {"spf-fail", "dmarc-fail", "dkim-none", "dkim-sha1", "dkim-misaligned", "spf-misaligned", "reply-to-differs"} <= ids(r)
    assert next(f for f in r["findings"] if f["id"] == "spf-fail")["severity"] == "HIGH"


def test_missing_headers_say_so_instead_of_guessing():
    r = email_auth.analyze(b"From: a@example.com\nTo: b@example.net\nSubject: x\n\nbody\n")
    assert r["verdict"] == "unknown" and "no-auth-results" in ids(r)


def test_only_topmost_results_are_read():
    raw = b"Authentication-Results: mx.me.net; spf=fail\nAuthentication-Results: sender.test; spf=pass; dkim=pass; dmarc=pass\nFrom: a@example.com\n\nx\n"
    r = email_auth.analyze(raw)
    assert r["results"]["spf"] == "fail" and "multiple-auth-results" in ids(r)


def test_subdomain_alignment_is_accepted():
    assert email_auth._aligned("mail.example.com", "example.com") and not email_auth._aligned("example.com.evil.test", "example.com")


def test_api_includes_authentication_block():
    r = TestClient(app).post("/api/phishnet/analyze-text", json={"raw": BAD.decode()})
    assert r.status_code == 200 and r.json()["email_authentication"]["verdict"] == "concerns"
