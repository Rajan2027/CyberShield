"""Challenge 10: JWT 'alg: none' verification bypass.

THE BUG: after logging in as a normal user, the server gives you a JWT. The verification
code on /admin reads the `alg` field out of the token's own header and, if it says
"none", skips checking the signature entirely - trusting the token to say whether it
should be trusted. Since the header is just base64, you can rewrite it, set `alg` to
"none", change `role` to "admin" in the payload, drop the signature, and the server will
accept it. This was a real-world vulnerability class in several JWT libraries' default
configurations (CVE-2015-9235 and similar) and remains a common finding today.

THE FIX: use a well-maintained JWT library and pin the accepted algorithm explicitly on
the server side (e.g. PyJWT's `jwt.decode(token, key, algorithms=["HS256"])`), never read
the algorithm from the token itself to decide how to verify it.

We've deliberately hand-rolled minimal JWT encode/verify here instead of (mis)using a real
library, so the bug is the app's own logic, not a library default.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

from flask import Blueprint, make_response, redirect, render_template, request, url_for

from app.db import FLAGS

bp = Blueprint("weak_jwt", __name__, url_prefix="/challenges/jwt")

SECRET = "vulnlab-signing-key"  # a real secret should be long, random, and kept server-side only
COOKIE = "vulnlab_jwt"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def issue_token(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64(json.dumps(header).encode())
    p = _b64(json.dumps(payload).encode())
    sig = hmac.new(SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64(sig)}"


def verify_token(token: str) -> dict | None:
    try:
        h, p, s = token.split(".")
        header = json.loads(_b64d(h))
        payload = json.loads(_b64d(p))
    except Exception:  # noqa: BLE001
        return None

    # --- VULNERABLE: trusts the "alg" claimed inside the token itself -----------------
    if header.get("alg") == "none":
        return payload  # signature not checked at all!
    expected = hmac.new(SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    if hmac.compare_digest(_b64(expected), s):
        return payload
    return None
    # --- end vulnerable block -----------------------------------------------------------

    # the fix: only ever accept one fixed algorithm, decided by the server, e.g.:
    # expected = hmac.new(SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    # return payload if hmac.compare_digest(_b64(expected), s) else None


@bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username == "guest" and password == "guest":
            token = issue_token({"user": "guest", "role": "user"})
            resp = make_response(redirect(url_for("weak_jwt.admin")))
            resp.set_cookie(COOKIE, token)
            return resp
        error = "Try guest / guest - this login isn't the point of the challenge."
    return render_template("challenge_login.html", title="Weak JWT - Forge Admin Token",
                           error=error, flag=None,
                           hint="Log in as guest/guest to get a JWT cookie, then visit the "
                                "admin page. The admin page trusts whatever algorithm the "
                                "token's own header claims.")


@bp.route("/admin")
def admin():
    token = request.cookies.get(COOKIE, "")
    payload = verify_token(token) if token else None
    is_admin = bool(payload and payload.get("role") == "admin")
    flag = FLAGS["weak_jwt"] if is_admin else None
    return render_template("weak_jwt_admin.html", payload=payload, is_admin=is_admin, flag=flag,
                           hint="Decode the JWT cookie (it's just base64 - jwt.io works, or "
                                "base64 by hand). Change the header's alg to 'none', change "
                                "the payload's role to 'admin', and resubmit as "
                                "'<header_b64>.<payload_b64>.' (empty signature, trailing dot).")
