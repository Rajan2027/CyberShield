"""Challenge 6: Server-Side Request Forgery (SSRF) in a "URL preview" feature.

THE BUG: the server fetches whatever URL the user supplies and shows the response back to
them, with no check on the target. This lets an attacker make the *server* issue requests
- including to internal-only services the attacker couldn't otherwise reach, such as
cloud metadata endpoints (169.254.169.254) or services bound to localhost.

Here we simulate an "internal admin service" at /internal/secret (only meant to be called
server-to-server) and your job is to reach it through the preview feature instead of
visiting it directly.

THE FIX: maintain an allow-list of permitted schemes/hosts, resolve and check the IP
before connecting (and again after any redirect) to block private/link-local ranges, and
never let a user-facing feature make requests on the server's behalf to an arbitrary host.
"""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request

from app.db import FLAGS

bp = Blueprint("ssrf", __name__, url_prefix="/challenges/ssrf")


@bp.route("/internal/secret")
def internal_secret():
    """Simulates an internal-only admin endpoint. In a real deployment this would be on a
    private network segment the public can't route to; here, to keep the lab self
    contained, it's just a second route the preview feature can be tricked into calling."""
    return jsonify({"secret": FLAGS["ssrf"], "note": "This endpoint should only ever be called by other internal services."})


@bp.route("/preview", methods=["GET", "POST"])
def preview():
    content = None
    url = ""
    if request.method == "POST":
        url = request.form.get("url", "")
        # --- VULNERABLE: fetches any URL the user provides, server-side --------------
        try:
            import urllib.request
            with urllib.request.urlopen(url, timeout=3) as resp:  # noqa: S310
                content = resp.read(2000).decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001
            content = f"(error fetching url: {e})"
        # --- end vulnerable block --------------------------------------------------
    found_flag = FLAGS["ssrf"] if content and "VULNLAB{" in content else None
    internal_url = request.host_url.rstrip("/") + "/challenges/ssrf/internal/secret"
    return render_template("ssrf.html", content=content, url=url, flag=found_flag,
                           hint="This feature fetches any URL server-side and shows you the "
                                "response. There's an 'internal' endpoint that only the server "
                                f"is supposed to reach - try pointing the preview at: {internal_url}")
