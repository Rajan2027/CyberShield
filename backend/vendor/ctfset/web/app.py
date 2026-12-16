"""The two web-exploitation challenges, served by one small local-only Flask app.

RUN THIS ONLY ON YOUR OWN MACHINE. It binds to 127.0.0.1 and talks to nobody else -
see run.py and docs/README.md for the safety rules that apply to this whole project.

Challenge 1 - "Hidden Route" (easy): a disallowed path in robots.txt is, itself, the
whole vulnerability - a classic reminder that robots.txt tells a crawler what NOT to
show it, not what's actually protected.

Challenge 2 - "Key Leak" (medium): chains two small bugs the way a real app often does -
an information-disclosure bug (a "support contact" field that's base64 of an internal
note nobody meant to ship) feeds the broken-access-control bug (an admin endpoint that
trusts a static API key with no real auth behind it).
"""
from __future__ import annotations

import base64

from flask import Flask, jsonify, request, abort

FLAG_WEB1 = "CTFSET{robots_dot_txt_is_a_signpost_not_a_lock}"
FLAG_WEB2 = "CTFSET{leaked_api_keys_beat_any_firewall}"

# The "secret" API key for challenge 2. It is never sent to the client directly -
# it's base64'd inside an internal note that ships in a JSON response nobody
# bothered to scrub before deploying. That's the bug.
_API_KEY = "sk_live_8f2a91cd"


def create_app() -> Flask:
    app = Flask(__name__)

    # ---- Challenge 1: Hidden Route -------------------------------------------
    @app.get("/")
    def index():
        return (
            "<h1>Acme Internal Portal</h1>"
            "<p>Nothing to see here. Two challenges are hiding behind this homepage - "
            "challenge 1 starts with this site's robots.txt.</p>"
        )

    @app.get("/robots.txt")
    def robots():
        return (
            "User-agent: *\n"
            "Disallow: /debug-9f3a2b1c/\n"
        ), 200, {"Content-Type": "text/plain"}

    @app.get("/debug-9f3a2b1c/")
    def hidden_debug_route():
        return jsonify({
            "flag": FLAG_WEB1,
            "note": "robots.txt told every crawler to stay out, which told you exactly "
                    "where to look instead.",
        })

    # ---- Challenge 2: Key Leak -------------------------------------------------
    @app.get("/api/status")
    def api_status():
        # A "harmless" status endpoint. The support_contact field is base64 of an
        # internal note that was never supposed to ship - decode it.
        note = f"internal-note: admin API key for this environment is {_API_KEY}"
        encoded_note = base64.b64encode(note.encode()).decode()
        return jsonify({
            "service": "acme-portal",
            "status": "ok",
            "uptime_s": 134521,
            "support_contact": encoded_note,
        })

    @app.get("/api/admin/flag")
    def api_admin_flag():
        supplied = request.headers.get("X-Api-Key", "")
        if supplied != _API_KEY:
            abort(403)
        return jsonify({"flag": FLAG_WEB2})

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5050, debug=False)
