"""Challenge 2: reflected XSS in a search box.

THE BUG: the search term is echoed back into the page with Jinja2 autoescaping turned off
(`{{ q | safe }}`), so a script tag in the query string executes in the victim's browser.
In a real attack this would be delivered as a link the victim clicks; here you can trigger
it directly by visiting the URL with a payload in `q`.

THE FIX: never mark user input `| safe`; let Jinja2's default autoescaping handle it, and
additionally set a Content-Security-Policy header as defense in depth.
"""
from __future__ import annotations

from flask import Blueprint, render_template, request

from app.db import FLAGS

bp = Blueprint("reflected_xss", __name__, url_prefix="/challenges/xss")


@bp.route("/search")
def search():
    q = request.args.get("q", "")
    triggered = "<script" in q.lower() or "onerror=" in q.lower() or "onload=" in q.lower()
    flag = FLAGS["reflected_xss"] if triggered else None
    return render_template("reflected_xss.html", q=q, flag=flag,
                           hint="The search term is reflected into the page unescaped. Try: "
                                "?q=<script>alert(document.cookie)</script>")
