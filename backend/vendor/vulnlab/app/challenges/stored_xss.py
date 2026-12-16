"""Challenge 3: stored XSS in a comment box.

THE BUG: comments are rendered with `| safe`, so whatever HTML/JS someone posts runs in
the browser of every visitor who later views the comments page - this is what makes
stored XSS worse than reflected: no link-clicking needed, it keeps firing for everyone.

THE FIX: render comment bodies with normal (escaped) Jinja2 output, and if some HTML must
be allowed, run it through a strict allow-list sanitizer (e.g. bleach) before storing or
rendering it - never trust `| safe` on anything a user submitted.
"""
from __future__ import annotations

from flask import Blueprint, redirect, render_template, request, url_for

from app.db import FLAGS, Comment, db

bp = Blueprint("stored_xss", __name__, url_prefix="/challenges/xss")


@bp.route("/comments", methods=["GET", "POST"])
def comments():
    if request.method == "POST":
        author = request.form.get("author", "anonymous")[:50]
        body = request.form.get("body", "")
        db.session.add(Comment(author=author, body=body))
        db.session.commit()
        return redirect(url_for("stored_xss.comments"))
    all_comments = Comment.query.order_by(Comment.id.desc()).all()
    triggered = any("<script" in c.body.lower() or "onerror=" in c.body.lower() for c in all_comments)
    flag = FLAGS["stored_xss"] if triggered else None
    return render_template("stored_xss.html", comments=all_comments, flag=flag,
                           hint="Comments are stored and shown to every visitor with "
                                "autoescaping disabled. Post a comment containing "
                                "<img src=x onerror=alert(1)> and reload the page.")
