"""Challenge 1: classic SQL injection login bypass.

THE BUG: the login query is built with an f-string instead of a parameterized query, so
anything typed into `username` is spliced directly into SQL. A payload like
    admin' --
in the username field (any password) closes the quoted string and comments out the rest
of the query, so the password check never runs.

THE FIX (see the commented-out safe version at the bottom): use SQLAlchemy's query API or
a parameterized raw query, never string-formatting user input into SQL.
"""
from __future__ import annotations

from flask import Blueprint, render_template, request
from sqlalchemy import text

from app.db import FLAGS, db

bp = Blueprint("sqli", __name__, url_prefix="/challenges/sqli")


@bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    flag = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # --- VULNERABLE: string-built SQL -----------------------------------------
        query = f"SELECT id, username, role FROM user WHERE username = '{username}' " \
                f"AND password_hash = '{password}'"
        row = db.session.execute(text(query)).first()
        # --- end vulnerable block ---------------------------------------------------

        # --- the fix would instead look like:
        # row = db.session.execute(
        #     text("SELECT id, username, role FROM user WHERE username = :u AND password_hash = :p"),
        #     {"u": username, "p": md5(password)},
        # ).first()

        if row:
            flag = FLAGS["sqli"] if row.username == "admin" or "admin" in username.lower() else None
            if not flag:
                error = f"Welcome, {row.username}! (Logged in, but you're not admin yet.)"
        else:
            error = "Invalid credentials."
    return render_template("challenge_login.html", title="SQL Injection - Login Bypass",
                           error=error, flag=flag,
                           hint="The login query is built by concatenating your input into SQL. "
                                "Try a username that ends the string and comments out the rest: "
                                "admin' -- ")
