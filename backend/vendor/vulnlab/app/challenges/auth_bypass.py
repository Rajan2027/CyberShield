"""Challenge 5: broken "remember me" - predictable, secret-free token.

THE BUG: ticking "remember me" sets a cookie computed as md5(username) - nothing else,
no server-side secret, no random component, no expiry, no link to whether the password
was ever correct. Anyone who knows (or guesses) a username can compute the same md5 of
it themselves and set that cookie to be recognized as that user, without ever providing
a password.

THE FIX: a remember-me token must be an unguessable random value generated on a real
successful login, stored server-side (or itself signed with a server-only secret the
client can't compute), and tied to an expiry you can revoke.
"""
from __future__ import annotations

from flask import Blueprint, make_response, redirect, render_template, request, url_for

from app.db import FLAGS, User, md5

bp = Blueprint("auth_bypass", __name__, url_prefix="/challenges/authbypass")

COOKIE_USER = "vulnlab_remember_user"
COOKIE_TOKEN = "vulnlab_remember_token"


@bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()
        if user and user.password_hash == md5(password):
            resp = make_response(redirect(url_for("auth_bypass.account")))
            if request.form.get("remember"):
                # --- VULNERABLE: token is just md5(username), no secret, no randomness ---
                resp.set_cookie(COOKIE_USER, username)
                resp.set_cookie(COOKIE_TOKEN, md5(username))
                # --- end vulnerable block -------------------------------------------------
            return resp
        error = "Invalid credentials. (Try alice/alice123, or just explore the remember-me cookie.)"
    return render_template("challenge_login.html", title="Auth Bypass - Predictable Remember-Me",
                           error=error, flag=None, show_remember=True,
                           hint="Try logging in normally first and inspect the two cookies it "
                                "sets when 'remember me' is checked. One of them is computable "
                                "from public information alone.")


@bp.route("/account")
def account():
    username = request.cookies.get(COOKIE_USER)
    token = request.cookies.get(COOKIE_TOKEN)
    user = User.query.filter_by(username=username).first() if username else None
    # --- VULNERABLE: trusts the cookie pair with no server-side secret involved ---------
    authenticated = bool(user and token == md5(username))
    # --- end vulnerable block --------------------------------------------------------------
    is_admin_bypass = authenticated and user.role == "admin"
    flag = FLAGS["auth_bypass"] if is_admin_bypass else None
    return render_template("auth_bypass_account.html", user=user, authenticated=authenticated,
                           flag=flag,
                           hint="If you're seeing this without ever typing the admin "
                                "password, you forged the remember-me cookie for 'admin'. "
                                "If not yet: the token cookie is just md5 of the username "
                                "cookie - compute md5('admin') yourself and set both cookies.")
