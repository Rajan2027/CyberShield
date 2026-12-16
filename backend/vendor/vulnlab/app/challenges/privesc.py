"""Challenge 6: mass assignment privilege escalation on registration.

THE BUG: the registration handler takes every field submitted in the form and sets it
directly as an attribute on the new User object, instead of only reading the fields it
expects (username, password). The registration form only shows username/password inputs,
but nothing stops you from adding an extra `role=admin` field to the submitted data
(e.g. with your browser's dev tools, or just sending the request yourself) - the server
accepts it with no complaint.

THE FIX: explicitly whitelist which fields a client may set
(`User(username=form["username"], password_hash=md5(form["password"]))`), and if "role"
needs to be settable at all, do it in a separate admin-only code path.
"""
from __future__ import annotations

from flask import Blueprint, render_template, request

from app.db import FLAGS, User, db, md5

bp = Blueprint("privesc", __name__, url_prefix="/challenges/privesc")

ALLOWED_INPUT_FIELDS = {"username", "password", "role", "bio"}  # the bug: role is accepted at all


@bp.route("/register", methods=["GET", "POST"])
def register():
    error = None
    flag = None
    if request.method == "POST":
        data = {k: v for k, v in request.form.items() if k in ALLOWED_INPUT_FIELDS}
        username = data.get("username", "").strip()
        password = data.get("password", "")
        if not username or not password:
            error = "Username and password are required."
        elif User.query.filter_by(username=username).first():
            error = "That username is taken."
        else:
            # --- VULNERABLE: every submitted field is applied to the new user ---------
            user = User(password_hash=md5(password))
            for field, value in data.items():
                if field != "password":
                    setattr(user, field, value)
            # --- end vulnerable block -----------------------------------------------------

            # the fix would instead look like:
            # user = User(username=username, password_hash=md5(password), role="user")

            db.session.add(user)
            db.session.commit()
            flag = FLAGS["privesc"] if user.role == "admin" else None
            error = (f"Registered '{user.username}' with role '{user.role}'."
                     + (" That's an admin role you were never supposed to be able to set!" if flag else ""))
    return render_template("challenge_login.html", title="Mass Assignment - Become Admin",
                           error=error, flag=flag, submit_label="Register",
                           hint="The registration form only shows username/password, but the "
                                "server applies *every* field you submit to the new user "
                                "record, including one it never meant to expose: role. Add a "
                                "'role' field with value 'admin' to the request (edit the "
                                "hidden input in your browser's dev tools, or use curl).",
                           extra_field="role")
