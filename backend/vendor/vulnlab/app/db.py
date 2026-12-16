"""Shared SQLAlchemy instance, models and seed data for VulnLab.

All data here is synthetic. No real names, no real credentials, no real company.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def md5(s: str) -> str:
    """Intentionally weak hashing used by the SQLi and weak-JWT challenges.

    MD5 with no salt is exactly the kind of thing you're meant to find and exploit here;
    it is never acceptable outside a lab like this one.
    """
    return hashlib.md5(s.encode()).hexdigest()  # noqa: S324 - intentional, see docstring


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(32), nullable=False)  # md5, intentionally weak
    role = db.Column(db.String(20), nullable=False, default="user")
    bio = db.Column(db.Text, default="")


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    item = db.Column(db.String(120), nullable=False)
    total = db.Column(db.String(20), nullable=False)
    notes = db.Column(db.Text, default="")


class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    author = db.Column(db.String(50), nullable=False)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


# Flags are deliberately boring strings, not secrets worth protecting for real -
# capturing one just proves the technique worked.
FLAGS = {
    "sqli": "VULNLAB{sql1_1nj3ct10n_byp4ss3d_l0g1n}",
    "stored_xss": "VULNLAB{st0r3d_xss_runs_f0r_ev3ry0ne}",
    "reflected_xss": "VULNLAB{r3fl3ct3d_xss_1n_s34rch}",
    "idor": "VULNLAB{1d0r_0th3r_p30pl3s_0rd3rs}",
    "cmd_injection": "VULNLAB{c0mm4nd_1nj3ct10n_v1a_p1ng}",
    "ssrf": "VULNLAB{ssrf_r34ch3d_1nt3rn4l_s3rv1c3}",
    "path_traversal": "VULNLAB{p4th_tr4v3rs4l_r34d_s3cr3t_f1l3}",
    "weak_jwt": "VULNLAB{f0rg3d_jwt_4s_4dm1n}",
    "privesc": "VULNLAB{m4ss_4ss1gnm3nt_t0_4dm1n}",
    "auth_bypass": "VULNLAB{0bject_pr0p3rty_tr1ck_byp4ss3d_l0g1n}",
}


def init_db(db_: SQLAlchemy, seed: bool = True) -> None:
    db_.create_all()
    if not seed or User.query.first():
        return
    users = [
        User(username="alice", password_hash=md5("alice123"), role="user",
             bio="Likes hiking. Account created for VulnLab practice."),
        User(username="bob", password_hash=md5("bobpass"), role="user", bio="QA tester."),
        User(username="admin", password_hash=md5("S0m3R4nd0mAdminPass!2024"), role="admin",
             bio="System administrator."),
    ]
    db_.session.add_all(users)
    db_.session.flush()
    db_.session.add_all([
        Order(user_id=users[0].id, item="Hiking boots", total="$89.00", notes="Ship ASAP"),
        Order(user_id=users[0].id, item="Water bottle", total="$14.00", notes=""),
        Order(user_id=users[1].id, item="Test widget", total="$1.00", notes="internal QA order - not real"),
    ])
    db_.session.add(Comment(author="alice", body="Great service, fast shipping!"))
    db_.session.commit()
