"""VulnLab application factory.

VulnLab is a deliberately vulnerable practice app. Run it only on your own machine; ``run.py``
binds it to 127.0.0.1 and that must not be changed. Every bug in the challenge modules is
intentional and documented in the module itself.
"""
from __future__ import annotations

import atexit
import secrets
import shutil
import tempfile
from pathlib import Path

from flask import Flask, render_template


def create_app(testing: bool = False) -> Flask:
    """Build the app. ``testing=True`` uses an isolated temporary database per call."""
    from app.challenges import (
        REGISTRY,
        auth_bypass,
        cmd_injection,
        idor,
        path_traversal,
        privesc,
        reflected_xss,
        sqli,
        ssrf,
        stored_xss,
        weak_jwt,
    )
    from app.db import db, init_db

    app = Flask(__name__, instance_relative_config=True)
    app.config["SECRET_KEY"] = secrets.token_hex(16)
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    if testing:
        tmp = tempfile.mkdtemp(prefix="vulnlab-test-")
        atexit.register(shutil.rmtree, tmp, ignore_errors=True)
        db_path = Path(tmp) / "vulnlab.db"
        app.config["TESTING"] = True
    else:
        Path(app.instance_path).mkdir(parents=True, exist_ok=True)
        db_path = Path(app.instance_path) / "vulnlab.db"
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_path.as_posix()}"

    db.init_app(app)

    for module in (sqli, reflected_xss, stored_xss, idor, auth_bypass, privesc,
                   path_traversal, cmd_injection, ssrf, weak_jwt):
        app.register_blueprint(module.bp)

    @app.route("/")
    def index():
        return render_template("index.html", challenges=REGISTRY)

    with app.app_context():
        init_db(db)

    return app
