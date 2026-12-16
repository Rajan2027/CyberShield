"""Challenge 7: path traversal in a report download feature.

THE BUG: the `name` parameter is joined onto a base directory and read, with no check
that the result stays inside that directory. `../../` sequences escape it, letting you
read any file the server process can read.

THE FIX: resolve the final path and verify it is still inside the intended base directory
(`path.resolve()` then check `base in path.parents`), and/or only allow names from a
known allow-list rather than accepting an arbitrary relative path.
"""
from __future__ import annotations

from pathlib import Path

from flask import Blueprint, render_template, request

from app.db import FLAGS

bp = Blueprint("path_traversal", __name__, url_prefix="/challenges/traversal")

REPORTS_DIR = Path(__file__).resolve().parent.parent / "data" / "reports"
SECRET_FILE = Path(__file__).resolve().parent.parent / "data" / "secret_internal.txt"


def _ensure_fixtures() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "q1.txt").write_text("Q1 report: sales were fine. Nothing secret here.\n")
    SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    SECRET_FILE.write_text(f"internal file - not meant to be downloadable\nflag: {FLAGS['path_traversal']}\n")


@bp.route("/report")
def report():
    _ensure_fixtures()
    name = request.args.get("name", "q1.txt")
    # --- VULNERABLE: no check that the resolved path stays inside REPORTS_DIR -------
    target = REPORTS_DIR / name
    try:
        content = target.read_text(errors="replace")
        error = None
    except Exception as e:  # noqa: BLE001
        content = None
        error = str(e)
    # --- end vulnerable block ---------------------------------------------------------

    # --- the fix would instead look like:
    # target = (REPORTS_DIR / name).resolve()
    # if REPORTS_DIR.resolve() not in target.parents:
    #     abort(400, "invalid report name")

    found_flag = FLAGS["path_traversal"] if content and "flag:" in content else None
    return render_template("path_traversal.html", name=name, content=content, error=error,
                           flag=found_flag,
                           hint="Reports live in a 'reports' folder; this 'name' parameter "
                                "is joined onto that folder with no check it stays inside. "
                                "There's a file one level up called secret_internal.txt - "
                                "try: ?name=../secret_internal.txt")
