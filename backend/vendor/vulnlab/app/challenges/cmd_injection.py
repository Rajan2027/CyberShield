"""Challenge 5: OS command injection in a "ping" diagnostic tool.

THE BUG: the host the user types is passed straight into a shell command. Shell
metacharacters (`;`, `&&`, `|`, backticks) let you run arbitrary commands, not just ping.

THE FIX: never build a shell command string from user input. If you must shell out, use
`subprocess.run([...], shell=False)` with the argument as a separate list element (so the
shell never parses it), and validate the input is actually a hostname/IP first.
"""
from __future__ import annotations

import re
import subprocess

from flask import Blueprint, render_template, request

from app.db import FLAGS

bp = Blueprint("cmd_injection", __name__, url_prefix="/challenges/cmdi")

FLAG_FILE_MARKER = FLAGS["cmd_injection"]


@bp.route("/ping", methods=["GET", "POST"])
def ping():
    output = None
    host = ""
    if request.method == "POST":
        host = request.form.get("host", "")
        # --- VULNERABLE: unsanitized input concatenated into a shell command --------
        cmd = f"ping -c 1 -W 1 {host}"
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=5  # noqa: S602
            )
            output = (result.stdout or "") + (result.stderr or "")
        except Exception as e:  # noqa: BLE001 - lab app, show the error to help learning
            output = f"(error running command: {e})"
        # --- end vulnerable block -----------------------------------------------------

        # --- the fix would instead look like:
        # if not re.fullmatch(r"[a-zA-Z0-9.\-]{1,255}", host):
        #     output = "invalid host"
        # else:
        #     result = subprocess.run(["ping", "-c", "1", "-W", "1", host], shell=False, ...)
    found_flag = FLAG_FILE_MARKER if output and re.search(r"[;&|`]", host) else None
    return render_template("cmd_injection.html", output=output, host=host, flag=found_flag,
                           hint="Your input goes straight into a shell command after 'ping -c 1 -W 1 '. "
                                "Try: 127.0.0.1; cat /etc/hostname   or   127.0.0.1 && id")
