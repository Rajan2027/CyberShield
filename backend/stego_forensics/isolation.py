"""Run the analysis in a separate process so a crash, a hang or a memory blow-up cannot take the server down."""
from __future__ import annotations

import json
import os
import subprocess  # nosec B404 - runs one fixed command, never a shell
import sys
import threading
import time
from pathlib import Path

MAX_RESULT_BYTES = 9 * 1024 * 1024
GRACE_SECONDS = 5.0  # extra time beyond the analysis limit before the process is killed
ROOT = Path(__file__).resolve().parents[2]


class AnalysisCancelled(Exception):
    pass


def _command() -> tuple[list[str], str | None]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "--forensics-runner"], None
    return [sys.executable, "-E", "-s", "-m", "backend.stego_forensics.runner"], str(ROOT)


def _environment() -> dict[str, str]:
    keep = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "LANG", "LC_ALL")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def run_isolated(data: bytes, filename: str, seconds: float, cancel: threading.Event | None = None) -> dict:
    """Returns the analysis dict, or raises TimeoutError, AnalysisCancelled or RuntimeError."""
    command, cwd = _command()
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    # The command is fixed (this interpreter and our own module), no shell is used and no user input is in it.
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,  # nosec B603
                            cwd=cwd, env=_environment(), creationflags=flags)
    out = bytearray()
    overflow = threading.Event()

    def feed() -> None:
        try:
            if proc.stdin is None:
                return
            proc.stdin.write(json.dumps({"filename": filename, "seconds": seconds}).encode() + b"\n")
            proc.stdin.write(data)
            proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass

    def drain() -> None:
        if proc.stdout is None:
            return
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                return
            out.extend(chunk)
            if len(out) > MAX_RESULT_BYTES:
                overflow.set()
                return

    threads = [threading.Thread(target=feed, daemon=True), threading.Thread(target=drain, daemon=True)]
    for t in threads:
        t.start()
    started = time.monotonic()
    try:
        while proc.poll() is None:
            if cancel is not None and cancel.is_set():
                raise AnalysisCancelled()
            if overflow.is_set():
                raise RuntimeError("The analysis produced too much output.")
            if time.monotonic() - started > seconds + GRACE_SECONDS:
                raise TimeoutError("The analysis took too long and was stopped.")
            time.sleep(0.05)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        for t in threads:
            t.join(timeout=5)
    try:
        payload = json.loads(bytes(out))
    except ValueError as exc:
        raise RuntimeError("The analysis process stopped without a result.") from exc
    if not payload.get("ok"):
        raise RuntimeError(f"The analysis failed ({payload.get('error', 'unknown')}).")
    return payload["result"]
