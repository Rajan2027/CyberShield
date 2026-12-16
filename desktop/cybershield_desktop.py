"""CyberShield desktop launcher.

Starts the local API on 127.0.0.1 (random free port), applies database migrations, and opens it in a native
window (pywebview). Falls back to the default browser if no native web view is available.
Per-user data (database, generated secrets) lives in the user's application-data folder, never in the install folder.
"""
from __future__ import annotations

import argparse
import base64
import os
import secrets
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

APP_NAME = "CyberShield"


def resource_root() -> Path:
    """Folder that holds backend/, frontend/ and alembic.ini (PyInstaller bundle or source tree)."""
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))


def data_dir() -> Path:
    override = os.getenv("CYBERSHIELD_DESKTOP_HOME")
    if override:
        base = Path(override)
    elif sys.platform == "win32":
        base = Path(os.getenv("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / APP_NAME
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / APP_NAME
    else:
        base = Path(os.getenv("XDG_DATA_HOME", Path.home() / ".local" / "share")) / APP_NAME
    base.mkdir(parents=True, exist_ok=True)
    return base


def _secret_file(home: Path, name: str, make) -> str:
    path = home / name
    if not path.exists():
        path.write_text(make(), encoding="utf-8")
        try:
            path.chmod(0o600)
        except OSError:  # Windows: per-user profile ACLs already apply
            pass
    return path.read_text(encoding="utf-8").strip()


def configure_environment(home: Path) -> None:
    """Single-user loopback mode (the UI has no login screen, so production auth mode would reject every call).
    Secrets are generated once per user and the database lives in the user's data folder."""
    os.environ["CYBERSHIELD_ENV"] = "development"
    os.environ["CYBERSHIELD_DATABASE_URL"] = "sqlite:///" + (home / "cybershield.db").as_posix()
    os.environ["CYBERSHIELD_AUTH_SECRET"] = _secret_file(home, "auth.secret", lambda: secrets.token_urlsafe(48))
    os.environ["CYBERSHIELD_AGENT_SIGNING_KEY"] = _secret_file(
        home, "agent-signing.key", lambda: base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="))


def migrate(root: Path) -> None:
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "backend" / "control_plane" / "migrations"))
    command.upgrade(cfg, "head")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_server(port: int):
    import uvicorn

    sys.path.insert(0, str(resource_root()))
    from backend.main import app

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", server_header=False))
    thread = threading.Thread(target=server.run, daemon=True, name="cybershield-api")
    thread.start()
    return server, thread


def wait_ready(port: int, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1).status == 200:
                return True
        except OSError:
            time.sleep(0.2)
    return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CyberShield desktop app")
    ap.add_argument("--browser", action="store_true", help="open in the default browser instead of a native window")
    ap.add_argument("--headless", action="store_true", help="start the API, print the URL and wait (for testing)")
    ap.add_argument("--selftest", action="store_true", help="start, check /api/health, shut down, exit 0 on success")
    args = ap.parse_args(argv)

    root = resource_root()
    home = data_dir()
    if sys.stdout is None or sys.stderr is None:  # windowed (no console) build: keep a log instead of crashing
        log = open(home / "cybershield.log", "a", encoding="utf-8", buffering=1)  # noqa: SIM115
        sys.stdout = sys.stdout or log
        sys.stderr = sys.stderr or log
    configure_environment(home)
    os.chdir(root)
    migrate(root)
    port = free_port()
    server, thread = start_server(port)
    if not wait_ready(port):
        print("CyberShield API did not start; see the log above.", file=sys.stderr)
        return 1
    url = f"http://127.0.0.1:{port}/"
    code = 0
    try:
        if args.selftest:
            print("selftest ok", url)
        elif args.headless:
            print(url, flush=True)
            while thread.is_alive():
                time.sleep(0.5)
        else:
            try:
                if args.browser:
                    raise ImportError
                import webview

                webview.create_window(APP_NAME, url, width=1360, height=880, min_size=(480, 600))
                webview.start(icon=str(root / "desktop" / "cybershield.ico") if (root / "desktop" / "cybershield.ico").exists() else None)
            except Exception as exc:  # no native web view on this machine
                if not args.browser:
                    print(f"Native window unavailable ({exc}); opening your browser instead.", file=sys.stderr)
                webbrowser.open(url)
                print(f"CyberShield is running at {url}. Close this window to quit.")
                while thread.is_alive():
                    time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.should_exit = True
        thread.join(timeout=5)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
