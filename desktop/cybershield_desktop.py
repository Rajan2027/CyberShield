"""CyberShield desktop launcher.

Starts the local API on 127.0.0.1 (random free port), applies database migrations, and opens it in a native
window (pywebview). Falls back to the default browser if no native web view is available.
Per-user data (database, generated secrets) lives in the user's application-data folder, never in the install folder.
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import os
import secrets
import socket
import sys
import threading
import time
import urllib.error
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
    os.environ.setdefault("CYBERSHIELD_FORENSICS_DIR", str(home / "forensics"))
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


def _http(url: str, path: str, body: dict | None = None, form: tuple[bytes, str] | None = None) -> tuple[int, object]:
    """Tiny HTTP client for the self-test (stdlib only, so it works inside the frozen build)."""
    data, headers = None, {}
    if body is not None:
        data, headers = json.dumps(body).encode(), {"Content-Type": "application/json"}
    elif form is not None:
        data, headers = form[0], {"Content-Type": form[1]}
    req = urllib.request.Request(url.rstrip("/") + path, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode("utf-8", "replace")


def _multipart(fields: dict[str, str], files: dict[str, tuple[str, bytes]]) -> tuple[bytes, str]:
    boundary = "----cybershield" + secrets.token_hex(8)
    parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in fields.items()]
    for key, (name, blob) in files.items():
        parts.append((f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"; filename="{name}"\r\n'
                      "Content-Type: application/octet-stream\r\n\r\n").encode() + blob + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def run_selftest(url: str) -> list[str]:
    """Exercise the parts of the app that depend on bundled libraries. Returns a list of failures (empty means ok).

    A missing native library or data file in the frozen build shows up here, before a release is published.
    """
    failures: list[str] = []

    def check(name: str, fn) -> None:
        try:
            problem = fn()
        except Exception as exc:  # noqa: BLE001 - any failure is a failed check
            problem = f"{type(exc).__name__}: {exc}"
        print(f"  {'ok  ' if not problem else 'FAIL'} {name}" + (f" ({problem})" if problem else ""), flush=True)
        if problem:
            failures.append(f"{name}: {problem}")

    def libraries():
        import importlib

        missing = []
        for name in ("bcrypt", "cryptography", "PIL", "tree_sitter", "segno", "sqlalchemy", "alembic"):
            try:
                importlib.import_module(name)
            except Exception as exc:  # noqa: BLE001
                missing.append(f"{name} ({type(exc).__name__})")
        return "cannot import " + ", ".join(missing) if missing else None

    def front_end():
        status, page = _http(url, "/")
        _, script = _http(url, "/stego.js")
        if status != 200 or "CyberShield" not in str(page):
            return "home page did not load"
        return None if "Steganography" in str(script) else "frontend files are missing from the build"

    def health_and_settings():
        _, health = _http(url, "/api/health")
        status, settings = _http(url, "/api/settings")
        if not isinstance(health, dict) or health.get("status") != "ok":
            return f"health said {health!r}"
        sections = [x.get("id") for x in settings.get("sections", [])] if isinstance(settings, dict) else []
        return None if status == 200 and "security" in sections else f"settings returned {status}"

    def password_strength():
        status, result = _http(url, "/api/password/strength", {"password": "correct horse battery staple 42"})
        return None if status == 200 and isinstance(result, dict) and "entropy_bits" in result else f"status {status}"

    def code_scanner():
        status, result = _http(url, "/api/crypto-scan", {"source": "import hashlib\nhashlib.md5(b'x')\n", "filename": "a.py"})
        if status != 200 or result.get("finding_count", 0) < 1:
            return f"python scan returned {status}"
        status, result = _http(url, "/api/crypto-scan", {"source": "const h = require('crypto').createHash('md5');\n", "filename": "a.js"})
        return None if status == 200 and not result.get("errors") else f"javascript scan returned {status}"

    def key_pair():
        status, result = _http(url, "/api/pki/keypair", {"algorithm": "ed25519"})
        return None if status == 200 and "BEGIN" in str(result) else f"status {status}"

    def steganography():
        from PIL import Image

        pixels = bytes((x * 3 + y * 5 + (x * y) % 7) % 256 for y in range(96) for x in range(96) for _ in range(3))
        cover = io.BytesIO()
        Image.frombytes("RGB", (96, 96), pixels).save(cover, "PNG")
        message = "self-test message"
        form = _multipart({"message": message, "password": "pw-selftest", "bits": "1"}, {"file": ("cover.png", cover.getvalue())})
        status, hidden = _http(url, "/api/stego/embed", form=form)
        if status != 200:
            return f"hiding returned {status}: {hidden}"
        form = _multipart({"password": "pw-selftest"}, {"file": ("stego.png", base64.b64decode(hidden["base64"]))})
        status, shown = _http(url, "/api/stego/extract", form=form)
        return None if status == 200 and shown.get("text") == message else f"reveal returned {status}"

    def network_scanner():
        status, policy = _http(url, "/api/network/policy")
        if status != 200 or not isinstance(policy, dict) or policy.get("mode") not in {"private-networks", "allowlist", "locked"}:
            return f"policy returned {status}"
        status, bad = _http(url, "/api/network/targets/validate", {"targets": ["169.254.169.254"]})
        if status != 200 or bad.get("ok") is not False:
            return "the cloud metadata address was not refused"
        status, good = _http(url, "/api/network/targets/validate", {"targets": ["10.0.0.0/30"], "ports": "22,80"})
        if status != 200 or good.get("ok") is not True or good.get("addresses") != 2:
            return f"a private network was not accepted: {good!r}"
        status, scans = _http(url, "/api/network/scans")  # reads the scan tables, so a missing table shows up here
        if status != 200 or not isinstance(scans, dict) or "items" not in scans:
            return f"scan list returned {status}"
        _, script = _http(url, "/netscanner.js")
        return None if script else "netscanner.js is missing from the build"

    def forensic_analyzer():
        import time

        from PIL import Image

        pixels = bytes((x * 5 + y * 3) % 256 for y in range(48) for x in range(48) for _ in range(3))
        image = io.BytesIO()
        Image.frombytes("RGB", (48, 48), pixels).save(image, "PNG")
        clean_length = len(image.getvalue())
        sample = image.getvalue() + b"SELFTEST-APPENDED-" * 8
        status, policy = _http(url, "/api/forensics/policy")
        if status != 200 or not policy.get("storage_ready"):
            return f"policy returned {status}: {policy!r}"
        form = _multipart({"analyze": "true"}, {"file": ("selftest.png", sample)})
        status, item = _http(url, "/api/forensics/files", form=form)
        if status != 201:
            return f"upload returned {status}: {item!r}"
        file_id = item["id"]
        detail = {}
        for _ in range(120):  # the analysis runs in a separate process, which is what this check proves works in the build
            _, detail = _http(url, f"/api/forensics/files/{file_id}")
            if detail.get("status") in {"analyzed", "failed", "cancelled"}:
                break
            time.sleep(0.5)
        if detail.get("status") != "analyzed":
            return f"analysis ended as {detail.get('status')}: {detail.get('error')}"
        _, found = _http(url, f"/api/forensics/files/{file_id}/findings")
        hits = [f for f in found.get("items", []) if f["code"] == "png.trailing_data"]
        if not hits or hits[0]["offset"] != clean_length:
            return f"appended data was not found at offset {clean_length}: {found!r}"
        _, script = _http(url, "/forensics.js")
        return None if script else "forensics.js is missing from the build"

    for name, fn in (("libraries", libraries), ("front end files", front_end), ("health and settings", health_and_settings),
                     ("password strength", password_strength), ("code scanner (Python and JavaScript)", code_scanner),
                     ("key generation", key_pair), ("steganography round trip with a password", steganography),
                     ("network scanner scope rules and tables", network_scanner),
                     ("steganography analyzer in an isolated process", forensic_analyzer)):
        check(name, fn)
    return failures


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else argv
    if raw[:1] == ["--forensics-runner"]:  # the analyzer's isolated worker process: no window, no server, no database
        from backend.stego_forensics import runner
        return runner.main()
    ap = argparse.ArgumentParser(description="CyberShield desktop app")
    ap.add_argument("--browser", action="store_true", help="open in the default browser instead of a native window")
    ap.add_argument("--headless", action="store_true", help="start the API, print the URL and wait (for testing)")
    ap.add_argument("--selftest", action="store_true", help="start, check the app and its bundled libraries, shut down, exit 0 on success")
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
            failures = run_selftest(url)
            if failures:
                print("selftest FAILED: " + "; ".join(failures), file=sys.stderr)
                code = 1
            else:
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
