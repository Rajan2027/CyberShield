import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_desktop_selftest_starts_api_with_private_secrets(tmp_path):
    env = {**os.environ, "CYBERSHIELD_DESKTOP_HOME": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1"}
    for key in ("CYBERSHIELD_ENV", "CYBERSHIELD_DATABASE_URL", "CYBERSHIELD_AUTH_SECRET"):
        env.pop(key, None)
    done = subprocess.run([sys.executable, str(ROOT / "desktop" / "cybershield_desktop.py"), "--selftest"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=90)
    assert done.returncode == 0, done.stderr[-800:]
    assert "selftest ok http://127.0.0.1:" in done.stdout
    assert (tmp_path / "cybershield.db").exists()
    assert len((tmp_path / "auth.secret").read_text()) >= 32
    assert len((tmp_path / "agent-signing.key").read_text()) >= 32
    if os.name == "posix":
        assert (tmp_path / "auth.secret").stat().st_mode & 0o077 == 0


def test_secrets_are_reused_not_regenerated(tmp_path):
    sys.path.insert(0, str(ROOT / "desktop"))
    import cybershield_desktop as d

    first = d._secret_file(tmp_path, "x.secret", lambda: "one")
    assert d._secret_file(tmp_path, "x.secret", lambda: "two") == first == "one"


def test_selftest_reports_every_check_and_names_failures(tmp_path):
    env = {**os.environ, "CYBERSHIELD_DESKTOP_HOME": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, str(ROOT / "desktop" / "cybershield_desktop.py"), "--selftest"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout[-800:] + done.stderr[-800:]
    for name in ("libraries", "front end files", "health and settings", "password strength",
                 "code scanner (Python and JavaScript)", "key generation", "steganography round trip with a password"):
        assert f"ok   {name}" in done.stdout, name


def test_selftest_fails_loudly_when_the_server_is_not_there():
    sys.path.insert(0, str(ROOT / "desktop"))
    import cybershield_desktop as desktop

    failures = desktop.run_selftest("http://127.0.0.1:9")
    assert len(failures) >= 5 and any(f.startswith("front end files") for f in failures)
