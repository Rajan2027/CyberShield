"""Agent local state and OS credential-store integration (no plaintext key fallback)."""
from __future__ import annotations
import json, os
from pathlib import Path
from typing import Any

APP_DIR = Path(os.environ.get("CYBERSHIELD_AGENT_HOME", Path.home() / ".cybershield-agent")).expanduser()
CONFIG_PATH = APP_DIR / "agent.json"


def ensure_private_dir() -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(APP_DIR, 0o700)


def save_config(config: dict[str, Any]) -> None:
    ensure_private_dir()
    tmp = CONFIG_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(config, indent=2), encoding="utf-8")
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    tmp.replace(CONFIG_PATH)


def load_config() -> dict[str, Any]:
    if not CONFIG_PATH.exists():
        raise RuntimeError("Agent is not enrolled. Run: cybershield-agent enroll")
    if os.name != "nt" and (CONFIG_PATH.stat().st_mode & 0o077):
        raise RuntimeError("Agent config permissions are too broad; run chmod 600 on agent.json")
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def store_private_key(agent_id: str, private_key: str) -> None:
    try:
        import keyring
        keyring.set_password("CyberShield Agent", agent_id, private_key)
        if keyring.get_password("CyberShield Agent", agent_id) != private_key:
            raise RuntimeError("OS credential store did not confirm the saved key")
    except Exception as exc:
        raise RuntimeError("No usable OS credential store is available. Install/configure a supported Windows Credential Manager, macOS Keychain, or Linux Secret Service backend; private key was not written to disk.") from exc


def load_private_key(agent_id: str) -> str:
    try:
        import keyring
        value = keyring.get_password("CyberShield Agent", agent_id)
    except Exception as exc:
        raise RuntimeError("Unable to access the OS credential store") from exc
    if not value:
        raise RuntimeError("Agent private key is missing from the OS credential store")
    return value
