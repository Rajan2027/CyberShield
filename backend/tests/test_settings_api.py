"""The Settings page reports the running server's real configuration and never leaks a secret."""
import json

from fastapi.testclient import TestClient

from backend.main import app
from backend.control_plane import identity

client = TestClient(app)


def _rows():
    data = client.get("/api/settings").json()
    return data, {r["label"]: r for s in data["sections"] for r in s["rows"]}


def test_settings_reports_live_values():
    data, rows = _rows()
    assert [s["id"] for s in data["sections"]] == ["runtime", "security", "database", "limits", "features"]
    assert rows["Version"]["value"] == app.version
    assert rows["Mode"]["value"] == ("Production" if identity.is_production() else "Development")
    assert rows["Cryptography Lab techniques"]["value"].isdigit() and int(rows["Cryptography Lab techniques"]["value"]) >= 90
    assert rows["File upload"]["value"] == "10 MiB"


def test_settings_never_contains_secret_values(monkeypatch):
    secrets = {"CYBERSHIELD_BOOTSTRAP_TOKEN": "bootstrap-token-value-0123456789abcdef",
               "CYBERSHIELD_METRICS_TOKEN": "metrics-token-value-0123456789abcdef",
               "CYBERSHIELD_AGENT_SIGNING_KEY": "agent-key-value-0123456789abcdef0123456789"}
    for name, value in secrets.items():
        monkeypatch.setenv(name, value)
    body = client.get("/api/settings").text
    for value in (*secrets.values(), identity.SECRET):
        assert value not in body
    rows = {r["label"]: r for s in json.loads(body)["sections"] for r in s["rows"]}
    assert rows["First-owner setup token"]["value"] == "Set" and rows["Agent job signing key"]["value"] == "Configured"


def test_settings_requires_sign_in_in_production(monkeypatch):
    monkeypatch.setattr(identity, "is_production", lambda: True)
    assert client.get("/api/settings").status_code == 401
