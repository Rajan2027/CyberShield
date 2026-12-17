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


def test_settings_does_not_fingerprint_the_host(monkeypatch):
    import platform
    import sys
    from pathlib import Path

    monkeypatch.setenv("CYBERSHIELD_BOOTSTRAP_TOKEN", "bootstrap-token-value-0123456789abcdef")
    body = client.get("/api/settings").text
    for leaked in (platform.python_version(), platform.release(), Path(sys.executable).name, str(Path.cwd()),
                   "CYBERSHIELD_", "Python", "Interpreter"):
        assert leaked not in body, leaked
    assert '"env"' not in body


def test_settings_is_limited_to_owners_and_admins_in_production(identity_client, monkeypatch):
    from datetime import datetime, timezone

    from backend.tests.test_identity import bootstrap

    client_, sessions = identity_client
    data, headers = bootstrap(client_)
    org = data["organization"]["id"]
    viewer_id, session_id = "00000000-0000-0000-0000-0000000000a1", "00000000-0000-0000-0000-0000000000a2"
    token, expires = identity.issue_token(viewer_id, session_id)
    with sessions() as db:
        db.add(identity.User(id=viewer_id, email="viewer@example.test", display_name="Viewer",
                             password_hash=identity.hash_password("viewer secure password")))
        db.add(identity.Membership(user_id=viewer_id, organization_id=org, role="viewer"))
        db.add(identity.AuthSession(id=session_id, user_id=viewer_id, token_hash=identity._token_hash(token),
                                    expires_at=datetime.fromtimestamp(expires, timezone.utc)))
        db.commit()
    monkeypatch.setattr(identity, "ENVIRONMENT", "production")
    scoped = {"X-Organization-ID": org}
    assert client_.get("/api/settings", headers={"Authorization": f"Bearer {token}", **scoped}).status_code == 403
    assert client_.get("/api/settings", headers={**headers, **scoped}).status_code == 200


def test_production_hides_version_docs_and_schema(monkeypatch):
    dev = client.get("/api/health").json()
    assert dev["version"] == app.version and client.get("/openapi.json").status_code == 200
    monkeypatch.setattr(identity, "ENVIRONMENT", "production")
    monkeypatch.delenv("CYBERSHIELD_ENABLE_DOCS", raising=False)
    assert client.get("/api/health").json() == {"status": "ok"}
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404, path
    monkeypatch.setenv("CYBERSHIELD_ENABLE_DOCS", "1")
    assert client.get("/openapi.json").status_code == 200
