import pytest

from backend.control_plane import identity as ident


def bootstrap(client, email="owner@example.test", password="correct horse battery staple"):
    response = client.post("/api/setup/bootstrap", json={
        "email": email, "password": password, "display_name": "Owner", "organization_name": "Acme Security"
    })
    assert response.status_code == 201, response.text
    data = response.json()
    return data, {"Authorization": f"Bearer {data['access_token']}"}


def test_one_time_bootstrap_and_setup_status(identity_client):
    client, _ = identity_client
    assert client.get("/api/setup/status").json()["bootstrap_required"] is True
    _, headers = bootstrap(client)
    assert client.get("/api/setup/status").json()["bootstrap_required"] is False
    duplicate = client.post("/api/setup/bootstrap", json={
        "email": "other@example.test", "password": "correct horse battery staple",
        "display_name": "Other", "organization_name": "Other Org"
    })
    assert duplicate.status_code == 409
    assert client.get("/api/auth/me", headers=headers).status_code == 200


def test_password_hash_is_salted_and_verifiable():
    one = ident.hash_password("correct horse battery staple")
    two = ident.hash_password("correct horse battery staple")
    assert one != two
    assert ident.verify_password("correct horse battery staple", one)
    assert not ident.verify_password("wrong password", one)
    with pytest.raises(ValueError):
        ident.hash_password("short")


def test_login_logout_and_session_revocation(identity_client):
    client, _ = identity_client
    data, _ = bootstrap(client)
    login = client.post("/api/auth/login", json={"email": "owner@example.test", "password": "correct horse battery staple"})
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/auth/me", headers=headers).status_code == 200
    assert client.post("/api/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_tenant_membership_and_role_enforcement(identity_client):
    client, sessions = identity_client
    data, headers = bootstrap(client)
    org_id = data["organization"]["id"]
    assert client.get(f"/api/organizations/{org_id}/members", headers=headers).status_code == 200
    assert client.get(f"/api/organizations/{org_id}/audit-events", headers=headers).status_code == 200
    # An authenticated user with no membership must not enumerate another tenant.
    from datetime import datetime, timezone
    from backend.control_plane.identity import User, AuthSession, issue_token, hash_password
    outsider_id = "00000000-0000-0000-0000-000000000123"
    session_id = "00000000-0000-0000-0000-000000000456"
    token, expires = issue_token(outsider_id, session_id)
    with sessions() as db:
        db.add(User(id=outsider_id, email="outsider@example.test", password_hash=hash_password("another secure password"), display_name="Outsider"))
        db.add(AuthSession(id=session_id, user_id=outsider_id, token_hash=ident._token_hash(token),
                           expires_at=datetime.fromtimestamp(expires, timezone.utc)))
        db.commit()
    outsider_headers = {"Authorization": f"Bearer {token}"}
    assert client.get(f"/api/organizations/{org_id}/members", headers=outsider_headers).status_code == 404

    # A viewer is a member, but cannot use the owner/admin member-list operation.
    viewer_id = "00000000-0000-0000-0000-000000000789"
    viewer_session_id = "00000000-0000-0000-0000-000000000987"
    viewer_token, viewer_expires = issue_token(viewer_id, viewer_session_id)
    with sessions() as db:
        db.add(User(id=viewer_id, email="viewer@example.test", password_hash=hash_password("viewer secure password"), display_name="Viewer"))
        db.add(ident.Membership(user_id=viewer_id, organization_id=org_id, role="viewer"))
        db.add(AuthSession(id=viewer_session_id, user_id=viewer_id, token_hash=ident._token_hash(viewer_token),
                           expires_at=datetime.fromtimestamp(viewer_expires, timezone.utc)))
        db.commit()
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}
    assert client.get(f"/api/organizations/{org_id}/members", headers=viewer_headers).status_code == 403


def test_audit_events_are_created_for_bootstrap_and_login(identity_client):
    client, sessions = identity_client
    data, _ = bootstrap(client)
    client.post("/api/auth/login", json={"email": "owner@example.test", "password": "correct horse battery staple"})
    with sessions() as db:
        events = db.query(ident.AuditEvent).all()
        actions = {event.action for event in events}
    assert "identity.bootstrap_completed" in actions
    assert "identity.login" in actions


def test_production_tenant_gate_protects_legacy_tool_api(identity_client, monkeypatch):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org_id = data["organization"]["id"]
    monkeypatch.setattr(ident, "ENVIRONMENT", "production")
    assert client.post("/api/password/hash", json={"password": "hello", "algorithm": "sha256"}).status_code == 401
    assert client.post("/api/password/hash", json={"password": "hello", "algorithm": "sha256"},
                       headers=headers).status_code == 400
    scoped_headers = {**headers, "X-Organization-ID": org_id}
    assert client.post("/api/password/hash", json={"password": "hello", "algorithm": "sha256"},
                       headers=scoped_headers).status_code == 200
    assert client.get("/api/health").status_code == 200


def test_auth_config_is_public_and_reports_bootstrap_state(identity_client, monkeypatch):
    client, _ = identity_client
    config = client.get("/api/auth/config").json()
    assert config["bootstrap_required"] is True and config["auth_required"] is False
    bootstrap(client)
    assert client.get("/api/auth/config").json()["bootstrap_required"] is False
    monkeypatch.setattr(ident, "is_production", lambda: True)
    assert client.get("/api/auth/config").json()["auth_required"] is True


def test_change_password_revokes_other_sessions_and_checks_current(identity_client):
    client, _ = identity_client
    bootstrap(client)
    old = "correct horse battery staple"
    first = client.post("/api/auth/login", json={"email": "owner@example.test", "password": old}).json()["access_token"]
    second = client.post("/api/auth/login", json={"email": "owner@example.test", "password": old}).json()["access_token"]
    h1, h2 = {"Authorization": f"Bearer {first}"}, {"Authorization": f"Bearer {second}"}
    assert client.post("/api/auth/change-password", headers=h1, json={"current_password": "wrong", "new_password": "a brand new passphrase"}).status_code == 403
    assert client.post("/api/auth/change-password", headers=h1, json={"current_password": old, "new_password": old}).status_code == 400
    assert client.post("/api/auth/change-password", headers=h1, json={"current_password": old, "new_password": "short"}).status_code == 422
    assert client.post("/api/auth/change-password", headers=h1, json={"current_password": old, "new_password": "a brand new passphrase"}).status_code == 200
    assert client.get("/api/auth/me", headers=h1).status_code == 200
    assert client.get("/api/auth/me", headers=h2).status_code == 401
    assert client.post("/api/auth/login", json={"email": "owner@example.test", "password": old}).status_code == 401
    assert client.post("/api/auth/login", json={"email": "owner@example.test", "password": "a brand new passphrase"}).status_code == 200


def test_member_list_includes_email_and_name(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    members = client.get(f"/api/organizations/{data['organization']['id']}/members", headers=headers).json()["members"]
    assert members[0]["email"] == "owner@example.test" and members[0]["display_name"] == "Owner"
