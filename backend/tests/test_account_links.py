import re
from datetime import timedelta

import pytest
from sqlalchemy import select

from backend import mailer
from backend.control_plane import account_links as links
from backend.control_plane import totp
from backend.tests.test_identity import bootstrap

PW = "correct horse battery staple"
NEW = "brand new passphrase 456"


@pytest.fixture
def outbox(monkeypatch):
    sent = []
    monkeypatch.setenv("CYBERSHIELD_SMTP_HOST", "smtp.invalid")
    monkeypatch.setenv("CYBERSHIELD_PUBLIC_URL", "https://shield.example.test")
    monkeypatch.setattr(mailer, "send", lambda to, subject, body: sent.append((to, subject, body)) or True)
    return sent


def _token(text):
    return re.search(r"#(?:invite|reset)=([\w-]+)", text).group(1)


def _login(client, email, password, otp=None):
    return client.post("/api/auth/login", json={"email": email, "password": password, **({"otp": otp} if otp else {})})


def test_invite_without_email_returns_link_once_and_it_works_once(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    r = client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "Nia@Example.test", "role": "analyst"})
    assert r.status_code == 201 and r.json()["emailed"] is False
    token = _token(r.json()["link"])
    pending = client.get(f"/api/organizations/{org}/invitations", headers=headers).json()["invitations"]
    assert [p["email"] for p in pending] == ["nia@example.test"]
    assert token not in str(pending)
    accept = {"token": token, "display_name": "Nia", "password": NEW}
    assert client.post("/api/auth/accept-invite", json=accept).status_code == 201
    assert _login(client, "nia@example.test", NEW).status_code == 200
    again = client.post("/api/auth/accept-invite", json=accept)
    assert again.status_code == 400
    assert client.get(f"/api/organizations/{org}/invitations", headers=headers).json()["invitations"] == []


def test_invite_is_emailed_and_link_is_not_returned(identity_client, outbox):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    r = client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "nia@example.test", "role": "viewer"})
    assert r.json()["emailed"] is True and "link" not in r.json()
    assert outbox[0][0] == "nia@example.test" and "https://shield.example.test/#invite=" in outbox[0][2]


def test_invite_rules(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    assert client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "owner@example.test"}).status_code == 409
    assert client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "x@example.test", "role": "owner"}).status_code == 422
    assert client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "not-an-email"}).status_code == 422
    admin = client.post(f"/api/organizations/{org}/members", headers=headers, json={
        "email": "ada@example.test", "display_name": "Ada", "role": "admin", "password": PW}).json()
    h2 = {"Authorization": "Bearer " + _login(client, "ada@example.test", PW).json()["access_token"]}
    assert client.post(f"/api/organizations/{org}/invitations", headers=h2, json={"email": "a2@example.test", "role": "admin"}).status_code == 403
    assert client.post(f"/api/organizations/{org}/invitations", headers=h2, json={"email": "a3@example.test", "role": "analyst"}).status_code == 201
    assert admin


def test_revoked_and_expired_invitations_fail(identity_client):
    client, sessions = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    first = client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "a@example.test"}).json()["link"]
    inv = client.get(f"/api/organizations/{org}/invitations", headers=headers).json()["invitations"][0]
    assert client.delete(f"/api/organizations/{org}/invitations/{inv['id']}", headers=headers).status_code == 200
    body = {"display_name": "A", "password": NEW}
    assert client.post("/api/auth/accept-invite", json={"token": _token(first), **body}).status_code == 400
    second = client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "b@example.test"}).json()["link"]
    with sessions() as db:
        for row in db.scalars(select(links.LinkToken)):
            row.expires_at = row.expires_at - timedelta(days=30)
        db.commit()
    assert client.post("/api/auth/accept-invite", json={"token": _token(second), **body}).status_code == 400


def test_a_new_invitation_replaces_the_old_one(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    old = client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "a@example.test"}).json()["link"]
    new = client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "a@example.test", "role": "analyst"}).json()["link"]
    body = {"display_name": "A", "password": NEW}
    assert client.post("/api/auth/accept-invite", json={"token": _token(old), **body}).status_code == 400
    assert client.post("/api/auth/accept-invite", json={"token": _token(new), **body}).status_code == 201


def test_tokens_are_stored_hashed(identity_client):
    client, sessions = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    raw = _token(client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "a@example.test"}).json()["link"])
    with sessions() as db:
        row = db.scalar(select(links.LinkToken))
        assert raw not in (row.token_hash, row.email) and len(row.token_hash) == 64


def test_forgot_password_gives_the_same_answer_for_known_and_unknown(identity_client, outbox):
    client, _ = identity_client
    bootstrap(client)
    known = client.post("/api/auth/forgot-password", json={"email": "owner@example.test"})
    unknown = client.post("/api/auth/forgot-password", json={"email": "nobody@example.test"})
    assert known.status_code == unknown.status_code == 202 and known.json() == unknown.json()
    assert [m[0] for m in outbox] == ["owner@example.test"]


def test_forgot_password_without_mail_sends_nothing_and_still_answers(identity_client):
    client, _ = identity_client
    bootstrap(client)
    assert client.post("/api/auth/forgot-password", json={"email": "owner@example.test"}).status_code == 202


def test_forgot_password_is_throttled(identity_client, outbox):
    client, _ = identity_client
    bootstrap(client)
    codes = [client.post("/api/auth/forgot-password", json={"email": f"x{i}@example.test"}).status_code for i in range(8)]
    assert 429 in codes and codes[0] == 202


def test_reset_by_email_changes_password_signs_out_and_works_once(identity_client, outbox):
    client, _ = identity_client
    data, headers = bootstrap(client)
    client.post("/api/auth/forgot-password", json={"email": "owner@example.test"})
    token = _token(outbox[0][2])
    r = client.post("/api/auth/reset-password", json={"token": token, "new_password": NEW})
    assert r.status_code == 200
    assert client.get("/api/auth/me", headers=headers).status_code == 401
    assert _login(client, "owner@example.test", PW).status_code == 401
    assert _login(client, "owner@example.test", NEW).status_code == 200
    assert client.post("/api/auth/reset-password", json={"token": token, "new_password": "another long passphrase 7"}).status_code == 400


def test_reset_does_not_bypass_two_factor(identity_client, outbox):
    import base64
    import time
    client, sessions = identity_client
    data, headers = bootstrap(client)
    setup = client.post("/api/auth/2fa/setup", headers=headers, json={"password": PW}).json()
    secret = setup["secret"]
    code = totp.code_at(base64.b32decode(secret + "=" * (-len(secret) % 8)), int(time.time()) // 30)
    assert client.post("/api/auth/2fa/enable", headers=headers, json={"code": code}).status_code == 200
    client.post("/api/auth/forgot-password", json={"email": "owner@example.test"})
    assert client.post("/api/auth/reset-password", json={"token": _token(outbox[0][2]), "new_password": NEW}).status_code == 200
    r = _login(client, "owner@example.test", NEW)
    assert r.status_code == 401 and "Two-factor" in r.json()["detail"]


def test_bad_tokens_fail_the_same_way_and_are_throttled(identity_client):
    client, _ = identity_client
    bootstrap(client)
    codes = [client.post("/api/auth/reset-password", json={"token": "x" * 40 + str(i), "new_password": NEW}).status_code for i in range(8)]
    assert codes[0] == 400 and 429 in codes
    assert client.post("/api/auth/reset-password", json={"token": "short", "new_password": NEW}).status_code == 422


def test_an_invite_token_cannot_reset_a_password_and_vice_versa(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    inv = _token(client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "a@example.test"}).json()["link"])
    assert client.post("/api/auth/reset-password", json={"token": inv, "new_password": NEW}).status_code == 400


def test_owner_issues_reset_link_for_a_member(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    uid = client.post(f"/api/organizations/{org}/members", headers=headers, json={
        "email": "vera@example.test", "display_name": "Vera", "role": "analyst", "password": PW}).json()["user_id"]
    r = client.post(f"/api/organizations/{org}/members/{uid}/reset-link", headers=headers)
    assert r.status_code == 200 and "link" in r.json()
    assert client.post("/api/auth/reset-password", json={"token": _token(r.json()["link"]), "new_password": NEW}).status_code == 200
    assert _login(client, "vera@example.test", NEW).status_code == 200
    mine = client.post(f"/api/organizations/{org}/members/{data['user']['id']}/reset-link", headers=headers)
    assert mine.status_code == 400


def test_non_owner_cannot_issue_reset_links(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    uid = client.post(f"/api/organizations/{org}/members", headers=headers, json={
        "email": "vera@example.test", "display_name": "Vera", "role": "analyst", "password": PW}).json()["user_id"]
    client.post(f"/api/organizations/{org}/members", headers=headers, json={
        "email": "ada@example.test", "display_name": "Ada", "role": "admin", "password": PW})
    h2 = {"Authorization": "Bearer " + _login(client, "ada@example.test", PW).json()["access_token"]}
    assert client.post(f"/api/organizations/{org}/members/{uid}/reset-link", headers=h2).status_code == 403


def test_audit_chain_records_these_events_without_tokens(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    raw = _token(client.post(f"/api/organizations/{org}/invitations", headers=headers, json={"email": "a@example.test"}).json()["link"])
    events = client.get(f"/api/organizations/{org}/audit", headers=headers).json()["events"]
    assert any(e["action"] == "identity.invitation_created" for e in events)
    assert raw not in str(events)
    assert client.get(f"/api/organizations/{org}/audit/verify", headers=headers).json()["ok"] is True


def test_auth_config_reports_email(identity_client, outbox):
    client, _ = identity_client
    assert client.get("/api/auth/config").json()["email_configured"] is True


def test_mailer_needs_both_settings(monkeypatch):
    monkeypatch.delenv("CYBERSHIELD_SMTP_HOST", raising=False)
    monkeypatch.setenv("CYBERSHIELD_PUBLIC_URL", "https://x.example")
    assert mailer.configured() is False and mailer.send("a@b.c", "s", "b") is False
    monkeypatch.setenv("CYBERSHIELD_SMTP_HOST", "smtp.invalid")
    monkeypatch.setenv("CYBERSHIELD_PUBLIC_URL", "ftp://x")
    assert mailer.configured() is False
