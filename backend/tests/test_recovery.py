from backend.control_plane import totp
from backend.tests.test_identity import bootstrap

PW = "correct horse battery staple"
NEW = "temporary passphrase 123"


def _add(client, org, headers, email="vera@example.test", role="analyst"):
    r = client.post(f"/api/organizations/{org}/members", headers=headers, json={
        "email": email, "display_name": "Vera", "role": role, "password": PW})
    assert r.status_code == 201, r.text
    return r.json()["user_id"] if "user_id" in r.json() else r.json()["id"]


def _login(client, email, password, otp=None):
    body = {"email": email, "password": password}
    if otp:
        body["otp"] = otp
    return client.post("/api/auth/login", json=body)


def test_owner_resets_password_and_member_is_signed_out(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    uid = _add(client, org, headers)
    token = _login(client, "vera@example.test", PW).json()["access_token"]
    h2 = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/auth/me", headers=h2).status_code == 200
    r = client.post(f"/api/organizations/{org}/members/{uid}/reset-password", headers=headers, json={"new_password": NEW})
    assert r.status_code == 200
    assert client.get("/api/auth/me", headers=h2).status_code == 401
    assert _login(client, "vera@example.test", PW).status_code == 401
    assert _login(client, "vera@example.test", NEW).status_code == 200


def test_owner_resets_lost_two_factor(identity_client):
    import base64
    import time

    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    uid = _add(client, org, headers)
    vera = {"Authorization": "Bearer " + _login(client, "vera@example.test", PW).json()["access_token"]}
    secret = client.post("/api/auth/2fa/setup", headers=vera).json()["secret"]
    code = totp.code_at(base64.b32decode(secret), int(time.time() // 30))
    assert client.post("/api/auth/2fa/enable", headers=vera, json={"code": code}).status_code == 200
    assert "Two-factor code required" in _login(client, "vera@example.test", PW).text
    assert client.post(f"/api/organizations/{org}/members/{uid}/reset-2fa", headers=headers).status_code == 200
    assert client.get("/api/auth/me", headers=vera).status_code == 401
    assert _login(client, "vera@example.test", PW).status_code == 200


def test_only_owners_may_recover_and_never_themselves(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    admin_id = _add(client, org, headers, "adam@example.test", "admin")
    victim = _add(client, org, headers, "vera@example.test")
    adam = {"Authorization": "Bearer " + _login(client, "adam@example.test", PW).json()["access_token"], "X-Organization-ID": org}
    assert client.post(f"/api/organizations/{org}/members/{victim}/reset-password", headers=adam, json={"new_password": NEW}).status_code == 403
    assert client.post(f"/api/organizations/{org}/members/{victim}/reset-2fa", headers=adam).status_code == 403
    owner_id = data["user"]["id"]
    assert client.post(f"/api/organizations/{org}/members/{owner_id}/reset-password", headers=headers, json={"new_password": NEW}).status_code == 400
    assert client.post(f"/api/organizations/{org}/members/{admin_id}/reset-password", headers=headers, json={"new_password": "short"}).status_code == 422
    assert client.post(f"/api/organizations/{org}/members/nobody/reset-2fa", headers=headers).status_code == 404


def test_cannot_recover_a_user_who_belongs_to_another_organization(identity_client):
    client, sessions = identity_client
    data, headers = bootstrap(client)
    org = data["organization"]["id"]
    uid = _add(client, org, headers)
    from backend.control_plane import identity as ident

    with sessions() as db:
        other = ident.Organization(name="Other", slug="other")
        db.add(other)
        db.flush()
        db.add(ident.Membership(organization_id=other.id, user_id=uid, role="viewer"))
        db.commit()
    r = client.post(f"/api/organizations/{org}/members/{uid}/reset-password", headers=headers, json={"new_password": NEW})
    assert r.status_code == 409
    assert client.post(f"/api/organizations/{org}/members/{uid}/reset-2fa", headers=headers).status_code == 409
