import base64
import time

from backend.control_plane import totp
from backend.tests.test_identity import bootstrap

PW = "correct horse battery staple"
EMAIL = "owner@example.test"


def test_rfc6238_vectors():
    secret = b"12345678901234567890"
    # RFC 6238 appendix B (SHA-1), 8 digits, T = 59 s and 1111111109 s
    assert totp.code_at(secret, 59 // 30, digits=8) == "94287082"
    assert totp.code_at(secret, 1111111109 // 30, digits=8) == "07081804"


def test_window_and_replay_rules():
    secret = b"12345678901234567890"
    now = 1_700_000_000
    step = now // 30
    assert totp.match_step(secret, totp.code_at(secret, step), now) == step
    assert totp.match_step(secret, totp.code_at(secret, step - 1), now) == step - 1  # one step of drift
    assert totp.match_step(secret, totp.code_at(secret, step - 3), now) is None
    assert totp.match_step(secret, totp.code_at(secret, step), now, after=step) is None  # replay
    assert totp.match_step(secret, "12345", now) is None and totp.match_step(secret, "abcdef", now) is None


def _login(client, otp=None):
    body = {"email": EMAIL, "password": PW}
    if otp is not None:
        body["otp"] = otp
    return client.post("/api/auth/login", json=body)


def _enable(client, headers):
    secret = client.post("/api/auth/2fa/setup", headers=headers).json()["secret"]
    raw = base64.b32decode(secret)
    code = totp.code_at(raw, int(time.time() // 30))
    r = client.post("/api/auth/2fa/enable", headers=headers, json={"code": code})
    assert r.status_code == 200, r.text
    return raw, r.json()["recovery_codes"], code


def test_full_two_factor_flow(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    assert client.get("/api/auth/2fa/status", headers=headers).json()["enabled"] is False
    assert _login(client).status_code == 200  # no 2FA yet
    raw, recovery, used_code = _enable(client, headers)
    assert len(recovery) == 8 and client.get("/api/auth/2fa/status", headers=headers).json()["recovery_codes_left"] == 8
    r = _login(client)
    assert r.status_code == 401 and "Two-factor code required" in r.text
    assert _login(client, "000000").status_code == 401
    assert _login(client, used_code).status_code == 401  # already used at enable time: replay refused
    nxt = totp.code_at(raw, int(time.time() // 30) + 1)
    assert _login(client, nxt).status_code == 200
    assert _login(client, nxt).status_code == 401  # same code twice
    # recovery code works once
    assert _login(client, recovery[0]).status_code == 200
    assert _login(client, recovery[0]).status_code == 401
    assert client.get("/api/auth/2fa/status", headers=headers).json()["recovery_codes_left"] == 7


def test_wrong_password_never_reveals_two_factor_state(identity_client):
    client, _ = identity_client
    _, headers = bootstrap(client)
    _enable(client, headers)
    r = client.post("/api/auth/login", json={"email": EMAIL, "password": "wrong password here"})
    assert r.status_code == 401 and "Two-factor" not in r.text


def test_enable_requires_setup_and_good_code(identity_client):
    client, _ = identity_client
    _, headers = bootstrap(client)
    assert client.post("/api/auth/2fa/enable", headers=headers, json={"code": "123456"}).status_code == 409
    client.post("/api/auth/2fa/setup", headers=headers)
    assert client.post("/api/auth/2fa/enable", headers=headers, json={"code": "000000"}).status_code == 400
    assert client.post("/api/auth/2fa/setup", headers=headers).status_code == 200  # setup can restart before enabling


def test_disable_needs_password_and_code(identity_client):
    client, _ = identity_client
    _, headers = bootstrap(client)
    raw, recovery, _ = _enable(client, headers)
    assert client.post("/api/auth/2fa/disable", headers=headers, json={"password": "nope", "code": recovery[1]}).status_code == 403
    assert client.post("/api/auth/2fa/disable", headers=headers, json={"password": PW, "code": "000000"}).status_code == 403
    assert client.post("/api/auth/2fa/disable", headers=headers, json={"password": PW, "code": recovery[1]}).status_code == 200
    assert _login(client).status_code == 200


def test_secret_is_not_stored_in_clear(identity_client):
    client, sessions = identity_client
    _, headers = bootstrap(client)
    secret = client.post("/api/auth/2fa/setup", headers=headers).json()["secret"]
    with sessions() as db:
        row = db.query(totp.UserTotp).one()
        assert secret not in row.secret_enc


def test_setup_returns_a_scannable_qr_matrix(identity_client):
    import segno
    from backend.tests.test_identity import bootstrap
    client, _ = identity_client
    _, headers = bootstrap(client)
    d = client.post("/api/auth/2fa/setup", headers=headers).json()
    rows = d["qr_matrix"]
    assert rows and all(len(r) == len(rows) and set(r) <= {"0", "1"} for r in rows)
    expected = ["".join("1" if c else "0" for c in row) for row in segno.make(d["otpauth_uri"], error="m", micro=False).matrix]
    assert rows == expected
    assert rows[0][:7] == "1111111" and rows[6][:7] == "1111111"  # top-left finder pattern
