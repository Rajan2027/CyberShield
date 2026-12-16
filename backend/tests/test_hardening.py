"""Regression tests for audit findings DB-01, SEC-01 and SEC-02."""
import time
from datetime import datetime, timezone

from pathlib import Path

import pytest

from backend.control_plane import identity as ident
from backend.tests.test_identity import bootstrap

BODY = {"email": "o@example.test", "password": "correct horse battery staple",
        "display_name": "O", "organization_name": "Org"}


@pytest.fixture(params=["UTC", "Asia/Calcutta", "America/New_York", "Pacific/Auckland"])
def host_timezone(request, monkeypatch):
    """Run the test with the process time zone changed (DB-01 regression)."""
    if not hasattr(time, "tzset"):
        pytest.skip("time.tzset is unavailable on this platform")
    monkeypatch.setenv("TZ", request.param)
    time.tzset()
    yield request.param
    monkeypatch.undo()
    time.tzset()


def test_session_is_valid_immediately_in_any_host_timezone(identity_client, host_timezone):
    client, _ = identity_client
    _, headers = bootstrap(client)
    assert client.get("/api/auth/me", headers=headers).status_code == 200


def test_as_utc_pins_naive_values_to_utc():
    naive = datetime(2026, 11, 26, 12, 0, 0)
    assert ident._as_utc(naive).tzinfo is timezone.utc
    aware = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)
    assert ident._as_utc(aware) is aware


@pytest.mark.parametrize("value", ["production", "prod", "Prod ", "productoin", "staging", ""])
def test_unknown_environment_values_fail_closed(monkeypatch, value):
    monkeypatch.setattr(ident, "ENVIRONMENT", value)
    assert ident.is_production() is True


@pytest.mark.parametrize("value", ["development", "dev", "local", "test", "testing"])
def test_explicit_development_values_relax_production_controls(monkeypatch, value):
    monkeypatch.setattr(ident, "ENVIRONMENT", value)
    assert ident.is_production() is False


def test_production_bootstrap_requires_operator_token(identity_client, monkeypatch):
    client, _ = identity_client
    monkeypatch.setattr(ident, "ENVIRONMENT", "production")
    monkeypatch.delenv("CYBERSHIELD_BOOTSTRAP_TOKEN", raising=False)
    assert client.post("/api/setup/bootstrap", json=BODY).status_code == 503
    monkeypatch.setenv("CYBERSHIELD_BOOTSTRAP_TOKEN", "x" * 32)
    assert client.post("/api/setup/bootstrap", json=BODY).status_code == 403
    wrong = client.post("/api/setup/bootstrap", json=BODY, headers={"X-Bootstrap-Token": "y" * 32})
    assert wrong.status_code == 403
    ok = client.post("/api/setup/bootstrap", json=BODY, headers={"X-Bootstrap-Token": "x" * 32})
    assert ok.status_code == 201, ok.text


# ---------------------------------------------------------------- SEC-03
@pytest.fixture
def clean_throttle():
    yield  # the throttle lives in the per-test database; nothing to reset


def _login(client, password):
    return client.post("/api/auth/login", json={"email": BODY["email"], "password": password})


def test_repeated_failed_logins_are_throttled_and_audited(identity_client, clean_throttle, monkeypatch):
    client, sessions = identity_client
    monkeypatch.setattr(ident, "LOGIN_MAX_FAILURES", 3)
    bootstrap(client, email=BODY["email"])
    for _ in range(3):
        assert _login(client, "wrong password here").status_code == 401
    blocked = _login(client, "wrong password here")
    assert blocked.status_code == 429 and "Retry-After" in blocked.headers
    # Even the correct password is refused while throttled (no oracle for guessing).
    assert _login(client, BODY["password"]).status_code == 429
    with sessions() as db:
        actions = [a.action for a in db.query(ident.AuditEvent).all()]
    assert actions.count("identity.login_failed") == 3
    assert "identity.login_throttled" in actions


def test_unknown_email_failures_are_audited_without_account_id(identity_client, clean_throttle):
    client, sessions = identity_client
    bootstrap(client, email=BODY["email"])
    assert client.post("/api/auth/login", json={"email": "nobody@example.test", "password": "x" * 12}).status_code == 401
    with sessions() as db:
        event = db.query(ident.AuditEvent).filter_by(action="identity.login_failed").one()
    assert event.actor_user_id is None


def test_successful_login_resets_the_account_counter(identity_client, clean_throttle, monkeypatch):
    client, sessions = identity_client
    monkeypatch.setattr(ident, "LOGIN_MAX_FAILURES", 3)
    bootstrap(client, email=BODY["email"])
    assert _login(client, "wrong password here").status_code == 401
    assert _login(client, BODY["password"]).status_code == 200
    with sessions() as db:
        remaining = db.query(ident.LoginFailure).all()
    assert len(remaining) == 1  # only the per-IP record is left; the per-account counter was cleared


def test_throttle_survives_a_restart_and_stores_no_plaintext(identity_client, monkeypatch):
    client, sessions = identity_client
    monkeypatch.setattr(ident, "LOGIN_MAX_FAILURES", 2)
    bootstrap(client, email=BODY["email"])
    for _ in range(2):
        assert _login(client, "wrong password here").status_code == 401
    # a "restart" discards all process memory; the state is only in the database
    assert _login(client, BODY["password"]).status_code == 429
    with sessions() as db:
        rows = db.query(ident.LoginFailure).all()
    assert rows and all(len(r.key_hash) == 64 and BODY["email"] not in r.key_hash for r in rows)


# ------------------------------------------------------- DB-02 / DB-03
def test_resolve_database_url_anchors_relative_sqlite_paths():
    resolved = ident.resolve_database_url("sqlite:///./data/x.db")
    path = resolved.removeprefix("sqlite:///")  # POSIX: "/abs/..." (four slashes); Windows: "D:/abs/..."
    assert Path(path).is_absolute() and resolved.endswith("/data/x.db")
    assert ident.resolve_database_url("sqlite:///:memory:") == "sqlite:///:memory:"
    assert ident.resolve_database_url("sqlite:////abs/path.db") == "sqlite:////abs/path.db"
    assert ident.resolve_database_url("postgresql+psycopg://u@h/db") == "postgresql+psycopg://u@h/db"


def test_sqlite_connections_enforce_foreign_keys_and_busy_timeout():
    with ident.engine.connect() as conn:
        assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert conn.exec_driver_sql("PRAGMA busy_timeout").scalar() == 5000
