from sqlalchemy import select, text

from backend.control_plane import audit_chain as chain
from backend.tests.test_identity import bootstrap


def _org(data):
    return data["organization"]["id"]


def test_chain_records_login_and_tool_runs_and_verifies(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = _org(data)
    client.post("/api/password/strength", json={"password": "abc"}, headers={**headers, "X-Organization-ID": org})
    events = client.get(f"/api/organizations/{org}/audit", headers=headers).json()["events"]
    assert any(e["action"] == "tool.run" and e["resource"] == "tool:/api/password/strength" for e in events)
    verdict = client.get(f"/api/organizations/{org}/audit/verify", headers=headers).json()
    assert verdict["ok"] is True and verdict["events_checked"] >= 2


def test_editing_a_row_is_detected(identity_client):
    client, sessions = identity_client
    data, headers = bootstrap(client)
    org = _org(data)
    client.post("/api/auth/login", json={"email": "owner@example.test", "password": "wrong wrong wrong"})
    client.post("/api/auth/login", json={"email": "owner@example.test", "password": "correct horse battery staple"})
    assert client.get(f"/api/organizations/{org}/audit/verify", headers=headers).json()["ok"] is True
    with sessions() as db:
        seqs = [r for r in db.scalars(select(chain.ChainEvent.seq).order_by(chain.ChainEvent.seq))]
        assert len(seqs) >= 3
        db.execute(text("UPDATE cs_audit_chain SET action='identity.nothing' WHERE seq=:s"), {"s": seqs[1]})
        db.commit()
    verdict = client.get(f"/api/organizations/{org}/audit/verify", headers=headers).json()
    assert verdict["ok"] is False and verdict["first_problem"]["seq"] == seqs[1]
    assert "edited" in verdict["first_problem"]["reason"]


def test_deleting_a_middle_row_is_detected_and_tail_removal_needs_expected_head(identity_client):
    client, sessions = identity_client
    data, headers = bootstrap(client)
    org = _org(data)
    for _ in range(3):
        client.post("/api/auth/login", json={"email": "owner@example.test", "password": "correct horse battery staple"})
    head = client.get(f"/api/organizations/{org}/audit/verify", headers=headers).json()["head"]
    with sessions() as db:
        seqs = list(db.scalars(select(chain.ChainEvent.seq).order_by(chain.ChainEvent.seq)))
        db.execute(text("DELETE FROM cs_audit_chain WHERE seq=:s"), {"s": seqs[-1]})  # newest row
        db.commit()
    plain = client.get(f"/api/organizations/{org}/audit/verify", headers=headers).json()
    assert plain["ok"] is True  # a shortened chain is still internally consistent
    pinned = client.get(f"/api/organizations/{org}/audit/verify", params={"expected_head": head}, headers=headers).json()
    assert pinned["ok"] is False
    with sessions() as db:
        seqs = list(db.scalars(select(chain.ChainEvent.seq).order_by(chain.ChainEvent.seq)))
        db.execute(text("DELETE FROM cs_audit_chain WHERE seq=:s"), {"s": seqs[1]})
        db.commit()
    assert client.get(f"/api/organizations/{org}/audit/verify", headers=headers).json()["ok"] is False


def test_audit_requires_admin_role_and_membership(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = _org(data)
    assert client.get(f"/api/organizations/{org}/audit").status_code == 401
    viewer = client.post(f"/api/organizations/{org}/members", headers=headers, json={
        "email": "viewer@example.test", "display_name": "V", "role": "viewer", "password": "correct horse battery staple"})
    assert viewer.status_code == 201, viewer.text
    token = client.post("/api/auth/login", json={"email": "viewer@example.test",
                                                  "password": "correct horse battery staple"}).json()["access_token"]
    assert client.get(f"/api/organizations/{org}/audit", headers={"Authorization": f"Bearer {token}"}).status_code == 403


def test_client_events_whitelist_and_logging(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = _org(data)
    assert client.post("/api/audit/client-event", json={"action": "drop.table"}).status_code == 400
    ok = client.post("/api/audit/client-event", json={"action": "report.export.csv", "detail": "3 items"},
                     headers={**headers, "X-Organization-ID": org})
    assert ok.status_code == 202
    events = client.get(f"/api/organizations/{org}/audit", headers=headers).json()["events"]
    assert any(e["action"] == "report.export.csv" and e["detail"] == "3 items" for e in events)


def test_forged_org_header_does_not_write_into_another_org(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    client.post("/api/audit/client-event", json={"action": "report.print"},
                headers={**headers, "X-Organization-ID": "00000000-0000-0000-0000-000000000000"})
    org = _org(data)
    events = client.get(f"/api/organizations/{org}/audit", headers=headers).json()["events"]
    assert not any(e["action"] == "report.print" for e in events)


def test_sign_in_is_visible_in_the_organization_log(identity_client):
    client, _ = identity_client
    data, headers = bootstrap(client)
    org = _org(data)
    client.post("/api/auth/login", json={"email": "owner@example.test", "password": "correct horse battery staple"})
    events = client.get(f"/api/organizations/{org}/audit", headers=headers).json()["events"]
    assert any(e["action"] == "identity.login" for e in events)
