import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.main import app
from backend.control_plane import identity as ident
from backend.control_plane.agents import Agent, AgentJob, control_plane_public_key
from backend.agent.protocol import generate_agent_keypair, sign_agent_payload, verify_signed_job
from backend.agent.policy import validate_capability_payload


@pytest.fixture
def agent_client(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    ident.Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    monkeypatch.setattr(ident, "SessionLocal", sessions)
    with TestClient(app) as client:
        yield client, sessions
    ident.Base.metadata.drop_all(engine)
    engine.dispose()


def bootstrap(client):
    response = client.post("/api/setup/bootstrap", json={
        "email": "agent-owner@example.test", "password": "a sufficiently long test password",
        "display_name": "Agent Owner", "organization_name": "Agent Test Org",
    })
    assert response.status_code == 201, response.text
    result = response.json()
    return result["organization"]["id"], {"Authorization": f"Bearer {result['access_token']}"}


def enroll(client, org_id, headers):
    token_response = client.post(f"/api/organizations/{org_id}/agents/enrollment-tokens",
                                 json={"expires_in_minutes": 15}, headers=headers)
    assert token_response.status_code == 201, token_response.text
    private_key, public_key = generate_agent_keypair()
    enrolled = client.post("/api/agents/enroll", json={
        "token": token_response.json()["token"], "name": "Branch Office Agent", "public_key": public_key,
    })
    assert enrolled.status_code == 201, enrolled.text
    return enrolled.json()["agent_id"], private_key, public_key, token_response.json()["token"]


def test_enrollment_token_is_single_use_and_private_key_is_not_returned(agent_client):
    client, sessions = agent_client
    org_id, headers = bootstrap(client)
    agent_id, private_key, public_key, raw_token = enroll(client, org_id, headers)
    assert private_key not in client.get(f"/api/organizations/{org_id}/agents", headers=headers).text
    replay = client.post("/api/agents/enroll", json={
        "token": raw_token, "name": "Second Agent", "public_key": public_key,
    })
    assert replay.status_code == 401
    with sessions() as db:
        agent = db.get(Agent, agent_id)
        assert agent.public_key == public_key
        assert raw_token not in agent.public_key


def test_signed_heartbeat_and_nonce_replay_protection(agent_client):
    client, _ = agent_client
    org_id, headers = bootstrap(client)
    agent_id, private_key, _, _ = enroll(client, org_id, headers)
    signed = {"agent_id": agent_id, "nonce": "a" * 48, "timestamp": int(time.time()),
              "agent_version": "0.3.0"}
    payload = {**signed, "signature": sign_agent_payload(private_key, signed)}
    first = client.post(f"/api/agents/{agent_id}/heartbeat", json=payload)
    assert first.status_code == 200, first.text
    replay = client.post(f"/api/agents/{agent_id}/heartbeat", json=payload)
    assert replay.status_code == 409


def test_heartbeat_rejects_bad_signature_and_stale_timestamp(agent_client):
    client, _ = agent_client
    org_id, headers = bootstrap(client)
    agent_id, _, _, _ = enroll(client, org_id, headers)
    payload = {"nonce": "b" * 48, "timestamp": int(time.time()), "agent_version": "0.3.0",
               "signature": "A" * 86}
    assert client.post(f"/api/agents/{agent_id}/heartbeat", json=payload).status_code == 401
    payload["timestamp"] = int(time.time()) - 600
    assert client.post(f"/api/agents/{agent_id}/heartbeat", json=payload).status_code == 401


def test_signed_job_bound_to_agent_and_org_and_expiry(agent_client):
    client, sessions = agent_client
    org_id, headers = bootstrap(client)
    agent_id, _, _, _ = enroll(client, org_id, headers)
    response = client.post(f"/api/organizations/{org_id}/agents/{agent_id}/jobs", headers=headers,
                           json={"capability": "logsift.analyze",
                                 "payload": {"source": "local-file", "max_bytes": 1024},
                                 "expires_in_seconds": 120})
    assert response.status_code == 201, response.text
    envelope = response.json()["job"]
    verified = verify_signed_job(envelope, control_plane_public_key(), expected_agent_id=agent_id,
                                 expected_organization_id=org_id)
    assert verified["capability"] == "logsift.analyze"
    with sessions() as db:
        assert db.get(AgentJob, envelope["job_id"]) is not None
    with pytest.raises(ValueError, match="not addressed"):
        verify_signed_job(envelope, control_plane_public_key(), expected_agent_id="wrong-agent",
                          expected_organization_id=org_id)
    with pytest.raises(ValueError, match="not currently valid"):
        verify_signed_job(envelope, control_plane_public_key(), expected_agent_id=agent_id,
                          expected_organization_id=org_id, now=envelope["expires_at"] + 1)


def test_job_api_rejects_shell_and_public_scan_targets(agent_client):
    client, _ = agent_client
    org_id, headers = bootstrap(client)
    agent_id, _, _, _ = enroll(client, org_id, headers)
    shell = client.post(f"/api/organizations/{org_id}/agents/{agent_id}/jobs", headers=headers,
                        json={"capability": "logsift.analyze",
                              "payload": {"source": "local-file", "max_bytes": 1000, "command": "whoami"}})
    assert shell.status_code == 422
    public_scan = client.post(f"/api/organizations/{org_id}/agents/{agent_id}/jobs", headers=headers,
                              json={"capability": "netscan.scan",
                                    "payload": {"targets": ["8.8.8.8"], "ports": "443",
                                                "authorization_ref": "ticket-123"}})
    assert public_scan.status_code == 422


def test_revoked_agent_cannot_heartbeat_or_receive_jobs(agent_client):
    client, _ = agent_client
    org_id, headers = bootstrap(client)
    agent_id, private_key, _, _ = enroll(client, org_id, headers)
    revoked = client.post(f"/api/organizations/{org_id}/agents/{agent_id}/revoke", headers=headers)
    assert revoked.status_code == 200
    signed = {"agent_id": agent_id, "nonce": "c" * 48, "timestamp": int(time.time()),
              "agent_version": "0.3.0"}
    payload = {**signed, "signature": sign_agent_payload(private_key, signed)}
    assert client.post(f"/api/agents/{agent_id}/heartbeat", json=payload).status_code == 404
    job = client.post(f"/api/organizations/{org_id}/agents/{agent_id}/jobs", headers=headers,
                      json={"capability": "logsift.analyze",
                            "payload": {"source": "local-file", "max_bytes": 1024}})
    assert job.status_code == 404


def test_local_policy_rejects_unknown_capability_and_shell_fields():
    with pytest.raises(ValueError):
        validate_capability_payload("shell.exec", {"command": "id"})
    with pytest.raises(ValueError):
        validate_capability_payload("logsift.analyze", {"source": "local-file", "max_bytes": 100,
                                                          "script": "print(1)"})
    assert validate_capability_payload("logsift.analyze", {"source": "local-file", "max_bytes": 100})


def test_agent_enrollment_and_heartbeat_are_signature_gated_in_production(agent_client, monkeypatch):
    client, _ = agent_client
    org_id, headers = bootstrap(client)
    monkeypatch.setattr(ident, "ENVIRONMENT", "production")
    agent_id, private_key, _, _ = enroll(client, org_id, headers)
    signed = {"agent_id": agent_id, "nonce": "d" * 48, "timestamp": int(time.time()),
              "agent_version": "0.3.0"}
    payload = {**signed, "signature": sign_agent_payload(private_key, signed)}
    assert client.post(f"/api/agents/{agent_id}/heartbeat", json=payload).status_code == 200


def test_agent_operations_are_tenant_scoped(agent_client):
    client, _ = agent_client
    org_id, headers = bootstrap(client)
    agent_id, _, _, _ = enroll(client, org_id, headers)
    other_org = client.post("/api/organizations", headers=headers, json={"name": "Other Tenant"}).json()
    response = client.post(f"/api/organizations/{other_org['id']}/agents/{agent_id}/jobs", headers=headers,
                           json={"capability": "logsift.analyze",
                                 "payload": {"source": "local-file", "max_bytes": 1024}})
    assert response.status_code == 404


def test_production_requires_configured_agent_signing_key(monkeypatch):
    import base64
    from backend.control_plane import agents as agent_service
    monkeypatch.setenv("CYBERSHIELD_ENV", "production")
    monkeypatch.delenv("CYBERSHIELD_AGENT_SIGNING_KEY", raising=False)
    with pytest.raises(RuntimeError, match="required in production"):
        agent_service.control_plane_public_key()
    monkeypatch.setenv("CYBERSHIELD_AGENT_SIGNING_KEY", base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("="))
    assert len(agent_service.control_plane_public_key()) > 30
