"""Job expiry is a persisted, indexed column enforced at claim and result time."""
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import update

from backend.agent.protocol import sign_agent_payload
from backend.control_plane import identity as ident
from backend.control_plane.agents import AgentJob
from backend.tests.test_agent_runtime import auth, setup_agent

PAYLOAD = {"capability": "logsift.analyze", "payload": {"source": "local-file", "max_bytes": 1024}}


def _issue(client, org, headers, aid, seconds=300):
    r = client.post(f"/api/organizations/{org}/agents/{aid}/jobs", headers=headers, json=dict(PAYLOAD, expires_in_seconds=seconds))
    assert r.status_code == 201, r.text
    return r.json()["job"]


def _set_expiry(job_id, when):
    with ident.SessionLocal() as db:
        db.execute(update(AgentJob).where(AgentJob.id == job_id).values(expires_at=when))
        db.commit()


def test_expiry_is_persisted_and_exposed(runtime_client):
    org, headers, aid, _ = setup_agent(runtime_client)
    job = _issue(runtime_client, org, headers, aid, 600)
    view = runtime_client.get(f"/api/organizations/{org}/jobs/{job['job_id']}", headers=headers).json()
    assert datetime.fromisoformat(view["expires_at"]).replace(tzinfo=timezone.utc).timestamp() == job["expires_at"]


def test_expired_unclaimed_job_is_not_handed_out(runtime_client):
    org, headers, aid, private = setup_agent(runtime_client)
    job = _issue(runtime_client, org, headers, aid)
    _set_expiry(job["job_id"], datetime.now(timezone.utc) - timedelta(seconds=1))
    assert runtime_client.post(f"/api/agents/{aid}/jobs/next", json=auth(private, aid)).json()["status"] == "idle"
    status = runtime_client.get(f"/api/organizations/{org}/jobs/{job['job_id']}", headers=headers).json()["status"]
    assert status == "expired"


def test_result_after_expiry_and_grace_is_rejected(runtime_client):
    org, headers, aid, private = setup_agent(runtime_client)
    job = _issue(runtime_client, org, headers, aid)
    assert runtime_client.post(f"/api/agents/{aid}/jobs/next", json=auth(private, aid)).json()["status"] == "claimed"
    _set_expiry(job["job_id"], datetime.now(timezone.utc) - timedelta(hours=1))
    result = {"agent_id": aid, "job_id": job["job_id"], "status": "succeeded", "output": {}, "nonce": "e" * 48,
              "timestamp": int(time.time())}
    result["signature"] = sign_agent_payload(private, result)
    assert runtime_client.post(f"/api/agents/{aid}/jobs/result", json=result).status_code == 409
    assert runtime_client.get(f"/api/organizations/{org}/jobs/{job['job_id']}", headers=headers).json()["status"] == "expired"
