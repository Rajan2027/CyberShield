"""Role assignment and job/result read endpoints (audit FA-01, FA-02)."""
import time

from backend.agent.protocol import sign_agent_payload
from backend.tests.test_agent_runtime import auth, setup_agent

NEW = {"email": "analyst@example.test", "password": "another long password 1", "display_name": "A", "role": "analyst"}


def bearer(client, email, password):
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_owner_creates_member_who_can_log_in_and_is_audited(runtime_client):
    org, headers, *_ = setup_agent(runtime_client)
    created = runtime_client.post(f"/api/organizations/{org}/members", headers=headers, json=NEW)
    assert created.status_code == 201 and created.json()["role"] == "analyst"
    assert bearer(runtime_client, NEW["email"], NEW["password"])
    members = runtime_client.get(f"/api/organizations/{org}/members", headers=headers).json()["members"]
    assert sorted(m["role"] for m in members) == ["analyst", "owner"]
    actions = [e["action"] for e in runtime_client.get(f"/api/organizations/{org}/audit-events", headers=headers).json()["events"]]
    assert "identity.member_created" in actions
    assert runtime_client.post(f"/api/organizations/{org}/members", headers=headers, json=NEW).status_code == 409


def test_admin_cannot_create_admins_and_analyst_cannot_create_anyone(runtime_client):
    org, headers, *_ = setup_agent(runtime_client)
    admin = dict(NEW, email="admin@example.test", role="admin")
    runtime_client.post(f"/api/organizations/{org}/members", headers=headers, json=admin)
    admin_headers = bearer(runtime_client, admin["email"], admin["password"])
    other = dict(NEW, email="x@example.test", role="admin")
    assert runtime_client.post(f"/api/organizations/{org}/members", headers=admin_headers, json=other).status_code == 403
    ok = dict(NEW, email="y@example.test", role="viewer")
    assert runtime_client.post(f"/api/organizations/{org}/members", headers=admin_headers, json=ok).status_code == 201
    runtime_client.post(f"/api/organizations/{org}/members", headers=headers, json=NEW)
    analyst_headers = bearer(runtime_client, NEW["email"], NEW["password"])
    assert runtime_client.post(f"/api/organizations/{org}/members", headers=analyst_headers, json=ok).status_code == 403
    assert runtime_client.post(f"/api/organizations/{org}/members", headers=headers,
                               json=dict(NEW, email="bad", role="owner")).status_code == 422


def test_role_change_is_owner_only_and_last_owner_is_protected(runtime_client):
    org, headers, *_ = setup_agent(runtime_client)
    created = runtime_client.post(f"/api/organizations/{org}/members", headers=headers, json=NEW).json()
    me = runtime_client.get("/api/auth/me", headers=headers).json()
    owner_id = me["user"]["id"] if "user" in me else me["id"]
    url = f"/api/organizations/{org}/members/{created['user_id']}"
    assert runtime_client.patch(url, headers=headers, json={"role": "admin"}).json()["previous_role"] == "analyst"
    admin_headers = bearer(runtime_client, NEW["email"], NEW["password"])
    assert runtime_client.patch(url, headers=admin_headers, json={"role": "owner"}).status_code == 403
    self_url = f"/api/organizations/{org}/members/{owner_id}"
    assert runtime_client.patch(self_url, headers=headers, json={"role": "viewer"}).status_code == 409
    assert runtime_client.patch(url, headers=headers, json={"role": "owner"}).status_code == 200
    assert runtime_client.patch(self_url, headers=headers, json={"role": "viewer"}).status_code == 200
    assert runtime_client.patch(f"/api/organizations/{org}/members/nope", headers=bearer(
        runtime_client, NEW["email"], NEW["password"]), json={"role": "viewer"}).status_code == 404
    assert runtime_client.patch(url, headers=headers, json={"role": "root"}).status_code in (403, 422)


def test_job_history_and_result_are_readable_and_tenant_scoped(runtime_client):
    org, headers, aid, private = setup_agent(runtime_client)
    issued = runtime_client.post(f"/api/organizations/{org}/agents/{aid}/jobs", headers=headers,
                                 json={"capability": "logsift.analyze", "payload": {"source": "local-file", "max_bytes": 1024}})
    job_id = issued.json()["job"]["job_id"]
    listing = runtime_client.get(f"/api/organizations/{org}/agents/{aid}/jobs", headers=headers).json()["jobs"]
    assert [j["id"] for j in listing] == [job_id] and listing[0]["status"] == "issued" and "result" not in listing[0]
    runtime_client.post(f"/api/agents/{aid}/jobs/next", json=auth(private, aid))
    result = {"agent_id": aid, "job_id": job_id, "status": "succeeded", "output": {"alert_count": 3},
              "nonce": "r" * 48, "timestamp": int(time.time())}
    result["signature"] = sign_agent_payload(private, result)
    assert runtime_client.post(f"/api/agents/{aid}/jobs/result", json=result).status_code == 200
    detail = runtime_client.get(f"/api/organizations/{org}/jobs/{job_id}", headers=headers).json()
    assert detail["status"] == "succeeded" and detail["result"] == {"alert_count": 3}
    assert runtime_client.get(f"/api/organizations/{org}/agents/{aid}/jobs?status=failed", headers=headers).json()["jobs"] == []
    assert runtime_client.get(f"/api/organizations/{org}/jobs/{'0' * 8}-0000-0000-0000-{'0' * 12}", headers=headers).status_code == 404


def test_viewer_cannot_read_jobs_and_other_org_cannot_see_them(runtime_client):
    org, headers, aid, private = setup_agent(runtime_client)
    issued = runtime_client.post(f"/api/organizations/{org}/agents/{aid}/jobs", headers=headers,
                                 json={"capability": "logsift.analyze", "payload": {"source": "local-file", "max_bytes": 1024}})
    job_id = issued.json()["job"]["job_id"]
    runtime_client.post(f"/api/organizations/{org}/members", headers=headers, json=dict(NEW, role="viewer"))
    viewer = bearer(runtime_client, NEW["email"], NEW["password"])
    assert runtime_client.get(f"/api/organizations/{org}/jobs/{job_id}", headers=viewer).status_code == 403
    other = runtime_client.post("/api/organizations", headers=headers, json={"name": "Second Org"})
    assert other.status_code == 201, other.text
    other_id = other.json().get("id") or other.json()["organization"]["id"]
    assert runtime_client.get(f"/api/organizations/{other_id}/jobs/{job_id}", headers=headers).status_code == 404
