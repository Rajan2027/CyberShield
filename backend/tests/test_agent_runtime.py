import time
import pytest
from backend.control_plane import identity as ident
from backend.agent.protocol import generate_agent_keypair, sign_agent_payload


def setup_agent(client):
    boot = client.post("/api/setup/bootstrap", json={"email":"runtime@test.invalid", "password":"a long test password 123", "display_name":"Owner", "organization_name":"Runtime Org"}).json()
    headers={"Authorization":f"Bearer {boot['access_token']}"}; org=boot["organization"]["id"]
    token=client.post(f"/api/organizations/{org}/agents/enrollment-tokens",json={},headers=headers).json()["token"]
    private, public=generate_agent_keypair()
    agent=client.post("/api/agents/enroll",json={"token":token,"name":"Runtime Agent","public_key":public}).json()
    return org, headers, agent["agent_id"], private

def auth(private, agent_id):
    body={"agent_id":agent_id,"nonce":"n"+str(time.time_ns()).ljust(40,"0"),"timestamp":int(time.time())}
    return {"nonce":body["nonce"],"timestamp":body["timestamp"],"signature":sign_agent_payload(private,body)}

def test_agent_claim_and_signed_result_lifecycle(runtime_client):
    client=runtime_client; org, headers, aid, private=setup_agent(client)
    issued=client.post(f"/api/organizations/{org}/agents/{aid}/jobs",headers=headers,json={"capability":"logsift.analyze","payload":{"source":"local-file","max_bytes":1024}})
    assert issued.status_code==201, issued.text
    claim=client.post(f"/api/agents/{aid}/jobs/next",json=auth(private,aid))
    assert claim.status_code==200 and claim.json()["status"]=="claimed"
    job=claim.json()["job"]; assert job["job_id"]==issued.json()["job"]["job_id"]
    result={"agent_id":aid,"job_id":job["job_id"],"status":"succeeded","output":{"alert_count":0},"nonce":"r"*48,"timestamp":int(time.time())}
    result["signature"]=sign_agent_payload(private,result)
    posted=client.post(f"/api/agents/{aid}/jobs/result",json=result)
    assert posted.status_code==200, posted.text
    replay=client.post(f"/api/agents/{aid}/jobs/result",json=result)
    assert replay.status_code==409

def test_agent_claim_replay_and_no_duplicate_claim(runtime_client):
    client=runtime_client; org, headers, aid, private=setup_agent(client)
    client.post(f"/api/organizations/{org}/agents/{aid}/jobs",headers=headers,json={"capability":"logsift.analyze","payload":{"source":"local-file","max_bytes":1024}})
    request=auth(private,aid)
    assert client.post(f"/api/agents/{aid}/jobs/next",json=request).status_code==200
    assert client.post(f"/api/agents/{aid}/jobs/next",json=request).status_code==409
    assert client.post(f"/api/agents/{aid}/jobs/next",json=auth(private,aid)).json()=={"job":None,"status":"idle"}

def test_worker_rejects_missing_staged_input(tmp_path):
    from backend.agent.worker import execute_capability
    job={"job_id":"3f2b8c1e-5d4a-4e6b-9a7c-1d2e3f4a5b6c","capability":"logsift.analyze","payload":{"source":"local-file","max_bytes":1024}}
    with pytest.raises(ValueError,match="No locally staged"):
        execute_capability(job,tmp_path)

def test_signed_agent_job_routes_are_available_behind_production_tenant_guard(runtime_client, monkeypatch):
    client=runtime_client; org, headers, aid, private=setup_agent(client)
    client.post(f"/api/organizations/{org}/agents/{aid}/jobs",headers=headers,json={"capability":"logsift.analyze","payload":{"source":"local-file","max_bytes":1024}})
    monkeypatch.setattr(ident, "ENVIRONMENT", "production")
    response=client.post(f"/api/agents/{aid}/jobs/next",json=auth(private,aid))
    assert response.status_code==200, response.text
