"""Validate REAL API traffic against the implemented wire contracts (audit API-01/API-02)."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from backend.agent.policy import CAPABILITIES
from backend.tests.test_agent_client import make_client
from backend.tests.test_agent_runtime import auth, setup_agent

DIR = Path(__file__).resolve().parents[2] / "contracts" / "control-plane-agent" / "v1"


def _registry():
    resources = [(p.name, Resource.from_contents(json.loads(p.read_text()))) for p in DIR.glob("*.schema.json")]
    return Registry().with_resources(resources)


def validator(name):
    schema = json.loads((DIR / f"{name}.schema.json").read_text())
    return Draft202012Validator(schema, registry=_registry(), format_checker=FormatChecker())


def test_all_v1_schemas_are_valid():
    for path in DIR.glob("*.schema.json"):
        Draft202012Validator.check_schema(json.loads(path.read_text()))


def test_capability_enum_matches_the_policy_module():
    schema = json.loads((DIR / "job-envelope.schema.json").read_text())
    assert set(schema["properties"]["capability"]["enum"]) == set(CAPABILITIES)


def test_real_claim_flow_conforms(runtime_client, tmp_path):
    org, headers, aid, private = setup_agent(runtime_client)
    idle = runtime_client.post(f"/api/agents/{aid}/jobs/next", json=auth(private, aid))
    validator("claim-request").validate(auth(private, aid))
    validator("claim-response").validate(idle.json())
    runtime_client.post(f"/api/organizations/{org}/agents/{aid}/jobs", headers=headers,
                        json={"capability": "logsift.analyze", "payload": {"source": "local-file", "max_bytes": 1024}})
    claimed = runtime_client.post(f"/api/agents/{aid}/jobs/next", json=auth(private, aid)).json()
    assert claimed["status"] == "claimed"
    validator("claim-response").validate(claimed)
    validator("job-envelope").validate(claimed["job"])


def test_real_agent_requests_conform(runtime_client, tmp_path, monkeypatch):
    org, headers, aid, private = setup_agent(runtime_client)
    pin = runtime_client.get("/api/agents/signing-key").json()["public_key"]
    agent = make_client(runtime_client, tmp_path, aid, org, private, pin)
    runtime_client.post(f"/api/organizations/{org}/agents/{aid}/jobs", headers=headers,
                        json={"capability": "logsift.analyze", "payload": {"source": "local-file", "max_bytes": 1024}})
    seen = {}
    original = runtime_client.post

    def spy(url, *a, **kw):
        if "json" in kw:
            seen[url.rsplit("/", 1)[-1]] = kw["json"]
        return original(url, *a, **kw)
    monkeypatch.setattr(runtime_client, "post", spy)
    agent.heartbeat()
    agent.poll_once()
    validator("heartbeat").validate(seen["heartbeat"])
    validator("claim-request").validate(seen["next"])
    validator("result").validate(seen["result"])


def test_schemas_reject_malformed_documents():
    assert not validator("job-envelope").is_valid({"capability": "shell.exec"})
    assert not validator("result").is_valid({"status": "succeeded"})
    assert not validator("claim-response").is_valid({"status": "claimed", "job": None})
