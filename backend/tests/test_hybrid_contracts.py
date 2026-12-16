"""Phase 1 contract tests for the hybrid control-plane/agent boundary."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "contracts" / "control-plane-agent"


def load_schema(name: str) -> dict:
    return json.loads((CONTRACTS / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", ["job.schema.json", "result.schema.json", "policy.schema.json"])
def test_contract_schema_is_valid(name: str) -> None:
    schema = load_schema(name)
    Draft202012Validator.check_schema(schema)


def test_job_contract_requires_signed_bounded_operation() -> None:
    schema = load_schema("job.schema.json")
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    valid = {
        "envelope": {
            "job_id": "a7a20b64-6b2a-4b47-a4f9-88b1e1e1c0a1",
            "organization_id": "b7a20b64-6b2a-4b47-a4f9-88b1e1e1c0a1",
            "agent_id": "c7a20b64-6b2a-4b47-a4f9-88b1e1e1c0a1",
            "issued_at": "2026-11-24T10:00:00Z",
            "expires_at": "2026-11-24T10:05:00Z",
            "policy_version": 1,
            "operation": "logsift.auth",
            "arguments": {"source_ref": "local://auth.log"},
            "approval_id": None,
            "idempotency_key": "job-unique-key-000001",
        },
        "signature": {
            "algorithm": "Ed25519",
            "key_id": "control-plane-signing-2026-01",
            "value": "A" * 86,
        },
    }
    assert validator.is_valid(valid)

    arbitrary_command = json.loads(json.dumps(valid))
    arbitrary_command["envelope"]["operation"] = "shell.exec"
    assert not validator.is_valid(arbitrary_command)

    unsigned = json.loads(json.dumps(valid))
    del unsigned["signature"]
    assert not validator.is_valid(unsigned)


def test_policy_contract_forbids_exporting_restricted_data() -> None:
    schema = load_schema("policy.schema.json")
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    policy = {
        "organization_id": "b7a20b64-6b2a-4b47-a4f9-88b1e1e1c0a1",
        "version": 1,
        "issued_at": "2026-11-24T10:00:00Z",
        "expires_at": "2026-11-25T10:00:00Z",
        "allowed_operations": ["logsift.auth"],
        "allowed_targets": [],
        "data_export": {"D0": True, "D1": True, "D2": False, "D3": False},
        "limits": {
            "max_concurrent_jobs": 2,
            "max_runtime_seconds": 300,
            "max_upload_bytes": 10485760,
            "max_findings": 1000,
        },
    }
    assert validator.is_valid(policy)
    policy["data_export"]["D3"] = True
    assert not validator.is_valid(policy)


def test_hybrid_architecture_documents_exist() -> None:
    required = [
        ROOT / "docs/architecture/overview.md",
        ROOT / "docs/architecture/threat-model.md",
        ROOT / "docs/architecture/data-classification.md",
        ROOT / "docs/architecture/deployment-model.md",
        ROOT / "docs/architecture/decisions/ADR-001-hybrid-control-plane-agent.md",
    ]
    assert all(path.is_file() and path.stat().st_size > 500 for path in required)
