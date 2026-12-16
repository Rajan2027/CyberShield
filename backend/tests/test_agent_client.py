"""End-to-end and unit tests for the agent runtime (client, CLI, storage, worker, signing-key pinning)."""
import json
import os
import sys
import types
import uuid

import pytest

from backend.agent import cli, storage, worker
from backend.agent.client import AgentClient
from backend.agent.policy import ENABLED_CAPABILITIES
from backend.control_plane import agents as agents_mod
from backend.tests.test_agent_runtime import setup_agent


def make_client(http, tmp_path, aid, org, private, pin):
    """Build an AgentClient without touching the OS keyring or the network."""
    agent = object.__new__(AgentClient)
    agent.config = {"signing_key_pin": pin}
    agent.agent_id, agent.org_id, agent.private_key = aid, org, private
    agent.base_url = "http://testserver"
    agent.data_dir = tmp_path
    (tmp_path / "inputs").mkdir(exist_ok=True)
    agent.client = http
    agent.public_key = agent._pinned_signing_key()
    return agent


def issue(http, headers, org, aid, capability, payload):
    r = http.post(f"/api/organizations/{org}/agents/{aid}/jobs", headers=headers,
                  json={"capability": capability, "payload": payload})
    return r


# --------------------------------------------------------- pinning (AR-05)
def test_pin_accepts_matching_key_and_rejects_substituted_key(runtime_client, tmp_path):
    org, headers, aid, private = setup_agent(runtime_client)
    pin = runtime_client.get("/api/agents/signing-key").json()["public_key"]
    assert make_client(runtime_client, tmp_path, aid, org, private, pin).public_key == pin
    with pytest.raises(RuntimeError, match="does not match the pinned key"):
        make_client(runtime_client, tmp_path, aid, org, private, "A" * 43)


def test_missing_pin_fails_closed(runtime_client, tmp_path):
    org, headers, aid, private = setup_agent(runtime_client)
    with pytest.raises(RuntimeError, match="No signing-key pin"):
        make_client(runtime_client, tmp_path, aid, org, private, None)


# ----------------------------------------------------------- full job flow
def test_agent_runs_signed_log_job_end_to_end_and_cleans_staged_input(runtime_client, tmp_path):
    org, headers, aid, private = setup_agent(runtime_client)
    pin = runtime_client.get("/api/agents/signing-key").json()["public_key"]
    agent = make_client(runtime_client, tmp_path, aid, org, private, pin)
    job = issue(runtime_client, headers, org, aid, "logsift.analyze", {"source": "local-file", "max_bytes": 4096})
    job_id = job.json()["job"]["job_id"]
    staged = tmp_path / "inputs" / f"{job_id}.input"
    staged.write_text("Nov 26 10:00:00 host sshd[1]: Failed password for root from 10.0.0.9 port 22 ssh2\n")
    agent.heartbeat()
    assert agent.poll_once() is True
    assert not staged.exists()
    assert agent.poll_once() is False  # queue is empty now
    from backend.control_plane import identity
    with identity.SessionLocal() as db:
        row = db.get(agents_mod.AgentJob, job_id)
        assert row.status == "succeeded", row.status


def test_failed_job_reports_failure_without_crashing(runtime_client, tmp_path):
    org, headers, aid, private = setup_agent(runtime_client)
    pin = runtime_client.get("/api/agents/signing-key").json()["public_key"]
    agent = make_client(runtime_client, tmp_path, aid, org, private, pin)
    issue(runtime_client, headers, org, aid, "logsift.analyze", {"source": "local-file", "max_bytes": 4096})
    assert agent.poll_once() is True  # nothing staged -> job fails, result still posted
    from backend.control_plane import identity
    with identity.SessionLocal() as db:
        assert [j.status for j in db.query(agents_mod.AgentJob).all()] == ["failed"]


def test_control_plane_refuses_capabilities_the_agent_cannot_run(runtime_client):
    org, headers, aid, private = setup_agent(runtime_client)
    payload = {"targets": ["10.0.0.5"], "ports": "80", "authorization_ref": "CHG-1001"}
    r = issue(runtime_client, headers, org, aid, "netscan.scan", payload)
    assert r.status_code in (400, 422), r.text
    assert "netscan.scan" not in ENABLED_CAPABILITIES


def test_crypto_scan_job_returns_counts_only(runtime_client, tmp_path):
    org, headers, aid, private = setup_agent(runtime_client)
    pin = runtime_client.get("/api/agents/signing-key").json()["public_key"]
    agent = make_client(runtime_client, tmp_path, aid, org, private, pin)
    job = issue(runtime_client, headers, org, aid, "crypto.scan", {"source": "local-directory", "max_files": 10})
    assert job.status_code == 201, job.text
    job_id = job.json()["job"]["job_id"]
    folder = tmp_path / "inputs" / f"{job_id}.dir"
    folder.mkdir()
    (folder / "weak.py").write_text("import hashlib\nh = hashlib.md5(b'x')\n")
    assert agent.poll_once() is True
    assert not folder.exists()


# ------------------------------------------------------------------ worker
def test_crypto_scan_counts_findings_and_skips_symlinks(tmp_path):
    job_id = str(uuid.uuid4())
    folder = tmp_path / "inputs" / f"{job_id}.dir"
    folder.mkdir(parents=True)
    (folder / "weak.py").write_text("import hashlib\nh = hashlib.md5(b'x')\n")
    outside = tmp_path / "outside.py"
    outside.write_text("import hashlib\nhashlib.sha1(b'y')\n")
    try:
        (folder / "link.py").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks needs a privilege this account does not have (Windows without Developer Mode)")
    result = worker.execute_capability(
        {"job_id": job_id, "capability": "crypto.scan", "payload": {"source": "local-directory", "max_files": 5}}, tmp_path)
    assert result["files_scanned"] == 1 and result["files_skipped"] == 1
    assert result["finding_count"] >= 1
    assert "weak.py" not in json.dumps(result)  # no file names or source leave the machine


def test_crypto_scan_respects_max_files(tmp_path):
    job_id = str(uuid.uuid4())
    folder = tmp_path / "inputs" / f"{job_id}.dir"
    folder.mkdir(parents=True)
    for i in range(4):
        (folder / f"f{i}.py").write_text("x = 1\n")
    result = worker.execute_capability(
        {"job_id": job_id, "capability": "crypto.scan", "payload": {"source": "local-directory", "max_files": 2}}, tmp_path)
    assert result["files_scanned"] == 2 and result["files_skipped"] == 2


def test_disabled_capability_has_no_worker(tmp_path):
    with pytest.raises(ValueError, match="no enabled local worker"):
        worker.execute_capability({"job_id": str(uuid.uuid4()), "capability": "netscan.scan", "payload": {}}, tmp_path)


def test_phishnet_and_trafficwatch_jobs_run_on_staged_inputs(tmp_path):
    job_id = str(uuid.uuid4())
    staged = tmp_path / "inputs" / f"{job_id}.input"
    staged.parent.mkdir(parents=True)
    staged.write_text("From: a@example.test\nTo: b@example.test\nSubject: hi\n\nhello\n")
    out = worker.execute_capability({"job_id": job_id, "capability": "phishnet.analyze",
                                     "payload": {"source": "local-file", "max_bytes": 4096}}, tmp_path)
    assert {"score", "verdict", "indicator_count"} <= set(out)
    staged.write_bytes(b"not a pcap")
    with pytest.raises(ValueError):
        worker.execute_capability({"job_id": job_id, "capability": "trafficwatch.analyze",
                                   "payload": {"source": "local-file", "max_bytes": 4096}}, tmp_path)


def test_oversize_staged_input_is_rejected(tmp_path):
    job_id = str(uuid.uuid4())
    staged = tmp_path / "inputs" / f"{job_id}.input"
    staged.parent.mkdir(parents=True)
    staged.write_bytes(b"x" * 2048)
    with pytest.raises(ValueError, match="exceeds the job size limit"):
        worker.execute_capability({"job_id": job_id, "capability": "logsift.analyze",
                                   "payload": {"source": "local-file", "max_bytes": 1024}}, tmp_path)


# ----------------------------------------------------------------- storage
@pytest.fixture
def agent_home(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "APP_DIR", tmp_path / "home")
    monkeypatch.setattr(storage, "CONFIG_PATH", tmp_path / "home" / "agent.json")
    return tmp_path / "home"


def test_config_roundtrip_with_private_permissions(agent_home):
    storage.save_config({"agent_id": "a1"})
    assert storage.load_config() == {"agent_id": "a1"}
    if os.name != "nt":
        assert (storage.CONFIG_PATH.stat().st_mode & 0o077) == 0
        assert (agent_home.stat().st_mode & 0o077) == 0


def test_unenrolled_and_broad_permissions_are_refused(agent_home):
    with pytest.raises(RuntimeError, match="not enrolled"):
        storage.load_config()
    storage.save_config({"agent_id": "a1"})
    if os.name != "nt":
        storage.CONFIG_PATH.chmod(0o644)
        with pytest.raises(RuntimeError, match="too broad"):
            storage.load_config()


def test_private_key_uses_os_store_and_never_falls_back_to_disk(agent_home, monkeypatch):
    vault = {}
    fake = types.SimpleNamespace(set_password=lambda s, u, p: vault.__setitem__((s, u), p),
                                 get_password=lambda s, u: vault.get((s, u)))
    monkeypatch.setitem(sys.modules, "keyring", fake)
    storage.store_private_key("a1", "secret-key")
    assert storage.load_private_key("a1") == "secret-key"
    assert not any("secret-key" in p.read_text() for p in agent_home.rglob("*") if p.is_file())

    def boom(*_a):
        raise RuntimeError("no backend")
    monkeypatch.setitem(sys.modules, "keyring", types.SimpleNamespace(set_password=boom, get_password=boom))
    with pytest.raises(RuntimeError, match="No usable OS credential store"):
        storage.store_private_key("a1", "x")
    with pytest.raises(RuntimeError, match="Unable to access"):
        storage.load_private_key("a1")


def test_missing_private_key_is_an_error(monkeypatch):
    monkeypatch.setitem(sys.modules, "keyring", types.SimpleNamespace(get_password=lambda s, u: None))
    with pytest.raises(RuntimeError, match="missing"):
        storage.load_private_key("a1")


# --------------------------------------------------------------------- CLI
def test_cli_stage_file_and_directory_and_status(agent_home, tmp_path, monkeypatch, capsys):
    data_dir = tmp_path / "data"
    storage.save_config({"agent_id": "a1", "organization_id": "o1", "control_plane_url": "https://cp.example",
                         "data_dir": str(data_dir)})
    source = tmp_path / "log.txt"
    source.write_text("hello")
    job_id = str(uuid.uuid4())
    cli.main(["stage", "--job-id", job_id, "--file", str(source)])
    assert (data_dir / "inputs" / f"{job_id}.input").read_text() == "hello"
    project = tmp_path / "proj"
    (project / "pkg").mkdir(parents=True)
    (project / "pkg" / "a.py").write_text("x = 1")
    (project / "notes.txt").write_text("ignore me")
    job2 = str(uuid.uuid4())
    cli.main(["stage", "--job-id", job2, "--directory", str(project)])
    assert (data_dir / "inputs" / f"{job2}.dir" / "pkg" / "a.py").exists()
    assert not (data_dir / "inputs" / f"{job2}.dir" / "notes.txt").exists()
    cli.main(["status"])
    assert "a1" in capsys.readouterr().out


def test_cli_rejects_bad_inputs(agent_home, tmp_path):
    storage.save_config({"data_dir": str(tmp_path / "d")})
    big = tmp_path / "big.bin"
    big.write_bytes(b"0" * (10 * 1024 * 1024 + 1))
    with pytest.raises(SystemExit):
        cli.main(["stage", "--job-id", str(uuid.uuid4()), "--file", str(big)])
    with pytest.raises(SystemExit):
        cli.main(["run", "--poll-seconds", "1"])  # below the 5 s floor
    with pytest.raises(SystemExit):
        cli.main(["enroll", "--control-plane", "http://evil.example", "--token", "t", "--name", "n"])


def test_cli_repin_requires_explicit_confirmation(agent_home, monkeypatch, capsys):
    storage.save_config({"control_plane_url": "https://cp.example", "signing_key_pin": "old"})
    key = "K" * 43

    class FakeHttp:
        def __init__(self, **_kw): pass
        def __enter__(self): return self
        def __exit__(self, *_a): return False
        def get(self, _url):
            return types.SimpleNamespace(raise_for_status=lambda: types.SimpleNamespace(json=lambda: {"public_key": key}))
    monkeypatch.setattr(cli.httpx, "Client", FakeHttp)
    with pytest.raises(SystemExit):
        cli.main(["repin"])
    assert storage.load_config()["signing_key_pin"] == "old"
    cli.main(["repin", "--yes"])
    assert storage.load_config()["signing_key_pin"] == key
    assert cli.fingerprint(key).count(":") == 7


# ------------------------------------------- AR-04: dev key is not derivable
def test_dev_signing_key_is_random_persisted_and_not_derived_from_the_secret(tmp_path, monkeypatch):
    import hashlib
    from backend.control_plane import identity
    keyfile = tmp_path / "dev.key"
    monkeypatch.setenv("CYBERSHIELD_DEV_SIGNING_KEY_FILE", str(keyfile))
    monkeypatch.setattr(agents_mod, "_DEV_KEY_CACHE", None)
    first = agents_mod._dev_signing_key()
    assert keyfile.is_file()
    if os.name != "nt":
        assert (keyfile.stat().st_mode & 0o077) == 0
    legacy = hashlib.sha256((identity.SECRET + ":agent-signing-dev").encode()).digest()
    from cryptography.hazmat.primitives import serialization as s
    raw = first.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
    assert raw != legacy
    monkeypatch.setattr(agents_mod, "_DEV_KEY_CACHE", None)
    again = agents_mod._dev_signing_key()
    assert again.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption()) == raw
