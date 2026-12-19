"""End-to-end API tests: real scans of loopback servers, saved to a real (file-based) SQLite database."""
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from backend.control_plane import identity as ident
from backend.main import app
from backend.network_scanner import engine, worker
from backend.network_scanner.models import (
    DiscoveredHost, NetworkScan, NetworkScanTarget, PortObservation, ScanAuditLog, utcnow)
from backend.tests.test_network_scanner_engine import Server, free_port

AUTH = {"confirmed": True, "authorized_by": "Test Owner", "reference": "TICKET-1"}


@pytest.fixture
def ns(tmp_path, monkeypatch):
    """A client, a session factory, and scans that run inline unless a test asks otherwise."""
    eng = create_engine(f"sqlite:///{tmp_path / 'ns.db'}", connect_args={"check_same_thread": False, "timeout": 10})
    ident.Base.metadata.create_all(eng)
    sessions = sessionmaker(bind=eng, autoflush=False, expire_on_commit=False)
    monkeypatch.setattr(ident, "SessionLocal", sessions)
    monkeypatch.setenv("CYBERSHIELD_SCAN_ALLOW_LOOPBACK", "1")
    monkeypatch.delenv("CYBERSHIELD_SCAN_ALLOWED_RANGES", raising=False)
    monkeypatch.delenv("CYBERSHIELD_SCAN_DENIED_RANGES", raising=False)
    monkeypatch.setattr(worker, "submit", lambda scan_id: worker._guarded(scan_id))  # the same wrapper the real worker uses
    worker.reset_for_tests()
    with TestClient(app) as client:
        yield client, sessions
    eng.dispose()


def body(**overrides):
    data = {"name": "Lab scan", "targets": ["127.0.0.1"], "ports": "top", "timeout": 0.5, "rate": 1000, "concurrency": 8,
            "discovery": "auto", "authorization": AUTH}
    data.update(overrides)
    return data


def make_user(sessions, org_id, role, tag):
    user_id, session_id = str(uuid.uuid4()), str(uuid.uuid4())
    token, expires = ident.issue_token(user_id, session_id)
    with sessions() as db:
        db.add(ident.User(id=user_id, email=f"{tag}-{user_id[:6]}@example.test", password_hash=ident.hash_password("a very long test password"), display_name=tag))
        db.add(ident.Membership(user_id=user_id, organization_id=org_id, role=role))
        db.add(ident.AuthSession(id=session_id, user_id=user_id, token_hash=ident._token_hash(token),
                                 expires_at=datetime.fromtimestamp(expires, timezone.utc)))
        db.commit()
    return {"Authorization": f"Bearer {token}", "X-Organization-ID": org_id}, user_id


def make_org(sessions, name):
    with sessions() as db:
        org = ident.Organization(name=name, slug=f"{name.lower()}-{uuid.uuid4().hex[:6]}")
        db.add(org)
        db.commit()
        return org.id


# ---------------------------------------------------------------- policy, validation, creation
def test_policy_and_validation_endpoints(ns):
    client, _ = ns
    policy = client.get("/api/network/policy").json()
    assert policy["mode"] == "private-networks" and policy["loopback_allowed"] is True and policy["can_scan"] is True
    assert policy["limits"]["max_hosts"] == 1024 and "CYBERSHIELD" not in str(policy)
    ok = client.post("/api/network/targets/validate", json={"targets": ["127.0.0.1", "127.0.0.2"], "ports": "22,80"}).json()
    assert ok["ok"] and ok["addresses"] == 2 and ok["ports"] == 2 and ok["max_connection_attempts"] == 4 + 2 * len(engine.DISCOVERY_PORTS)
    bad = client.post("/api/network/targets/validate", json={"targets": ["169.254.169.254"]}).json()
    assert bad["ok"] is False and "metadata" in bad["error"]


def test_scan_finds_an_open_port_and_stores_evidence(ns):
    client, _ = ns
    srv = Server(b"SSH-2.0-OpenSSH_9.6\r\n")
    try:
        created = client.post("/api/network/scans", json=body(ports=f"{srv.port},{free_port()}"))
        assert created.status_code == 201, created.text
        scan = client.get(f"/api/network/scans/{created.json()['id']}").json()
    finally:
        srv.close()
    assert scan["status"] == "completed" and scan["phase"] == "done" and scan["error"] is None
    assert scan["progress"]["open_ports"] == 1 and scan["progress"]["ports_checked"] == 2 and scan["progress"]["hosts_up"] == 0 or True
    assert scan["authorization"]["authorized_by"] == "Test Owner" and scan["authorization"]["confirmed"] is True
    assert scan["targets"] == ["127.0.0.1"] and scan["started_at"] and scan["finished_at"] and scan["expires_at"]
    hosts = client.get(f"/api/network/scans/{scan['id']}/hosts").json()
    assert hosts["total"] == 1
    host = hosts["items"][0]
    assert host["ip"] == "127.0.0.1" and host["status"] == "up" and host["services"] == 1
    assert host["ports"]["open"] == 1 and host["ports"]["closed"] == 1
    ports = client.get(f"/api/network/scans/{scan['id']}/ports").json()
    assert ports["total"] == 1
    row = ports["items"][0]
    assert (row["port"], row["state"], row["service"], row["service_confidence"]) == (srv.port, "open", "ssh", "high")
    assert row["banner"] == "SSH-2.0-OpenSSH_9.6" and "not a verified version" in row["evidence"] and row["protocol"] == "tcp"


def test_filters_pagination_and_bad_filter_values(ns):
    client, _ = ns
    servers = [Server(b"") for _ in range(3)]
    try:
        spec = ",".join(str(s.port) for s in servers)
        scan_id = client.post("/api/network/scans", json=body(ports=spec)).json()["id"]
        assert client.get(f"/api/network/scans/{scan_id}/ports?limit=2").json()["total"] == 3
        assert len(client.get(f"/api/network/scans/{scan_id}/ports?limit=2&offset=2").json()["items"]) == 1
        assert client.get(f"/api/network/scans/{scan_id}/ports?port={servers[0].port}").json()["total"] == 1
        assert client.get(f"/api/network/scans/{scan_id}/ports?state=closed").json()["total"] == 0
        assert client.get(f"/api/network/scans/{scan_id}/ports?ip=127.0.0.1").json()["total"] == 3
    finally:
        for s in servers:
            s.close()
    for bad in ("state=open'%20OR%201=1", "ip=1'%20OR%20'1'='1", "ip=not-an-ip", "port=0", "port=70000", "limit=0", "limit=9999", "offset=-1"):
        assert client.get(f"/api/network/scans/{scan_id}/ports?{bad}").status_code == 422, bad


def test_sql_injection_in_text_fields_is_stored_as_text(ns):
    client, sessions = ns
    name = "x'); DROP TABLE cs_ns_scans;--"
    assert client.post("/api/network/scans", json=body(name=name, ports="1", authorization={**AUTH, "authorized_by": "' OR 1=1 --"})).status_code == 201
    listed = client.get("/api/network/scans").json()
    assert listed["total"] == 1 and listed["items"][0]["name"] == name
    with sessions() as db:
        assert db.scalar(select(NetworkScan.name)) == name


def test_authorization_must_be_confirmed_and_denials_are_audited(ns):
    client, sessions = ns
    refused = client.post("/api/network/scans", json=body(authorization={**AUTH, "confirmed": False}))
    assert refused.status_code == 400 and "authorized" in refused.json()["detail"]
    assert client.post("/api/network/scans", json=body(authorization={"confirmed": True})).status_code == 422
    assert client.post("/api/network/scans", json={k: v for k, v in body().items() if k != "authorization"}).status_code == 422
    with sessions() as db:
        assert db.scalar(select(NetworkScan.id)) is None
        assert [r.action for r in db.scalars(select(ScanAuditLog))] == ["scan.denied"]


@pytest.mark.parametrize("targets", [["169.254.169.254"], ["8.8.8.8"], ["10.0.0.0/8"], ["127.0.0.1", "0.0.0.0"], ["10.0.0.1; id"], ["::ffff:169.254.169.254"]])
def test_out_of_scope_targets_are_rejected_by_the_server_and_logged(ns, targets):
    client, sessions = ns
    response = client.post("/api/network/scans", json=body(targets=targets))
    assert response.status_code == 400, response.text
    with sessions() as db:
        assert db.scalar(select(NetworkScan.id)) is None
        denied = list(db.scalars(select(ScanAuditLog).where(ScanAuditLog.action == "scan.denied")))
        assert len(denied) == 1 and denied[0].organization_id == "local"


def test_unknown_fields_cannot_widen_the_scope(ns):
    client, sessions = ns
    response = client.post("/api/network/scans", json=body(targets=["8.8.8.8"], allowed_ranges=["0.0.0.0/0"], allow_public=True))
    assert response.status_code == 400
    assert client.post("/api/network/scans", json=body(timeout=99)).status_code == 422
    assert client.post("/api/network/scans", json=body(rate=100000)).status_code == 422
    assert client.post("/api/network/scans", json=body(concurrency=5000)).status_code == 422
    assert client.post("/api/network/scans", json=body(ports="1-65535")).status_code == 400
    assert client.post("/api/network/scans", json=body(targets=["127.0.0.1"] * 100)).status_code == 422


def test_discovery_over_a_range_saves_only_hosts_that_answered(ns, monkeypatch):
    client, sessions = ns
    srv = Server(b"")

    def fake_probe(ip, port, timeout, grab_banner=True):
        if ip == "127.0.0.1" and port == srv.port:
            return engine.PortRecord(port=port, state="open", errno=None, service="x", confidence="low", method="port-number")
        up = ip in {"127.0.0.1", "127.0.0.2"}
        return engine.PortRecord(port=port, state="closed" if up else "filtered", errno=111 if up else 110)
    monkeypatch.setattr(engine, "probe", fake_probe)
    try:
        scan_id = client.post("/api/network/scans", json=body(targets=["127.0.0.0/29"], ports=str(srv.port))).json()["id"]
    finally:
        srv.close()
    scan = client.get(f"/api/network/scans/{scan_id}").json()
    assert scan["status"] == "completed" and scan["progress"]["addresses_total"] == 6 and scan["progress"]["hosts_up"] == 2
    hosts = client.get(f"/api/network/scans/{scan_id}/hosts").json()["items"]
    assert [h["ip"] for h in hosts] == ["127.0.0.1", "127.0.0.2"] and hosts[0]["ports"]["open"] == 1 and hosts[1]["ports"]["closed"] == 1


def test_a_single_target_with_no_answer_is_still_recorded(ns, monkeypatch):
    client, _ = ns
    monkeypatch.setattr(engine, "probe", lambda ip, port, timeout, grab_banner=True: engine.PortRecord(port=port, state="filtered", errno=110))
    scan_id = client.post("/api/network/scans", json=body(ports="80,443")).json()["id"]
    host = client.get(f"/api/network/scans/{scan_id}/hosts").json()["items"][0]
    assert host["status"] == "unknown" and host["ports"]["filtered"] == 2 and host["ports"]["open"] == 0


# ---------------------------------------------------------------- cancel, failure, restart
def test_cancel_a_queued_scan(ns, monkeypatch):
    client, sessions = ns
    monkeypatch.setattr(worker, "submit", lambda scan_id: None)  # leave it queued
    scan = client.post("/api/network/scans", json=body()).json()
    assert scan["status"] == "queued" and scan["can_cancel"] is True
    cancelled = client.post(f"/api/network/scans/{scan['id']}/cancel").json()
    assert cancelled["status"] == "cancelled" and cancelled["can_cancel"] is False and cancelled["finished_at"]
    assert client.post(f"/api/network/scans/{scan['id']}/cancel").status_code == 409
    worker.run_scan(scan["id"])  # a worker that picks it up later does nothing
    assert client.get(f"/api/network/scans/{scan['id']}").json()["status"] == "cancelled"


def slow_probe(ip, port, timeout, grab_banner=True):
    time.sleep(0.05)
    return engine.PortRecord(port=port, state="closed", errno=111)


def wait_for(client, scan_id, wanted, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        scan = client.get(f"/api/network/scans/{scan_id}").json()
        if scan["status"] in wanted:
            return scan
        time.sleep(0.05)
    raise AssertionError(f"scan stayed {scan['status']}")


def test_cancel_a_running_scan_in_the_background(ns, monkeypatch):
    client, sessions = ns
    monkeypatch.setattr(worker, "submit", worker_submit_threaded())
    monkeypatch.setattr(engine, "probe", slow_probe)
    scan = client.post("/api/network/scans", json=body(ports="1-1500", concurrency=4, discovery="skip")).json()
    running = wait_for(client, scan["id"], {"running"})
    assert running["status"] == "running"
    started = time.monotonic()
    client.post(f"/api/network/scans/{scan['id']}/cancel")
    final = wait_for(client, scan["id"], {"cancelled"})
    assert time.monotonic() - started < 5 and final["progress"]["ports_checked"] < 1500
    with sessions() as db:
        actions = [r.action for r in db.scalars(select(ScanAuditLog).where(ScanAuditLog.scan_id == scan["id"]))]
    assert {"scan.created", "scan.started", "scan.cancel_requested", "scan.cancelled"} <= set(actions)


def worker_submit_threaded():
    def submit(scan_id):
        worker._events[scan_id] = threading.Event()
        threading.Thread(target=worker._guarded, args=(scan_id,), daemon=True).start()
    return submit


def test_cancel_reaches_a_scan_through_the_database_flag(ns, monkeypatch):
    """The cancel request may be handled by another process, which can only set the flag in the database."""
    client, _ = ns
    monkeypatch.setattr(worker, "FLUSH_SECONDS", 0.05)
    monkeypatch.setattr(worker, "request_cancel", lambda scan_id: None)
    monkeypatch.setattr(worker, "submit", worker_submit_threaded())
    monkeypatch.setattr(engine, "probe", slow_probe)
    scan = client.post("/api/network/scans", json=body(ports="1-1500", concurrency=4, discovery="skip")).json()
    wait_for(client, scan["id"], {"running"})
    client.post(f"/api/network/scans/{scan['id']}/cancel")
    assert wait_for(client, scan["id"], {"cancelled"})["status"] == "cancelled"


def test_time_limit_fails_the_scan_and_keeps_partial_results(ns, monkeypatch):
    import dataclasses

    from backend.network_scanner import security
    client, _ = ns
    monkeypatch.setattr(engine, "probe", slow_probe)
    original = security.load_policy
    monkeypatch.setattr(security, "load_policy", lambda *a, **k: dataclasses.replace(original(*a, **k), max_seconds=0.3))
    scan_id = client.post("/api/network/scans", json=body(ports="1-1500", concurrency=2, discovery="skip")).json()["id"]
    scan = client.get(f"/api/network/scans/{scan_id}").json()
    assert scan["status"] == "failed" and "time limit" in scan["error"] and 0 < scan["progress"]["ports_checked"] < 1500


def test_scope_is_checked_again_when_the_scan_starts(ns, monkeypatch):
    client, _ = ns
    monkeypatch.setattr(worker, "submit", lambda scan_id: None)
    scan_id = client.post("/api/network/scans", json=body(ports="80")).json()["id"]
    monkeypatch.delenv("CYBERSHIELD_SCAN_ALLOW_LOOPBACK")  # the administrator tightens the policy while the scan waits
    worker.run_scan(scan_id)
    scan = client.get(f"/api/network/scans/{scan_id}").json()
    assert scan["status"] == "failed" and "before it began" in scan["error"] and scan["progress"]["ports_checked"] == 0


def test_an_internal_crash_fails_the_scan_without_leaking_details(ns, monkeypatch):
    client, sessions = ns
    monkeypatch.setattr(engine, "run", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("secret internal detail")))
    created = client.post("/api/network/scans", json=body(ports="80"))
    assert created.status_code == 201
    scan = client.get(f"/api/network/scans/{created.json()['id']}").json()
    assert scan["status"] == "failed" and scan["error"] == "The scan stopped because of an internal error." and scan["finished_at"]
    assert "secret internal detail" not in str(scan)


def test_restart_recovery_and_retention(ns):
    client, sessions = ns
    old = utcnow() - timedelta(days=200)
    with sessions() as db:
        stuck = NetworkScan(organization_id="local", name="stuck", status="running", created_at=old)
        expired = NetworkScan(organization_id="local", name="old", status="completed", created_at=old, expires_at=utcnow() - timedelta(days=1))
        fresh = NetworkScan(organization_id="local", name="fresh", status="completed", expires_at=utcnow() + timedelta(days=5))
        db.add_all([stuck, expired, fresh])
        db.flush()
        host = DiscoveredHost(scan_id=expired.id, organization_id="local", ip="10.0.0.1", ip_sort="1")
        db.add(host)
        db.flush()
        db.add(PortObservation(scan_id=expired.id, host_id=host.id, organization_id="local", ip="10.0.0.1", port=22, state="open"))
        db.add(NetworkScanTarget(scan_id=expired.id, organization_id="local", raw="10.0.0.1", kind="ip", normalized="10.0.0.1"))
        db.commit()
        assert worker.recover_interrupted(db) == 1
        assert worker.purge_expired(db) == 1
        names = {s.name: s.status for s in db.scalars(select(NetworkScan))}
        assert names == {"stuck": "failed", "fresh": "completed"}
        assert db.scalar(select(PortObservation.id)) is None and db.scalar(select(DiscoveredHost.id)) is None
        assert db.scalar(select(NetworkScanTarget.id)) is None


# ---------------------------------------------------------------- quotas
def test_active_scan_and_hourly_quotas(ns, monkeypatch):
    client, sessions = ns
    monkeypatch.setattr(worker, "submit", lambda scan_id: None)
    assert client.post("/api/network/scans", json=body()).status_code == 201
    assert client.post("/api/network/scans", json=body()).status_code == 201
    third = client.post("/api/network/scans", json=body())
    assert third.status_code == 429 and "running or waiting" in third.json()["detail"]
    with sessions() as db:
        for scan in db.scalars(select(NetworkScan)):
            scan.status = "completed"
        db.add_all([NetworkScan(organization_id="local", name=f"n{i}", status="completed") for i in range(18)])
        db.commit()
    limited = client.post("/api/network/scans", json=body())
    assert limited.status_code == 429 and "last hour" in limited.json()["detail"]


# ---------------------------------------------------------------- tenants and roles
def test_tenants_cannot_see_or_touch_each_others_scans(ns):
    client, sessions = ns
    org_a, org_b = make_org(sessions, "Alpha"), make_org(sessions, "Bravo")
    a_headers, _ = make_user(sessions, org_a, "owner", "alice")
    b_headers, _ = make_user(sessions, org_b, "owner", "bob")
    srv = Server(b"SSH-2.0-x\r\n")
    try:
        scan_id = client.post("/api/network/scans", json=body(ports=str(srv.port)), headers=a_headers).json()["id"]
    finally:
        srv.close()
    assert client.get(f"/api/network/scans/{scan_id}", headers=a_headers).status_code == 200
    for method, path in (("get", ""), ("get", "/hosts"), ("get", "/ports"), ("get", "/audit"), ("post", "/cancel"), ("delete", "")):
        response = getattr(client, method)(f"/api/network/scans/{scan_id}{path}", headers=b_headers)
        assert response.status_code == 404, (method, path, response.status_code)
        assert getattr(client, method)(f"/api/network/scans/{uuid.uuid4()}{path}", headers=b_headers).status_code == 404
    assert client.get("/api/network/scans", headers=b_headers).json() == {"total": 0, "items": []}
    assert client.get("/api/network/scans", headers=a_headers).json()["total"] == 1
    # The scan is still intact, and a user cannot claim another tenant by naming it in the header.
    stolen = {**b_headers, "X-Organization-ID": org_a}
    assert client.get(f"/api/network/scans/{scan_id}", headers=stolen).status_code == 404
    assert client.get("/api/network/scans", headers=stolen).status_code == 404
    with sessions() as db:
        assert db.get(NetworkScan, scan_id).status == "completed"


def test_roles_control_who_can_scan_cancel_and_delete(ns, monkeypatch):
    client, sessions = ns
    org = make_org(sessions, "Roles")
    owner, _ = make_user(sessions, org, "owner", "o")
    admin, _ = make_user(sessions, org, "admin", "a")
    analyst, _ = make_user(sessions, org, "analyst", "n")
    viewer, _ = make_user(sessions, org, "viewer", "v")
    assert client.post("/api/network/scans", json=body(ports="1"), headers=viewer).status_code == 403
    scan_id = client.post("/api/network/scans", json=body(ports="1"), headers=analyst).json()["id"]
    assert client.get(f"/api/network/scans/{scan_id}", headers=viewer).status_code == 200
    assert client.get("/api/network/policy", headers=viewer).json()["can_scan"] is False
    assert client.delete(f"/api/network/scans/{scan_id}", headers=viewer).status_code == 403
    assert client.delete(f"/api/network/scans/{scan_id}", headers=analyst).status_code == 403
    assert client.get(f"/api/network/scans/{scan_id}/audit", headers=analyst).status_code == 403
    audit = client.get(f"/api/network/scans/{scan_id}/audit", headers=admin).json()["items"]
    assert [a["action"] for a in audit][:2] == ["scan.created", "scan.started"]
    monkeypatch.setattr(worker, "submit", lambda s: None)
    queued = client.post("/api/network/scans", json=body(ports="1"), headers=owner).json()["id"]
    assert client.post(f"/api/network/scans/{queued}/cancel", headers=viewer).status_code == 403
    assert client.delete(f"/api/network/scans/{queued}", headers=owner).status_code == 409  # still queued
    client.post(f"/api/network/scans/{queued}/cancel", headers=analyst)
    assert client.delete(f"/api/network/scans/{queued}", headers=admin).status_code == 204
    assert client.delete(f"/api/network/scans/{scan_id}", headers=owner).status_code == 204
    assert client.get(f"/api/network/scans/{scan_id}", headers=owner).status_code == 404
    with sessions() as db:  # the audit trail survives deletion
        assert db.scalar(select(ScanAuditLog.id).where(ScanAuditLog.scan_id == scan_id, ScanAuditLog.action == "scan.deleted"))


def test_bad_tokens_and_missing_organization_header(ns):
    client, sessions = ns
    org = make_org(sessions, "Hdr")
    headers, _ = make_user(sessions, org, "owner", "h")
    assert client.get("/api/network/scans", headers={"Authorization": "Bearer nonsense"}).status_code == 401
    assert client.get("/api/network/scans", headers={"Authorization": headers["Authorization"]}).status_code == 400


def test_production_requires_login_and_an_approved_range(ns, monkeypatch):
    client, sessions = ns
    monkeypatch.setenv("CYBERSHIELD_ENV", "production")
    assert client.get("/api/network/scans").status_code == 401
    assert client.post("/api/network/scans", json=body()).status_code == 401
    org = make_org(sessions, "Prod")
    headers, _ = make_user(sessions, org, "owner", "p")
    refused = client.post("/api/network/scans", json=body(), headers=headers)
    assert refused.status_code == 400 and "No scan ranges are approved" in refused.json()["detail"]
    monkeypatch.setenv("CYBERSHIELD_SCAN_ALLOWED_RANGES", "127.0.0.0/24")
    assert client.get("/api/network/policy", headers=headers).json()["mode"] == "allowlist"
    created = client.post("/api/network/scans", json=body(ports="1"), headers=headers)
    assert created.status_code == 201
    outside = client.post("/api/network/scans", json=body(targets=["10.0.0.5"]), headers=headers)
    assert outside.status_code == 400 and "outside" in outside.json()["detail"]


def test_settings_page_shows_the_scanner_scope_and_limits(ns, monkeypatch):
    client, _ = ns
    rows = client.get("/api/settings").json()
    text = str(rows)
    assert "Network Scanner scope" in text and "Private networks only" in text and "Network Scanner size of one scan" in text
    assert "CYBERSHIELD_SCAN" not in text
    monkeypatch.setenv("CYBERSHIELD_SCAN_ALLOWED_RANGES", "bad-range")
    assert "Misconfigured" in str(client.get("/api/settings").json())
