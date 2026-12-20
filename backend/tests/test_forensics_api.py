"""API tests for the Steganography Analyzer: a real file-based database, real encrypted storage, real roles."""
import io
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from backend.control_plane import identity as ident
from backend.main import app
from backend.stego_forensics import isolation, storage, worker
from backend.stego_forensics.analyze import analyze_bytes
from backend.stego_forensics.models import EmbeddedItem, ForensicAudit, ForensicFile, ForensicFinding, utcnow
from backend.tests import forensic_samples as S
from backend.tests.test_network_scanner_api import make_org, make_user

API = "/api/forensics"


@pytest.fixture
def fx(tmp_path, monkeypatch):
    eng = create_engine(f"sqlite:///{tmp_path / 'fx.db'}", connect_args={"check_same_thread": False, "timeout": 10})
    ident.Base.metadata.create_all(eng)
    sessions = sessionmaker(bind=eng, autoflush=False, expire_on_commit=False)
    monkeypatch.setattr(ident, "SessionLocal", sessions)
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_DIR", str(tmp_path / "store"))
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_KEY", storage.new_key())
    for name in ("MAX_FILES", "MAX_TOTAL_MB", "UPLOADS_PER_HOUR", "CONCURRENT", "MAX_MB", "RETENTION_DAYS"):
        monkeypatch.delenv(f"CYBERSHIELD_FORENSICS_{name}", raising=False)
    monkeypatch.setattr(worker, "submit", lambda file_id: worker._guarded(file_id))  # run inline, through the real wrapper
    monkeypatch.setattr(isolation, "run_isolated", lambda data, name, seconds, cancel=None: analyze_bytes(data, name, seconds))
    worker.reset_for_tests()
    with TestClient(app) as client:
        yield client, sessions, tmp_path / "store"
    eng.dispose()


def up(client, data, name="photo.png", headers=None, **form):
    return client.post(f"{API}/files", files={"file": (name, io.BytesIO(data), "application/octet-stream")}, data=form, headers=headers or {})


def upload_ok(client, data=None, name="photo.png", **kw):
    r = up(client, data or S.png(), name, **kw)
    assert r.status_code == 201, r.text
    return r.json()


def analyzed(client, data=None, name="photo.png", **kw):
    item = upload_ok(client, data, name, **kw)
    assert client.post(f"{API}/files/{item['id']}/analyze").status_code == 202
    detail = client.get(f"{API}/files/{item['id']}").json()
    assert detail["status"] == "analyzed", detail
    return detail


# --------------------------------------------------------------------------------------------- flow -----
def test_policy_describes_limits_protections_and_what_is_not_built(fx):
    client, _, _ = fx
    p = client.get(f"{API}/policy").json()
    assert len(p["formats"]) == 10 and p["storage_ready"] is True and p["can_write"] is True
    assert p["max_upload_mb"] == 25 and p["retention_days"] == 30
    assert any("encrypted" in x for x in p["protections"]) and any("never executed" in x for x in p["protections"])
    assert "later versions" in p["not_yet"]


def test_upload_analyze_and_read_every_view(fx):
    client, _, store = fx
    zipped = S.zip_bytes("secret.txt")
    data = S.png(zipped)
    item = upload_ok(client, data, "holiday.png")
    assert item["status"] == "uploaded" and item["type"] == "png" and item["category"] == "image" and item["risk"] is None
    detail = analyzed(client, data, "other.png")
    assert detail["risk"]["class"] == "high" and detail["engine_version"]
    assert detail["detected"]["label"] == "PNG image" and detail["metadata"]["width"] == 64
    assert any("pixel or sample values" in w for w in detail["warnings"])
    fid = detail["id"]
    found = client.get(f"{API}/files/{fid}/findings").json()
    zip_finding = next(f for f in found["items"] if f["code"] == "embedded.zip")
    assert zip_finding["offset"] == len(S.png()) and zip_finding["limitations"] and zip_finding["recommendation"]
    emb = client.get(f"{API}/files/{fid}/embedded").json()
    assert emb["total"] == 1 and emb["items"][0]["extraction_status"] == "not_extracted" and "Nothing has been extracted" in emb["note"]
    struct_ = client.get(f"{API}/files/{fid}/structure").json()
    assert struct_["size"] == len(data) and any(r["kind"] == "trailing" for r in struct_["regions"]) and struct_["entropy_profile"]
    page = client.get(f"{API}/files/{fid}/hex?offset=0&length=32").json()
    assert page["rows"][0]["hex"].startswith("89 50 4e 47") and page["rows"][0]["region"] == "PNG signature"
    hits = client.get(f"{API}/files/{fid}/search", params={"query": "50 4b 03 04", "mode": "hex"}).json()
    assert hits["hits"] == [len(S.png())]
    stats = client.get(f"{API}/statistics").json()
    assert stats["files"] == 2 and stats["by_status"] == {"uploaded": 1, "analyzed": 1} and stats["findings_by_severity"]["medium"] >= 1


def test_upload_can_start_the_analysis_right_away(fx):
    client, _, _ = fx
    item = upload_ok(client, S.jpeg(b"Z" * 3000), "x.jpg", analyze="true")
    assert client.get(f"{API}/files/{item['id']}").json()["status"] == "analyzed"


def test_rerunning_an_analysis_replaces_results_instead_of_duplicating(fx):
    client, sessions, _ = fx
    detail = analyzed(client, S.png(S.zip_bytes()))
    client.post(f"{API}/files/{detail['id']}/analyze")
    client.post(f"{API}/files/{detail['id']}/analyze")
    with sessions() as db:
        assert len(db.scalars(select(ForensicFinding).where(ForensicFinding.file_id == detail["id"])).all()) == 2
        assert len(db.scalars(select(EmbeddedItem).where(EmbeddedItem.file_id == detail["id"])).all()) == 1


def test_real_subprocess_path_through_the_api(tmp_path, monkeypatch):
    eng = create_engine(f"sqlite:///{tmp_path / 'e2e.db'}", connect_args={"check_same_thread": False, "timeout": 10})
    ident.Base.metadata.create_all(eng)
    monkeypatch.setattr(ident, "SessionLocal", sessionmaker(bind=eng, autoflush=False, expire_on_commit=False))
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_DIR", str(tmp_path / "s"))
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_KEY", storage.new_key())
    monkeypatch.setattr(worker, "submit", lambda file_id: worker._guarded(file_id))
    worker.reset_for_tests()
    with TestClient(app) as client:
        detail = analyzed(client, S.pdf("/OpenAction << /S /JavaScript /JS (x) >>"), "doc.pdf")
        assert detail["type"] == "pdf" and detail["risk"]["class"] in ("medium", "high")
        codes = [f["code"] for f in client.get(f"{API}/files/{detail['id']}/findings").json()["items"]]
        assert "pdf.javascript" in codes
    eng.dispose()


# ---------------------------------------------------------------------------------------- refusals ------
def test_unsupported_empty_and_oversized_files_are_refused_and_nothing_is_stored(fx, monkeypatch):
    client, sessions, store = fx
    assert up(client, S.zip_bytes(), "a.png").status_code == 415
    assert "ZIP archive" in up(client, S.zip_bytes(), "a.zip").json()["detail"]
    assert up(client, S.fake_pe(), "a.exe").status_code == 415
    assert up(client, b"", "empty.png").status_code == 400
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_MAX_MB", "1")
    assert up(client, S.png(b"x" * (1024 * 1024 + 10)), "big.png").status_code == 413
    assert client.get(f"{API}/statistics").json()["files"] == 0
    assert not list(store.rglob("*.csf"))
    with sessions() as db:
        actions = [a.action for a in db.scalars(select(ForensicAudit)).all()]
    assert actions.count("upload.denied") == 4


def test_file_names_cannot_escape_or_inject(fx):
    client, sessions, store = fx
    a = upload_ok(client, name="../../etc/passwd.png")
    b = upload_ok(client, S.png(b"1"), name="<img src=x onerror=alert(1)>.png")
    c = upload_ok(client, S.png(b"2"), name="C:\\Windows\\evil.png")
    assert a["name"] == "passwd.png" and c["name"] == "evil.png" and "<" not in b["name"] and ">" not in b["name"]
    stored = sorted(p.relative_to(store).as_posix() for p in store.rglob("*.csf"))
    assert len(stored) == 3 and all(s.startswith("local/") and "passwd" not in s and "evil" not in s for s in stored)


def test_duplicates_and_name_mismatch_are_noted(fx):
    client, _, _ = fx
    first = upload_ok(client, S.png(), "a.png")
    second = upload_ok(client, S.png(), "b.jpg")
    assert first["duplicate_of"] is None and second["duplicate_of"] == first["id"]
    assert "content is PNG image" in second["extension_note"]


def test_content_never_leaves_the_server_unencrypted(fx):
    client, _, store = fx
    marker = b"VERY-RECOGNIZABLE-MARKER" * 20
    upload_ok(client, S.png(marker), "m.png")
    blob = next(store.rglob("*.csf")).read_bytes()
    assert marker not in blob


def test_missing_key_in_production_is_a_clear_503(fx, monkeypatch):
    client, sessions, store = fx
    org = make_org(sessions, "Prod")
    owner, _ = make_user(sessions, org, "owner", "o")
    monkeypatch.setenv("CYBERSHIELD_ENV", "production")
    monkeypatch.delenv("CYBERSHIELD_FORENSICS_KEY")
    r = up(client, S.png(), "a.png", headers=owner)
    assert r.status_code == 503 and "CYBERSHIELD_FORENSICS_KEY" in r.json()["detail"]
    assert client.get(f"{API}/policy", headers=owner).json()["storage_ready"] is False
    assert client.get(f"{API}/files", headers=owner).json()["total"] == 0  # nothing half-saved
    assert not list(store.rglob("*.csf"))


# ---------------------------------------------------------------------------------- lists and search -----
def test_listing_filters_search_and_paging(fx):
    client, _, _ = fx
    a = analyzed(client, S.png(S.zip_bytes()), "alpha.png")
    upload_ok(client, S.jpeg(), "beta.jpg")
    c = upload_ok(client, S.wav(), "gamma.wav")
    assert client.get(f"{API}/files").json()["total"] == 3
    assert [x["name"] for x in client.get(f"{API}/files", params={"q": "beta"}).json()["items"]] == ["beta.jpg"]
    assert client.get(f"{API}/files", params={"q": a["sha256"][:10]}).json()["items"][0]["id"] == a["id"]
    assert client.get(f"{API}/files", params={"category": "audio"}).json()["items"][0]["id"] == c["id"]
    assert client.get(f"{API}/files", params={"status": "uploaded"}).json()["total"] == 2
    assert client.get(f"{API}/files", params={"risk": "high"}).json()["total"] == 1
    page = client.get(f"{API}/files", params={"page_size": 2, "page": 2}).json()
    assert page["total"] == 3 and len(page["items"]) == 1
    assert client.get(f"{API}/files", params={"page_size": 500}).status_code == 422
    for wildcard in ("%", "_", "a%", "\\"):  # wildcards are searched for literally, never expanded
        assert client.get(f"{API}/files", params={"q": wildcard}).json()["total"] == 0, wildcard
    upload_ok(client, S.png(b"7"), "100%_done.png")
    assert client.get(f"{API}/files", params={"q": "100%"}).json()["total"] == 1


def test_hex_and_search_inputs_are_validated(fx):
    client, _, _ = fx
    fid = upload_ok(client)["id"]
    assert client.get(f"{API}/files/{fid}/hex", params={"length": 99999}).status_code == 422
    assert client.get(f"{API}/files/{fid}/hex", params={"offset": -1}).status_code == 422
    assert client.get(f"{API}/files/{fid}/hex", params={"offset": 10**9}).json()["rows"] == []
    assert client.get(f"{API}/files/{fid}/search", params={"query": "zz", "mode": "hex"}).status_code == 400
    assert client.get(f"{API}/files/{fid}/search", params={"query": "a", "mode": "regex"}).status_code == 422


# ---------------------------------------------------------------------------------------- tenants ------
def test_another_organization_cannot_see_or_touch_anything(fx):
    client, sessions, _ = fx
    org_a, org_b = make_org(sessions, "Alpha"), make_org(sessions, "Bravo")
    ha, _ = make_user(sessions, org_a, "owner", "a")
    hb, _ = make_user(sessions, org_b, "owner", "b")
    item = up(client, S.png(S.zip_bytes()), "secret.png", headers=ha).json()
    fid = item["id"]
    assert client.post(f"{API}/files/{fid}/analyze", headers=ha).status_code == 202
    case = client.post(f"{API}/cases", json={"name": "Alpha case"}, headers=ha).json()
    bcase = client.post(f"{API}/cases", json={"name": "Bravo case"}, headers=hb).json()
    for method, path in [("get", f"/files/{fid}"), ("get", f"/files/{fid}/findings"), ("get", f"/files/{fid}/embedded"),
                         ("get", f"/files/{fid}/structure"), ("get", f"/files/{fid}/hex"), ("get", f"/files/{fid}/search?query=PK"),
                         ("post", f"/files/{fid}/analyze"), ("post", f"/files/{fid}/cancel"), ("delete", f"/files/{fid}"),
                         ("get", f"/cases/{case['id']}")]:
        assert getattr(client, method)(API + path, headers=hb).status_code == 404, path
    assert client.post(f"{API}/files/{fid}/assign", json={"case_id": bcase["id"]}, headers=hb).status_code == 404
    mine = up(client, S.png(b"b"), "mine.png", headers=hb).json()
    assert client.post(f"{API}/files/{mine['id']}/assign", json={"case_id": case["id"]}, headers=hb).status_code == 404
    assert up(client, S.png(b"c"), "x.png", headers=hb, case_id=case["id"]).status_code == 404
    assert client.post(f"{API}/cases/{case['id']}/notes", json={"text": "hi"}, headers=hb).status_code == 404
    assert [x["id"] for x in client.get(f"{API}/files", headers=hb).json()["items"]] == [mine["id"]]
    assert client.get(f"{API}/statistics", headers=hb).json()["files"] == 1
    assert client.get(f"{API}/files/{fid}", headers=ha).status_code == 200


def test_a_file_cannot_be_read_by_swapping_organizations_in_storage(fx):
    client, sessions, store = fx
    org_a, org_b = make_org(sessions, "A2"), make_org(sessions, "B2")
    ha, _ = make_user(sessions, org_a, "owner", "a")
    hb, _ = make_user(sessions, org_b, "owner", "b")
    item = up(client, S.png(), "a.png", headers=ha).json()
    mine = up(client, S.png(b"q"), "b.png", headers=hb).json()
    (store / org_a / f"{item['id']}.csf").replace(store / org_b / f"{mine['id']}.csf")  # overwrite B's file with A's ciphertext
    assert client.get(f"{API}/files/{mine['id']}/hex", headers=hb).status_code == 410


def test_production_requires_login(fx, monkeypatch):
    client, _, _ = fx
    monkeypatch.setenv("CYBERSHIELD_ENV", "production")
    assert client.get(f"{API}/policy").status_code == 401
    assert up(client, S.png()).status_code == 401
    assert client.get(f"{API}/files").status_code == 401


def test_roles_limit_what_each_member_can_do(fx):
    client, sessions, _ = fx
    org = make_org(sessions, "Roles")
    owner, _ = make_user(sessions, org, "owner", "o")
    admin, _ = make_user(sessions, org, "admin", "ad")
    analyst, _ = make_user(sessions, org, "analyst", "an")
    viewer, _ = make_user(sessions, org, "viewer", "v")
    fid = up(client, S.png(S.zip_bytes()), "r.png", headers=analyst).json()["id"]
    assert client.post(f"{API}/files/{fid}/analyze", headers=analyst).status_code == 202
    # a viewer reads results but never the raw bytes and never changes anything
    assert client.get(f"{API}/files/{fid}", headers=viewer).status_code == 200
    assert client.get(f"{API}/files/{fid}/findings", headers=viewer).json()["total"] >= 1
    assert client.get(f"{API}/files/{fid}/structure", headers=viewer).status_code == 200
    for method, path, kw in [("get", f"/files/{fid}/hex", {}), ("get", f"/files/{fid}/search?query=PK", {}),
                             ("post", f"/files/{fid}/analyze", {}), ("post", f"/files/{fid}/cancel", {}),
                             ("delete", f"/files/{fid}", {}), ("post", "/cases", {"json": {"name": "x"}}),
                             ("post", f"/files/{fid}/assign", {"json": {"case_id": None}}), ("get", "/audit", {})]:
        assert getattr(client, method)(API + path, headers=viewer, **kw).status_code == 403, path
    assert up(client, S.png(b"v"), "v.png", headers=viewer).status_code == 403
    assert client.get(f"{API}/files/{fid}/hex", headers=analyst).status_code == 200
    assert client.delete(f"{API}/files/{fid}", headers=analyst).status_code == 403
    assert client.get(f"{API}/audit", headers=analyst).status_code == 403
    assert client.get(f"{API}/audit", headers=admin).status_code == 200
    assert client.delete(f"{API}/files/{fid}", headers=owner).status_code == 204


# ---------------------------------------------------------------------------------------- quotas -------
def test_storage_and_upload_quotas(fx, monkeypatch):
    client, _, _ = fx
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_MAX_FILES", "2")
    upload_ok(client, S.png(b"1")), upload_ok(client, S.png(b"2"))
    r = up(client, S.png(b"3"))
    assert r.status_code == 429 and "stored file limit" in r.json()["detail"]
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_MAX_FILES", "100")
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_UPLOADS_PER_HOUR", "2")
    assert "last hour" in up(client, S.png(b"4")).json()["detail"]
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_UPLOADS_PER_HOUR", "100")
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_MAX_TOTAL_MB", "1")
    assert "storage limit" in up(client, S.png(b"x" * 1_100_000)).json()["detail"]


def test_concurrent_analysis_limit(fx, monkeypatch):
    client, sessions, _ = fx
    ids = [upload_ok(client, S.png(bytes([i])), f"{i}.png")["id"] for i in range(3)]
    with sessions() as db:
        for fid in ids[:2]:
            db.get(ForensicFile, fid).status = "analyzing"
        db.commit()
    r = client.post(f"{API}/files/{ids[2]}/analyze")
    assert r.status_code == 429 and "Too many analyses" in r.json()["detail"]
    assert client.post(f"{API}/files/{ids[0]}/analyze").status_code == 409  # already running


# ------------------------------------------------------------------------------- lifecycle and failures --
def test_delete_removes_rows_and_encrypted_file(fx):
    client, sessions, store = fx
    detail = analyzed(client, S.png(S.zip_bytes()))
    assert list(store.rglob("*.csf"))
    assert client.delete(f"{API}/files/{detail['id']}").status_code == 204
    assert client.get(f"{API}/files/{detail['id']}").status_code == 404
    assert not list(store.rglob("*.csf"))
    with sessions() as db:
        assert db.scalars(select(ForensicFinding)).all() == [] and db.scalars(select(EmbeddedItem)).all() == []


def test_cannot_delete_while_analyzing_and_cancel_needs_a_running_job(fx):
    client, sessions, _ = fx
    fid = upload_ok(client)["id"]
    assert client.post(f"{API}/files/{fid}/cancel").status_code == 409
    with sessions() as db:
        db.get(ForensicFile, fid).status = "analyzing"
        db.commit()
    assert client.delete(f"{API}/files/{fid}").status_code == 409
    assert client.post(f"{API}/files/{fid}/cancel").status_code == 202


@pytest.mark.parametrize("error,status,text", [
    (RuntimeError("The analysis process stopped without a result."), "failed", "stopped without a result"),
    (TimeoutError("The analysis took too long and was stopped."), "failed", "took too long"),
    (isolation.AnalysisCancelled(), "cancelled", "Cancelled"),
    (ValueError("unexpected"), "failed", "stopped unexpectedly")])
def test_failures_are_recorded_and_the_file_can_be_analyzed_again(fx, monkeypatch, error, status, text):
    client, _, _ = fx
    fid = upload_ok(client, S.png(S.zip_bytes()))["id"]
    good = isolation.run_isolated

    def boom(*a, **k):
        raise error
    monkeypatch.setattr(isolation, "run_isolated", boom)
    client.post(f"{API}/files/{fid}/analyze")
    detail = client.get(f"{API}/files/{fid}").json()
    assert detail["status"] == status and text in detail["error"] and detail["risk"] is None
    monkeypatch.setattr(isolation, "run_isolated", good)
    client.post(f"{API}/files/{fid}/analyze")
    assert client.get(f"{API}/files/{fid}").json()["status"] == "analyzed"


def test_a_damaged_stored_file_is_reported_as_gone(fx):
    client, _, store = fx
    fid = upload_ok(client)["id"]
    path = next(store.rglob("*.csf"))
    path.write_bytes(path.read_bytes()[:-3] + b"xyz")
    assert client.get(f"{API}/files/{fid}/hex").status_code == 410
    client.post(f"{API}/files/{fid}/analyze")
    detail = client.get(f"{API}/files/{fid}").json()
    assert detail["status"] == "failed" and "integrity check" in detail["error"]


def test_expired_files_are_purged_and_interrupted_jobs_recovered(fx):
    client, sessions, store = fx
    old = upload_ok(client, S.png(b"o"), "old.png")["id"]
    busy = upload_ok(client, S.png(b"b"), "busy.png")["id"]
    with sessions() as db:
        db.get(ForensicFile, old).expires_at = utcnow() - timedelta(days=1)
        db.get(ForensicFile, busy).status = "analyzing"
        db.commit()
        assert worker.recover_interrupted(db) == 1
        assert worker.purge_expired(db) == 1
    assert client.get(f"{API}/files/{old}").status_code == 404
    detail = client.get(f"{API}/files/{busy}").json()
    assert detail["status"] == "failed" and "restarted" in detail["error"]
    assert len(list(store.rglob("*.csf"))) == 1


def test_retention_setting_is_applied_and_clamped(fx, monkeypatch):
    client, _, _ = fx
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_RETENTION_DAYS", "7")
    item = upload_ok(client)
    from datetime import datetime
    exp, up_at = (datetime.fromisoformat(item[k]) for k in ("expires_at", "uploaded_at"))
    assert 6.9 < (exp - up_at).total_seconds() / 86400 < 7.1
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_RETENTION_DAYS", "99999")
    assert worker.retention_days() == 365


# ------------------------------------------------------------------------------------------- cases ------
def test_cases_group_files_and_keep_notes(fx):
    client, _, _ = fx
    case = client.post(f"{API}/cases", json={"name": "Incident 42", "description": "Suspicious images"}).json()
    f1 = upload_ok(client, S.png(b"1"), "one.png", case_id=case["id"])
    f2 = upload_ok(client, S.png(b"2"), "two.png")
    assert client.post(f"{API}/files/{f2['id']}/assign", json={"case_id": case["id"]}).json()["case_id"] == case["id"]
    note = client.post(f"{API}/cases/{case['id']}/notes", json={"text": "Looks like <b>appended</b> data"}).json()
    assert "<b>" in note["text"]  # stored as plain text; the page shows it with textContent
    listed = client.get(f"{API}/cases").json()["items"]
    assert listed[0]["files"] == 2
    full = client.get(f"{API}/cases/{case['id']}").json()
    assert {f["id"] for f in full["files"]} == {f1["id"], f2["id"]} and len(full["notes"]) == 1
    assert client.post(f"{API}/files/{f1['id']}/assign", json={"case_id": None}).json()["case_id"] is None
    assert client.get(f"{API}/files", params={"case_id": case["id"]}).json()["total"] == 1
    assert client.post(f"{API}/cases", json={"name": ""}).status_code == 422
    assert client.post(f"{API}/cases/{case['id']}/notes", json={"text": "x" * 5000}).status_code == 422


def test_audit_trail_records_actions_without_file_contents(fx):
    client, sessions, _ = fx
    detail = analyzed(client, S.png(b"CONFIDENTIAL-TAIL" * 10), "audit.png")
    client.get(f"{API}/files/{detail['id']}/hex")
    client.get(f"{API}/files/{detail['id']}/search", params={"query": "CONFIDENTIAL"})
    client.delete(f"{API}/files/{detail['id']}")
    with sessions() as db:
        rows = db.scalars(select(ForensicAudit).order_by(ForensicAudit.created_at)).all()
    actions = [r.action for r in rows]
    for expected in ("file.uploaded", "analysis.requested", "analysis.analyzed", "file.hex_read", "file.searched", "file.deleted"):
        assert expected in actions, actions
    assert not any("CONFIDENTIAL" in (r.detail or "") for r in rows)
    shown = client.get(f"{API}/audit").json()["items"]
    assert shown and all(set(i) == {"id", "action", "file_id", "detail", "created_at"} for i in shown)


def test_dashboard_lists_the_new_module(fx):
    client, _, _ = fx
    ids = [m["id"] for m in client.get("/api/dashboard").json()["modules"]]
    assert "stego-analyzer" in ids and "stego" in ids


def test_settings_page_shows_real_analyzer_configuration_and_warns_without_a_key(fx, monkeypatch):
    client, _, _ = fx

    def rows():
        data = client.get("/api/settings").json()
        return {r["label"]: r for s in data["sections"] for r in s["rows"] if "Analyzer" in r["label"]}
    ok = rows()
    assert ok["Steganography Analyzer storage"]["status"] == "ok" and ok["Steganography Analyzer file size"]["value"] == "25 MB per file"
    monkeypatch.setenv("CYBERSHIELD_FORENSICS_RETENTION_DAYS", "9")
    assert rows()["Steganography Analyzer retention"]["value"].startswith("9 days")

    def no_key():
        raise storage.StorageUnavailable("no key")
    monkeypatch.setattr(storage, "_key", no_key)
    warn = rows()["Steganography Analyzer storage"]
    assert warn["status"] == "warn" and "CYBERSHIELD_FORENSICS_KEY" in warn["hint"]
    assert "must-not-appear" not in str(rows())  # values of secrets are never shown
