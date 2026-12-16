"""Security headers, request ids and structured access logs on the HTTP layer."""
import json
import logging

from fastapi.testclient import TestClient

from backend.main import SECURITY_HEADERS, app


def test_security_headers_on_api_and_static_responses():
    with TestClient(app) as client:
        for path in ("/api/health", "/"):
            response = client.get(path)
            for name, value in SECURITY_HEADERS.items():
                assert response.headers[name] == value, (path, name)
            assert len(response.headers["x-request-id"]) == 32
        assert client.get("/api/health").headers["cache-control"] == "no-store"
        csp = client.get("/").headers["content-security-policy"]
        assert "'unsafe-inline'" not in csp and "script-src 'self'" in csp


def test_access_log_is_structured_and_omits_query_strings_and_bodies(caplog):
    with caplog.at_level(logging.INFO, logger="cybershield.access"), TestClient(app) as client:
        client.post("/api/password/hash?token=SECRETQUERY", json={"password": "SECRETBODY", "algorithm": "sha256"})
    lines = [json.loads(r.message) for r in caplog.records if r.name == "cybershield.access"]
    entry = next(line for line in lines if line["path"] == "/api/password/hash")
    assert entry["status"] == 200 and entry["method"] == "POST" and entry["duration_ms"] >= 0
    assert "SECRETQUERY" not in caplog.text and "SECRETBODY" not in caplog.text


def test_frontend_formats_validation_errors_readably():
    source = open("frontend/app.js", encoding="utf-8").read()
    assert "function errorText" in source and "[object Object]" not in source


def test_frontend_loads_no_third_party_resources():
    import re
    for name in ("index.html", "styles.css", "app.js", "controlplane.js", "settings.js"):
        text = open(f"frontend/{name}", encoding="utf-8").read()
        assert not re.search(r"(?:src|href)=[\"']https?://|@import\s+url\(['\"]?https?://", text), name


# ------------------------------------------------------------ metrics and tracing
def test_metrics_use_route_templates_and_count_requests(monkeypatch):
    from fastapi.testclient import TestClient
    from backend import metrics
    from backend.main import app
    metrics.reset()
    client = TestClient(app)
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/organizations/abc/jobs/xyz").status_code in (401, 404, 405)
    body = client.get("/metrics")
    assert body.status_code == 200 and body.headers["content-type"].startswith("text/plain")
    text = body.text
    assert 'route="/api/health"' in text and "cybershield_http_requests_total" in text
    assert "/abc/" not in text and "xyz" not in text  # raw identifiers never become labels
    assert "cybershield_http_request_duration_seconds_bucket" in text and 'le="+Inf"' in text


def test_metrics_endpoint_is_hidden_in_production_without_token(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.main import app
    monkeypatch.setenv("CYBERSHIELD_ENV", "production")
    monkeypatch.setenv("CYBERSHIELD_METRICS_TOKEN", "m" * 32)
    client = TestClient(app)
    assert client.get("/metrics").status_code == 404
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 404
    assert client.get("/metrics", headers={"Authorization": "Bearer " + "m" * 32}).status_code == 200
    monkeypatch.delenv("CYBERSHIELD_METRICS_TOKEN")
    assert client.get("/metrics", headers={"Authorization": "Bearer "}).status_code == 404


def test_request_id_is_propagated_only_when_well_formed_and_trace_id_is_logged(caplog):
    import json as _json
    import logging
    from fastapi.testclient import TestClient
    from backend.main import app, access_log
    client = TestClient(app)
    assert client.get("/api/health", headers={"X-Request-ID": "caller-id-12345"}).headers["x-request-id"] == "caller-id-12345"
    hostile = client.get("/api/health", headers={"X-Request-ID": "bad id\r\nX: y"})
    assert hostile.headers["x-request-id"] != "bad id" and len(hostile.headers["x-request-id"]) == 32
    trace = "0af7651916cd43dd8448eb211c80319c"
    access_log.propagate = True
    with caplog.at_level(logging.INFO, logger="cybershield.access"):
        client.get("/api/health", headers={"traceparent": f"00-{trace}-b7ad6b7169203331-01"})
    entries = [_json.loads(r.getMessage()) for r in caplog.records if r.name == "cybershield.access"]
    assert entries[-1]["trace_id"] == trace and entries[-1]["route"] == "/api/health"


def test_controlplane_ui_never_uses_html_injection_or_persistent_token_storage():
    source = open("frontend/controlplane.js", encoding="utf-8").read() + open("frontend/settings.js", encoding="utf-8").read()
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "sessionStorage"):
        assert forbidden not in source, forbidden
    html = open("frontend/index.html", encoding="utf-8").read()
    assert 'data-view="controlplane"' in html and 'src="/controlplane.js"' in html and 'src="/settings.js"' in html
    assert "localStorage" not in open("frontend/controlplane.js", encoding="utf-8").read()  # the sign-in token is never persisted


def test_fresh_dev_database_gets_every_control_plane_table(tmp_path):
    """Regression: tables declared after the first create_all (agents, login failures) were never created."""
    import subprocess, sys, os
    db = tmp_path / "fresh.db"
    env = dict(os.environ, CYBERSHIELD_DATABASE_URL=f"sqlite:///{db}", CYBERSHIELD_ENV="development",
               PYTHONDONTWRITEBYTECODE="1")
    code = ("import backend.main, sqlite3, sys; "
            f"names={{r[0] for r in sqlite3.connect(r'{db}').execute(\"select name from sqlite_master where type='table'\")}}; "
            "need={'cs_login_failures','cs_agent_jobs','cs_agents'}; print(sorted(need-names)); sys.exit(bool(need-names))")
    result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, cwd=".")
    assert result.returncode == 0, result.stdout + result.stderr


def test_email_link_helper_is_offline_and_only_links_known_webmail_over_https():
    js = open("frontend/app.js", encoding="utf-8").read()
    start = js.index("const WEBMAIL=")
    block = js[start:js.index("$('eml-link-check').onclick")]
    assert "fetch(" not in block and "XMLHttpRequest" not in block and "innerHTML" not in block  # never downloads or injects
    assert "url.protocol==='https:'" in block and "noopener" in block
    assert "mail.google.com" in block and "outlook.office.com" in block
