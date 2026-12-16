"""Guards the shipped deployment files against regressions (non-root, no baked-in secrets)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_dockerfile_runs_unprivileged_with_healthcheck_and_migrations():
    text = (ROOT / "Dockerfile").read_text()
    assert re.search(r"^USER\s+(?!root)\S+", text, re.M)
    assert "HEALTHCHECK" in text and "alembic" in text and "--no-server-header" in text
    assert not re.search(r"(SECRET|PASSWORD|SIGNING_KEY)\s*=\s*\S+", text)


def test_compose_requires_secrets_and_hardens_the_container():
    text = (ROOT / "docker-compose.yml").read_text()
    for name in ("POSTGRES_PASSWORD", "CYBERSHIELD_AUTH_SECRET", "CYBERSHIELD_AGENT_SIGNING_KEY", "CYBERSHIELD_BOOTSTRAP_TOKEN"):
        assert f"${{{name}:?" in text, name  # compose aborts when the secret is unset
    assert "read_only: true" in text and "cap_drop: [ALL]" in text and "no-new-privileges" in text
    assert '"127.0.0.1:8000:8000"' in text


def test_dockerignore_keeps_secrets_and_databases_out_of_the_image():
    ignored = (ROOT / ".dockerignore").read_text().split()
    for item in (".env", "*.db", "*.key", "data"):
        assert item in ignored
