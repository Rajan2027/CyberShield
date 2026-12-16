"""Shared fixtures: isolated in-memory databases for the identity and agent test modules."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.control_plane import identity as ident
from backend.main import app


@pytest.fixture
def identity_client(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    ident.Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    monkeypatch.setattr(ident, "SessionLocal", test_sessions)
    with TestClient(app) as client:
        yield client, test_sessions
    ident.Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def runtime_client(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    ident.Base.metadata.create_all(engine)
    monkeypatch.setattr(ident, "SessionLocal", sessionmaker(bind=engine, autoflush=False, expire_on_commit=False))
    with TestClient(app) as client: yield client
    ident.Base.metadata.drop_all(engine); engine.dispose()
