"""Concurrent audit writers on PostgreSQL. Skipped unless CYBERSHIELD_TEST_POSTGRES_URL points at a scratch database."""
import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from backend.control_plane import audit_chain as chain

URL = os.getenv("CYBERSHIELD_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="set CYBERSHIELD_TEST_POSTGRES_URL to run")


def test_parallel_writers_do_not_fork_the_chain():
    engine = create_engine(URL, pool_size=10)
    chain.Base.metadata.create_all(engine, tables=[chain.ChainEvent.__table__])
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM cs_audit_chain"))
    Session = sessionmaker(engine)

    def write(i):
        with Session() as db:
            chain.append(db, action="test.event", actor=None, org=None, resource_type="test", detail=str(i))
            db.commit()

    with ThreadPoolExecutor(10) as pool:
        list(pool.map(write, range(60)))
    with Session() as db:
        verdict = chain.verify(db)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM cs_audit_chain"))
    assert verdict["ok"] is True and verdict["events_checked"] == 60, verdict
