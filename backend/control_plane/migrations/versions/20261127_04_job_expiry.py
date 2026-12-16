"""persist job expiry as an indexed column

Revision ID: 20261127_04
Revises: 20261124_03
Create Date: 2026-11-27
"""
import json
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

revision = "20261127_04"
down_revision = "20261124_03"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("cs_agent_jobs", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_cs_agent_jobs_expires_at", "cs_agent_jobs", ["expires_at"])
    bind = op.get_bind()
    jobs = sa.table("cs_agent_jobs", sa.column("id", sa.String), sa.column("signed_envelope", sa.Text),
                    sa.column("expires_at", sa.DateTime(timezone=True)))
    for row in bind.execute(sa.select(jobs.c.id, jobs.c.signed_envelope)).all():
        try:
            stamp = datetime.fromtimestamp(int(json.loads(row.signed_envelope)["expires_at"]), timezone.utc)
        except Exception:
            continue
        bind.execute(jobs.update().where(jobs.c.id == row.id).values(expires_at=stamp))


def downgrade():
    op.drop_index("ix_cs_agent_jobs_expires_at", table_name="cs_agent_jobs")
    op.drop_column("cs_agent_jobs", "expires_at")
