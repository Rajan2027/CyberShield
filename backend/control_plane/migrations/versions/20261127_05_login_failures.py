"""database-backed login throttle

Revision ID: 20261127_05
Revises: 20261127_04
Create Date: 2026-11-27
"""
import sqlalchemy as sa
from alembic import op

revision = "20261127_05"
down_revision = "20261127_04"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "cs_login_failures",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("key_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_cs_login_failures_key_hash", "cs_login_failures", ["key_hash"])
    op.create_index("ix_cs_login_failures_created_at", "cs_login_failures", ["created_at"])


def downgrade():
    op.drop_index("ix_cs_login_failures_created_at", table_name="cs_login_failures")
    op.drop_index("ix_cs_login_failures_key_hash", table_name="cs_login_failures")
    op.drop_table("cs_login_failures")
