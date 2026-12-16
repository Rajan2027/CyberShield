"""hash-chained audit log

Revision ID: 20261208_06
Revises: 20261127_05
Create Date: 2026-12-08
"""
import sqlalchemy as sa
from alembic import op

revision = "20261208_06"
down_revision = "20261127_05"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "cs_audit_chain",
        sa.Column("seq", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("event_id", sa.String(36), nullable=False, unique=True),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("actor_user_id", sa.String(36), nullable=True),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("resource_type", sa.String(80), nullable=False),
        sa.Column("resource_id", sa.String(200), nullable=True),
        sa.Column("source_ip", sa.String(64), nullable=True),
        sa.Column("detail", sa.String(300), nullable=False, server_default=""),
        sa.Column("ts", sa.String(32), nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("hash", sa.String(64), nullable=False),
    )
    op.create_index("ix_cs_audit_chain_organization_id", "cs_audit_chain", ["organization_id"])
    op.create_index("ix_cs_audit_chain_action", "cs_audit_chain", ["action"])


def downgrade():
    op.drop_index("ix_cs_audit_chain_action", table_name="cs_audit_chain")
    op.drop_index("ix_cs_audit_chain_organization_id", table_name="cs_audit_chain")
    op.drop_table("cs_audit_chain")
