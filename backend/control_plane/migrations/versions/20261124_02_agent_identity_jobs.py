"""agent cryptographic identities and signed jobs

Revision ID: 20261124_02
Revises: 6dad3c9d4f6e
Create Date: 2026-11-24
"""
from alembic import op
import sqlalchemy as sa

revision = "20261124_02"
down_revision = "6dad3c9d4f6e"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "cs_agents",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), sa.ForeignKey("cs_organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("public_key", sa.String(128), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="active"),
        sa.Column("agent_version", sa.String(40), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_cs_agents_organization_id", "cs_agents", ["organization_id"])
    op.create_index("ix_cs_agents_status", "cs_agents", ["status"])

    op.create_table(
        "cs_agent_enrollment_tokens",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), sa.ForeignKey("cs_organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("cs_users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_cs_agent_enrollment_tokens_organization_id", "cs_agent_enrollment_tokens", ["organization_id"])
    op.create_index("ix_cs_agent_enrollment_tokens_token_hash", "cs_agent_enrollment_tokens", ["token_hash"], unique=True)
    op.create_index("ix_cs_agent_enrollment_tokens_expires_at", "cs_agent_enrollment_tokens", ["expires_at"])

    op.create_table(
        "cs_agent_request_nonces",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("agent_id", sa.String(36), sa.ForeignKey("cs_agents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("nonce", sa.String(96), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("agent_id", "nonce", name="uq_cs_agent_nonce"),
    )
    op.create_index("ix_cs_agent_request_nonces_agent_id", "cs_agent_request_nonces", ["agent_id"])

    op.create_table(
        "cs_agent_jobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), sa.ForeignKey("cs_organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("agent_id", sa.String(36), sa.ForeignKey("cs_agents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("cs_users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("capability", sa.String(80), nullable=False),
        sa.Column("signed_envelope", sa.Text(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="issued"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_cs_agent_jobs_organization_id", "cs_agent_jobs", ["organization_id"])
    op.create_index("ix_cs_agent_jobs_agent_id", "cs_agent_jobs", ["agent_id"])
    op.create_index("ix_cs_agent_jobs_capability", "cs_agent_jobs", ["capability"])
    op.create_index("ix_cs_agent_jobs_status", "cs_agent_jobs", ["status"])


def downgrade():
    op.drop_index("ix_cs_agent_jobs_status", table_name="cs_agent_jobs")
    op.drop_index("ix_cs_agent_jobs_capability", table_name="cs_agent_jobs")
    op.drop_index("ix_cs_agent_jobs_agent_id", table_name="cs_agent_jobs")
    op.drop_index("ix_cs_agent_jobs_organization_id", table_name="cs_agent_jobs")
    op.drop_table("cs_agent_jobs")
    op.drop_index("ix_cs_agent_request_nonces_agent_id", table_name="cs_agent_request_nonces")
    op.drop_table("cs_agent_request_nonces")
    op.drop_index("ix_cs_agent_enrollment_tokens_expires_at", table_name="cs_agent_enrollment_tokens")
    op.drop_index("ix_cs_agent_enrollment_tokens_token_hash", table_name="cs_agent_enrollment_tokens")
    op.drop_index("ix_cs_agent_enrollment_tokens_organization_id", table_name="cs_agent_enrollment_tokens")
    op.drop_table("cs_agent_enrollment_tokens")
    op.drop_index("ix_cs_agents_status", table_name="cs_agents")
    op.drop_index("ix_cs_agents_organization_id", table_name="cs_agents")
    op.drop_table("cs_agents")
