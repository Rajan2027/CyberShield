"""one-time invitation and password-reset links

Revision ID: 20261210_08
Revises: 20261209_07
Create Date: 2026-12-10
"""
import sqlalchemy as sa
from alembic import op

revision = "20261210_08"
down_revision = "20261209_07"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "cs_link_tokens",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("purpose", sa.String(10), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("organization_id", sa.String(36), nullable=True),
        sa.Column("role", sa.String(20), nullable=True),
        sa.Column("user_id", sa.String(36), nullable=True),
        sa.Column("created_by", sa.String(36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_cs_link_tokens_token_hash", "cs_link_tokens", ["token_hash"], unique=True)
    op.create_index("ix_cs_link_tokens_email", "cs_link_tokens", ["email"])


def downgrade():
    op.drop_index("ix_cs_link_tokens_email", table_name="cs_link_tokens")
    op.drop_index("ix_cs_link_tokens_token_hash", table_name="cs_link_tokens")
    op.drop_table("cs_link_tokens")
