"""two-factor sign-in tables

Revision ID: 20261209_07
Revises: 20261208_06
Create Date: 2026-12-09
"""
import sqlalchemy as sa
from alembic import op

revision = "20261209_07"
down_revision = "20261208_06"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "cs_user_totp",
        sa.Column("user_id", sa.String(36), primary_key=True),
        sa.Column("secret_enc", sa.String(300), nullable=False),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("last_step", sa.Integer, nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_table(
        "cs_user_recovery",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), nullable=False),
        sa.Column("code_hash", sa.String(64), nullable=False),
    )
    op.create_index("ix_cs_user_recovery_user_id", "cs_user_recovery", ["user_id"])


def downgrade():
    op.drop_index("ix_cs_user_recovery_user_id", table_name="cs_user_recovery")
    op.drop_table("cs_user_recovery")
    op.drop_table("cs_user_totp")
