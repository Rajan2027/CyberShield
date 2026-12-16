"""lesson progress

Revision ID: 20261211_09
Revises: 20261210_08
Create Date: 2026-12-11
"""
import sqlalchemy as sa
from alembic import op

revision = "20261211_09"
down_revision = "20261210_08"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "cs_lesson_progress",
        sa.Column("user_id", sa.String(36), primary_key=True),
        sa.Column("lesson_id", sa.String(40), primary_key=True),
        sa.Column("attempts", sa.Integer, nullable=False, server_default="0"),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade():
    op.drop_table("cs_lesson_progress")
