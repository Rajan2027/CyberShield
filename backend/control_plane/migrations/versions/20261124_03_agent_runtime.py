"""agent job claim and result lifecycle

Revision ID: 20261124_03
Revises: 20261124_02
Create Date: 2026-11-24
"""
from alembic import op
import sqlalchemy as sa
revision = "20261124_03"
down_revision = "20261124_02"
branch_labels = None
depends_on = None

def upgrade():
    op.add_column("cs_agent_jobs", sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("cs_agent_jobs", sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("cs_agent_jobs", sa.Column("result_json", sa.Text(), nullable=True))
    op.add_column("cs_agent_jobs", sa.Column("result_signature", sa.String(128), nullable=True))

def downgrade():
    op.drop_column("cs_agent_jobs", "result_signature")
    op.drop_column("cs_agent_jobs", "result_json")
    op.drop_column("cs_agent_jobs", "completed_at")
    op.drop_column("cs_agent_jobs", "claimed_at")
