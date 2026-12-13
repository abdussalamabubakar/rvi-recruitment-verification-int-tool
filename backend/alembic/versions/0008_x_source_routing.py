"""X/Twitter source routing fields on ai_verdicts.

Records which platform a claim was detected from ("x" or NULL) and whether
the X-source check had to be skipped (Grok unavailable, fallback AI ran).

Revision ID: 0009
Revises: 0008
Create Date: 2026-10-06
"""
import sqlalchemy as sa

from alembic import op

revision = "0008_x_source_routing"
down_revision = "0007_case_kinds"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ai_verdicts", sa.Column("source_platform", sa.String(length=16), nullable=True))
    op.add_column("ai_verdicts", sa.Column("x_source_check_unavailable", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("ai_verdicts", "x_source_check_unavailable")
    op.drop_column("ai_verdicts", "source_platform")
