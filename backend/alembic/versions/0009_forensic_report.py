"""Forensic report fields on ai_verdicts (steering-layer output, ADR-007).

report: full markdown forensic report; risk_score 0-100; primary_threat;
next_steps: 2-3 recommended independent actions.

Revision ID: 0009_forensic_report
Revises: 0008_x_source_routing
Create Date: 2026-10-06
"""
import sqlalchemy as sa

from alembic import op

revision = "0009_forensic_report"
down_revision = "0008_x_source_routing"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ai_verdicts", sa.Column("report", sa.Text(), nullable=True))
    op.add_column("ai_verdicts", sa.Column("risk_score", sa.Integer(), nullable=True))
    op.add_column("ai_verdicts", sa.Column("primary_threat", sa.String(length=80), nullable=True))
    op.add_column("ai_verdicts", sa.Column("next_steps", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("ai_verdicts", "next_steps")
    op.drop_column("ai_verdicts", "primary_threat")
    op.drop_column("ai_verdicts", "risk_score")
    op.drop_column("ai_verdicts", "report")
