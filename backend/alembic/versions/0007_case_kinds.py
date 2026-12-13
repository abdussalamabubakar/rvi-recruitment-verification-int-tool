"""Add investigations.input_kind (text | image) — records how a case was
created; the verification pipeline branches on it.

Revision ID: 0007_case_kinds
Revises: 0006_link_checks
Create Date: 2026-10-07
"""
import sqlalchemy as sa

from alembic import op

revision = "0007_case_kinds"
down_revision = "0006_link_checks"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("investigations", sa.Column("input_kind", sa.String(length=16), nullable=False, server_default="text"))
    op.create_index("ix_investigations_created", "investigations", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_investigations_created", table_name="investigations")
    op.drop_column("investigations", "input_kind")
