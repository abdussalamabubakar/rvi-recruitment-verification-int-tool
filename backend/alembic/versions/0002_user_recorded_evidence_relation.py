"""Add claim relationship vocabulary to evidence records."""
import sqlalchemy as sa

from alembic import op

revision = "0002_evidence_relation"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "evidence",
        sa.Column("relation", sa.String(24), nullable=False, server_default="context"),
    )


def downgrade() -> None:
    op.drop_column("evidence", "relation")
