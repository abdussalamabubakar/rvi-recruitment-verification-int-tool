"""Track bounded user-requested retries for each collection run."""
from alembic import op
import sqlalchemy as sa

revision = "0003_bounded_manual_retries"
down_revision = "0002_evidence_relation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "collection_runs",
        sa.Column("manual_retry_count", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_column("collection_runs", "manual_retry_count")
