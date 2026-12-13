"""Add archive flag to investigations."""
import sqlalchemy as sa

from alembic import op

revision = "0005_investigation_archived"
down_revision = "0004_screenshots_ai_verdicts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("investigations", sa.Column("archived", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("investigations", "archived")
