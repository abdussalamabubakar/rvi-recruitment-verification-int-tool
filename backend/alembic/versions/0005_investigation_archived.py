"""Add archive flag to investigations."""
from alembic import op
import sqlalchemy as sa

revision = "0005_investigation_archived"
down_revision = "0004_screenshots_ai_verdicts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("investigations", sa.Column("archived", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("investigations", "archived")
