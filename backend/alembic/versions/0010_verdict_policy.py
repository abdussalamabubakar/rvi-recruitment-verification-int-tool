"""Verdict provenance and the policy record (v2 trust boundary).

``ai_verdicts`` gains what produced a verdict and what the policy layer
changed: ``schema_version``, ``prompt_hash``, ``policy_version``, ``policy``
(the decision record), ``model_verdict`` and ``model_risk_score`` (the model's
proposal before policy), ``citations`` (the evidence-block map), and
``structured_output``. ``primary_threat`` is widened to match the output
contract's limit.

Existing rows are left untouched; their new columns stay NULL, which reads as
"a verdict written before the trust boundary".

Revision ID: 0010_verdict_policy
Revises: 0009_forensic_report
Create Date: 2026-12-13
"""
import sqlalchemy as sa

from alembic import op

revision = "0010_verdict_policy"
down_revision = "0009_forensic_report"
branch_labels = None
depends_on = None

NEW_COLUMNS = (
    sa.Column("schema_version", sa.String(length=40), nullable=True),
    sa.Column("prompt_hash", sa.String(length=64), nullable=True),
    sa.Column("policy_version", sa.String(length=40), nullable=True),
    sa.Column("policy", sa.JSON(), nullable=True),
    sa.Column("model_verdict", sa.String(length=24), nullable=True),
    sa.Column("model_risk_score", sa.Integer(), nullable=True),
    sa.Column("citations", sa.JSON(), nullable=True),
    sa.Column("structured_output", sa.Boolean(), nullable=True),
)


def upgrade() -> None:
    with op.batch_alter_table("ai_verdicts") as batch:
        batch.alter_column("primary_threat", existing_type=sa.String(length=80), type_=sa.String(length=200), existing_nullable=True)
        for column in NEW_COLUMNS:
            batch.add_column(column)


def downgrade() -> None:
    # The old column holds 80 characters; trim rather than fail the rollback.
    op.execute("UPDATE ai_verdicts SET primary_threat = substr(primary_threat, 1, 80) WHERE length(primary_threat) > 80")
    with op.batch_alter_table("ai_verdicts") as batch:
        for column in reversed(NEW_COLUMNS):
            batch.drop_column(column.name)
        batch.alter_column("primary_threat", existing_type=sa.String(length=200), type_=sa.String(length=80), existing_nullable=True)
