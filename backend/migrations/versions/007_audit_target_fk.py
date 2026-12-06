"""Align audit target references with the ORM and reject orphan data."""
from alembic import op
import sqlalchemy as sa

revision = "007_audit_target_fk"
down_revision = "006_evidence_scope"
branch_labels = None
depends_on = None

CONSTRAINT = "fk_audits_target_id_targets"


def upgrade():
    if not op.get_context().as_sql:
        orphan = op.get_bind().execute(sa.text(
            "SELECT 1 FROM audits LEFT JOIN targets ON audits.target_id = targets.id "
            "WHERE audits.target_id IS NOT NULL AND targets.id IS NULL LIMIT 1"
        )).first()
        if orphan is not None:
            raise RuntimeError("Audit target references include orphan IDs. Review the data before enabling the constraint.")
    with op.batch_alter_table("audits") as batch:
        batch.create_foreign_key(CONSTRAINT, "targets", ["target_id"], ["id"], ondelete="SET NULL")


def downgrade():
    with op.batch_alter_table("audits") as batch:
        batch.drop_constraint(CONSTRAINT, type_="foreignkey")
