"""Create evidence lookup indexes already modeled by the ORM."""
from alembic import op
import sqlalchemy as sa

revision = "008_evidence_indexes"
down_revision = "007_audit_target_fk"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("scanner_runs", sa.Column("provenance", sa.JSON(), nullable=True))
    op.create_index("ix_evidence_finding_id", "evidence", ["finding_id"])
    op.create_index("ix_evidence_control_result_id", "evidence", ["control_result_id"])


def downgrade():
    op.drop_index("ix_evidence_control_result_id", table_name="evidence")
    op.drop_index("ix_evidence_finding_id", table_name="evidence")
    op.drop_column("scanner_runs", "provenance")
