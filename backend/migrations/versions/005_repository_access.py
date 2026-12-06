"""Add repository session grants and recover existing audit ownership."""
from alembic import op
import sqlalchemy as sa

revision = "005_repository_access"
down_revision = "004_add_finding_lifecycle_columns"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "repository_access",
        sa.Column("repository_id", sa.String(36), sa.ForeignKey("repositories.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("session_id", sa.String(64), primary_key=True),
    )
    op.execute(sa.text(
        "INSERT INTO repository_access (repository_id, session_id) "
        "SELECT DISTINCT repository_id, session_id FROM audits"
    ))


def downgrade():
    op.drop_table("repository_access")
