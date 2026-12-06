"""Scope public registration metadata and label report generations."""
from alembic import op
import sqlalchemy as sa

revision = "006_evidence_scope"
down_revision = "005_repository_access"
branch_labels = None
depends_on = None

NAMING = {"uq": "uq_%(table_name)s_%(column_0_name)s"}


def upgrade():
    unique_name = (
        "repositories_canonical_url_key"
        if op.get_context().dialect.name == "postgresql"
        else "uq_repositories_canonical_url"
    )
    with op.batch_alter_table("repositories", naming_convention=NAMING) as batch:
        batch.drop_constraint(unique_name, type_="unique")
    op.add_column("report_artifacts", sa.Column("evidence_revision", sa.String(24), nullable=True))


def downgrade():
    if not op.get_context().as_sql:
        duplicate = op.get_bind().execute(sa.text(
            "SELECT 1 FROM repositories GROUP BY canonical_url HAVING COUNT(*) > 1 LIMIT 1"
        )).first()
        if duplicate is not None:
            raise RuntimeError("Cannot restore global URL uniqueness while session-specific repository records exist.")
    with op.batch_alter_table("repositories", naming_convention=NAMING) as batch:
        name = (
            "repositories_canonical_url_key"
            if op.get_context().dialect.name == "postgresql"
            else "uq_repositories_canonical_url"
        )
        batch.create_unique_constraint(name, ["canonical_url"])
    op.drop_column("report_artifacts", "evidence_revision")
