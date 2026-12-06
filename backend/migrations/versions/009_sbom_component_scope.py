"""Preserve validated component scope and installation depth."""
from alembic import op
import sqlalchemy as sa


revision = "009_sbom_component_scope"
down_revision = "008_evidence_indexes"
branch_labels = None
depends_on = None


def upgrade():
    # Inline checks let both engines add nullable columns without a table rebuild.
    op.execute("ALTER TABLE sbom_components ADD COLUMN scope VARCHAR(12) "
               "CONSTRAINT ck_sbom_component_scope CHECK (scope IN ('prod', 'dev', 'optional'))")
    op.execute("ALTER TABLE sbom_components ADD COLUMN depth INTEGER "
               "CONSTRAINT ck_sbom_component_depth CHECK (depth >= 1)")


def downgrade():
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(sa.text("LOCK TABLE sbom_components IN ACCESS EXCLUSIVE MODE"))
    if connection.execute(sa.text(
        "SELECT 1 FROM sbom_components WHERE scope IS NOT NULL OR depth IS NOT NULL LIMIT 1"
    )).first():
        raise RuntimeError("Downgrade would discard validated SBOM component scope or depth")
    op.drop_column("sbom_components", "depth")
    op.drop_column("sbom_components", "scope")
