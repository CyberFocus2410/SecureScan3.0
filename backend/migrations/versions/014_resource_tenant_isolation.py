"""Add nullable tenant/project ownership columns and composite FKs to top-level resources."""
from alembic import op
import sqlalchemy as sa


revision = "014_resource_tenant_isolation"
down_revision = "013_authorization_foundation"
branch_labels = None
depends_on = None

_TABLES = ("repositories", "targets", "audits")


def upgrade():
    for table in _TABLES:
        with op.batch_alter_table(table) as batch_op:
            batch_op.add_column(sa.Column("organization_id", sa.String(length=36), nullable=True))
            batch_op.add_column(sa.Column("project_id", sa.String(length=36), nullable=True))
            batch_op.add_column(sa.Column("claimed_by_user_id", sa.String(length=36), nullable=True))
            batch_op.create_index(f"ix_{table}_organization_id", ["organization_id"], unique=False)
            batch_op.create_index(f"ix_{table}_project_id", ["project_id"], unique=False)
            batch_op.create_check_constraint(
                f"ck_{table}_tenant_pair",
                "(organization_id IS NULL AND project_id IS NULL) OR "
                "(organization_id IS NOT NULL AND project_id IS NOT NULL)",
            )
            batch_op.create_foreign_key(
                f"fk_{table}_project_org",
                "projects",
                ["project_id", "organization_id"],
                ["id", "organization_id"],
                ondelete="RESTRICT",
            )
            batch_op.create_foreign_key(
                f"fk_{table}_claimed_by_user",
                "users",
                ["claimed_by_user_id"],
                ["id"],
                ondelete="SET NULL",
            )


def downgrade():
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        for table in _TABLES:
            connection.execute(sa.text(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
    for table in _TABLES:
        populated = connection.execute(
            sa.text(
                f"SELECT 1 FROM {table} "
                "WHERE organization_id IS NOT NULL OR project_id IS NOT NULL OR claimed_by_user_id IS NOT NULL "
                "LIMIT 1"
            )
        ).first()
        if populated:
            raise RuntimeError(
                f"Downgrade would discard tenant ownership assignments in {table}"
            )

    for table in reversed(_TABLES):
        with op.batch_alter_table(table) as batch_op:
            batch_op.drop_constraint(f"fk_{table}_claimed_by_user", type_="foreignkey")
            batch_op.drop_constraint(f"fk_{table}_project_org", type_="foreignkey")
            batch_op.drop_constraint(f"ck_{table}_tenant_pair", type_="check")
            batch_op.drop_index(f"ix_{table}_project_id")
            batch_op.drop_index(f"ix_{table}_organization_id")
            batch_op.drop_column("claimed_by_user_id")
            batch_op.drop_column("project_id")
            batch_op.drop_column("organization_id")
