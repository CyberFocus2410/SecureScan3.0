"""Add authorization audit events table for RBAC and role-change tracking."""
from alembic import op
import sqlalchemy as sa


revision = "013_authorization_foundation"
down_revision = "012_authenticated_sessions"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "authorization_audit_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("principal_type", sa.String(length=32), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("project_id", sa.String(length=36), nullable=True),
        sa.Column("permission", sa.String(length=64), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=True),
        sa.Column("resource_id", sa.String(length=64), nullable=True),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "decision IN ('ALLOW', 'DENY', 'ROLE_CHANGE', 'REVOCATION')",
            name="ck_authz_audit_events_decision",
        ),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_authorization_audit_events_actor_user_id",
        "authorization_audit_events",
        ["actor_user_id"],
        unique=False,
    )
    op.create_index(
        "ix_authorization_audit_events_organization_id",
        "authorization_audit_events",
        ["organization_id"],
        unique=False,
    )
    op.create_index(
        "ix_authorization_audit_events_project_id",
        "authorization_audit_events",
        ["project_id"],
        unique=False,
    )


def downgrade():
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(sa.text("LOCK TABLE authorization_audit_events IN ACCESS EXCLUSIVE MODE"))
    if connection.execute(sa.text("SELECT 1 FROM authorization_audit_events LIMIT 1")).first():
        raise RuntimeError(
            "Downgrade would discard populated authorization audit events"
        )
    op.drop_index("ix_authorization_audit_events_project_id", table_name="authorization_audit_events")
    op.drop_index("ix_authorization_audit_events_organization_id", table_name="authorization_audit_events")
    op.drop_index("ix_authorization_audit_events_actor_user_id", table_name="authorization_audit_events")
    op.drop_table("authorization_audit_events")
