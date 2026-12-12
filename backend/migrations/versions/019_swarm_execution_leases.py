"""Add authoritative swarm_execution_leases table for transactional Swarm fencing (WP-05B)."""
from alembic import op
import sqlalchemy as sa


revision = "019_swarm_execution_leases"
down_revision = "018_multi_provider_auth"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "swarm_execution_leases",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("run_id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("worker_id", sa.String(length=128), nullable=False),
        sa.Column("lease_token", sa.String(length=64), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("state", sa.String(length=32), nullable=False, server_default="active"),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_swarm_exec_leases_project_org",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["swarm_tasks.id"],
            ondelete="CASCADE",
            name="fk_swarm_exec_leases_run",
        ),
        sa.UniqueConstraint("run_id", name="uq_swarm_exec_leases_run_id"),
        sa.CheckConstraint(
            "state IN ('active', 'revoked', 'released', 'expired')",
            name="ck_swarm_exec_leases_state",
        ),
        sa.CheckConstraint("attempt >= 1", name="ck_swarm_exec_leases_attempt"),
    )
    op.create_index("ix_swarm_execution_leases_run_id", "swarm_execution_leases", ["run_id"], unique=False)
    op.create_index("ix_swarm_execution_leases_organization_id", "swarm_execution_leases", ["organization_id"], unique=False)
    op.create_index("ix_swarm_execution_leases_project_id", "swarm_execution_leases", ["project_id"], unique=False)


def downgrade():
    op.drop_index("ix_swarm_execution_leases_project_id", table_name="swarm_execution_leases")
    op.drop_index("ix_swarm_execution_leases_organization_id", table_name="swarm_execution_leases")
    op.drop_index("ix_swarm_execution_leases_run_id", table_name="swarm_execution_leases")
    op.drop_table("swarm_execution_leases")
