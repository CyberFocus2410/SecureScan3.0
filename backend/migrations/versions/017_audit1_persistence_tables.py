"""Add tenant-scoped persistence tables for WO-06, 12, 13, 14, 15, 16 (AUDIT 1)."""
from alembic import op
import sqlalchemy as sa


revision = "017_audit1_persistence_tables"
down_revision = "016_repo_intelligence_atlas"
branch_labels = None
depends_on = None

_NEW_TABLES = (
    "platform_settings",
    "release_gate_decisions",
    "monitoring_alerts",
    "monitoring_enrollments",
    "remediation_proposals",
    "risk_scenarios",
    "swarm_approvals",
    "swarm_tasks",
)


def upgrade():
    op.create_table(
        "swarm_tasks",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("agent_id", sa.String(length=32), nullable=False),
        sa.Column("task_type", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("payload_json", sa.JSON(), nullable=False),
        sa.Column("result_json", sa.JSON(), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint("agent_id <> '' AND task_type <> '' AND status <> ''", name="ck_swarm_tasks_nonempty"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_swarm_tasks_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_swarm_tasks_organization_id", "swarm_tasks", ["organization_id"], unique=False)
    op.create_index("ix_swarm_tasks_project_id", "swarm_tasks", ["project_id"], unique=False)
    op.create_index("ix_swarm_tasks_agent_id", "swarm_tasks", ["agent_id"], unique=False)

    op.create_table(
        "swarm_approvals",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("task_id", sa.String(length=36), nullable=False),
        sa.Column("proposer_agent_id", sa.String(length=64), nullable=False),
        sa.Column("approver_user_id", sa.String(length=36), nullable=True),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("decided_at", sa.DateTime(), nullable=True),
        sa.CheckConstraint("decision IN ('pending', 'approved', 'rejected')", name="ck_swarm_approvals_decision"),
        sa.CheckConstraint(
            "approver_user_id IS NULL OR approver_user_id <> proposer_agent_id",
            name="ck_swarm_approvals_no_self",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_swarm_approvals_project_org",
        ),
        sa.ForeignKeyConstraint(["task_id"], ["swarm_tasks.id"], ondelete="CASCADE", name="fk_swarm_approvals_task"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_swarm_approvals_organization_id", "swarm_approvals", ["organization_id"], unique=False)
    op.create_index("ix_swarm_approvals_project_id", "swarm_approvals", ["project_id"], unique=False)
    op.create_index("ix_swarm_approvals_task_id", "swarm_approvals", ["task_id"], unique=False)

    op.create_table(
        "risk_scenarios",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("engine_id", sa.String(length=32), nullable=False),
        sa.Column("assumptions_json", sa.JSON(), nullable=False),
        sa.Column("frequency_min", sa.Float(), nullable=False),
        sa.Column("frequency_mode", sa.Float(), nullable=False),
        sa.Column("frequency_max", sa.Float(), nullable=False),
        sa.Column("loss_min", sa.Float(), nullable=False),
        sa.Column("loss_mode", sa.Float(), nullable=False),
        sa.Column("loss_max", sa.Float(), nullable=False),
        sa.Column("expected_annual_loss", sa.Float(), nullable=False),
        sa.Column("p95_loss", sa.Float(), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint("name <> '' AND engine_id <> ''", name="ck_risk_scenarios_nonempty"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_risk_scenarios_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_risk_scenarios_organization_id", "risk_scenarios", ["organization_id"], unique=False)
    op.create_index("ix_risk_scenarios_project_id", "risk_scenarios", ["project_id"], unique=False)

    op.create_table(
        "remediation_proposals",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=64), nullable=False),
        sa.Column("proposer_agent_id", sa.String(length=64), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("patch_diff", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("retest_passed", sa.Boolean(), nullable=False),
        sa.Column("approver_user_id", sa.String(length=36), nullable=True),
        sa.Column("live_github_writes", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("decided_at", sa.DateTime(), nullable=True),
        sa.CheckConstraint(
            "status IN ('proposed', 'retested', 'approved', 'rejected')",
            name="ck_remediation_proposals_status",
        ),
        sa.CheckConstraint(
            "approver_user_id IS NULL OR approver_user_id <> proposer_agent_id",
            name="ck_remediation_proposals_no_self_approval",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_remediation_proposals_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_remediation_proposals_organization_id", "remediation_proposals", ["organization_id"], unique=False)
    op.create_index("ix_remediation_proposals_project_id", "remediation_proposals", ["project_id"], unique=False)
    op.create_index("ix_remediation_proposals_finding_id", "remediation_proposals", ["finding_id"], unique=False)

    op.create_table(
        "monitoring_enrollments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("target_uri", sa.String(length=1024), nullable=False),
        sa.Column("categories_json", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("consent_record_id", sa.String(length=64), nullable=True),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint("status IN ('ACTIVE', 'PAUSED', 'REVOKED')", name="ck_monitoring_enrollments_status"),
        sa.CheckConstraint("target_uri <> ''", name="ck_monitoring_enrollments_uri"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_monitoring_enrollments_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_monitoring_enrollments_organization_id", "monitoring_enrollments", ["organization_id"], unique=False)
    op.create_index("ix_monitoring_enrollments_project_id", "monitoring_enrollments", ["project_id"], unique=False)

    op.create_table(
        "monitoring_alerts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("enrollment_id", sa.String(length=36), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("resolved_at", sa.DateTime(), nullable=True),
        sa.CheckConstraint(
            "status IN ('open', 'acknowledged', 'resolved', 'reopened')",
            name="ck_monitoring_alerts_status",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_monitoring_alerts_project_org",
        ),
        sa.ForeignKeyConstraint(
            ["enrollment_id"],
            ["monitoring_enrollments.id"],
            ondelete="CASCADE",
            name="fk_monitoring_alerts_enrollment",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_monitoring_alerts_organization_id", "monitoring_alerts", ["organization_id"], unique=False)
    op.create_index("ix_monitoring_alerts_project_id", "monitoring_alerts", ["project_id"], unique=False)
    op.create_index("ix_monitoring_alerts_enrollment_id", "monitoring_alerts", ["enrollment_id"], unique=False)
    op.create_index("ix_monitoring_alerts_category", "monitoring_alerts", ["category"], unique=False)

    op.create_table(
        "release_gate_decisions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=128), nullable=False),
        sa.Column("decision", sa.String(length=64), nullable=False),
        sa.Column("evaluated_findings", sa.Integer(), nullable=False),
        sa.Column("missing_engines_json", sa.JSON(), nullable=False),
        sa.Column("gate_breakdown_json", sa.JSON(), nullable=False),
        sa.Column("coverage_limitations_json", sa.JSON(), nullable=False),
        sa.Column("decided_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint("decision <> '' AND scan_id <> ''", name="ck_release_gate_decisions_nonempty"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_release_gate_decisions_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_release_gate_decisions_organization_id", "release_gate_decisions", ["organization_id"], unique=False)
    op.create_index("ix_release_gate_decisions_project_id", "release_gate_decisions", ["project_id"], unique=False)
    op.create_index("ix_release_gate_decisions_scan_id", "release_gate_decisions", ["scan_id"], unique=False)

    op.create_table(
        "platform_settings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("setting_key", sa.String(length=128), nullable=False),
        sa.Column("setting_value_json", sa.JSON(), nullable=False),
        sa.Column("updated_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint("setting_key <> ''", name="ck_platform_settings_key"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_platform_settings_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "project_id", "setting_key", name="uq_platform_settings_key"),
    )
    op.create_index("ix_platform_settings_organization_id", "platform_settings", ["organization_id"], unique=False)
    op.create_index("ix_platform_settings_project_id", "platform_settings", ["project_id"], unique=False)


def downgrade():
    for tbl in _NEW_TABLES:
        op.drop_table(tbl)
