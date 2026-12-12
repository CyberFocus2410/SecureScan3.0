"""Tenant-scoped SQLAlchemy persistence models for WO-06, 12, 13, 14, 15, 16 (AUDIT 1)."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKeyConstraint,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)

from app.core.db import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid4())


class SwarmTaskModel(Base):
    """Persisted AI Swarm task execution record (WO-06)."""

    __tablename__ = "swarm_tasks"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_swarm_tasks_project_org",
        ),
        CheckConstraint("agent_id <> '' AND task_type <> '' AND status <> ''", name="ck_swarm_tasks_nonempty"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    agent_id = Column(String(32), nullable=False, index=True)
    task_type = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False, default="pending")
    payload_json = Column(JSON, nullable=False, default=dict)
    result_json = Column(JSON, nullable=False, default=dict)
    created_by_user_id = Column(String(36), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)
    updated_at = Column(DateTime, nullable=False, default=_utcnow, onupdate=_utcnow)


class SwarmExecutionLeaseModel(Base):
    """Authoritative persisted single-owner execution lease for a Swarm run (WP-05B Tasks 01-05)."""

    __tablename__ = "swarm_execution_leases"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_swarm_exec_leases_project_org",
        ),
        ForeignKeyConstraint(
            ["run_id"],
            ["swarm_tasks.id"],
            ondelete="CASCADE",
            name="fk_swarm_exec_leases_run",
        ),
        UniqueConstraint("run_id", name="uq_swarm_exec_leases_run_id"),
        CheckConstraint(
            "state IN ('active', 'revoked', 'released', 'expired')",
            name="ck_swarm_exec_leases_state",
        ),
        CheckConstraint("attempt >= 1", name="ck_swarm_exec_leases_attempt"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    run_id = Column(String(36), nullable=False, index=True)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    worker_id = Column(String(128), nullable=False)
    lease_token = Column(String(64), nullable=False)
    attempt = Column(Integer, nullable=False, default=1)
    state = Column(String(32), nullable=False, default="active")
    expires_at = Column(DateTime, nullable=False)
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)
    updated_at = Column(DateTime, nullable=False, default=_utcnow, onupdate=_utcnow)


class SwarmApprovalModel(Base):
    """Persisted AI Swarm human approval record with anti-self-approval constraint (WO-06)."""

    __tablename__ = "swarm_approvals"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_swarm_approvals_project_org",
        ),
        ForeignKeyConstraint(
            ["task_id"],
            ["swarm_tasks.id"],
            ondelete="CASCADE",
            name="fk_swarm_approvals_task",
        ),
        CheckConstraint("decision IN ('pending', 'approved', 'rejected')", name="ck_swarm_approvals_decision"),
        CheckConstraint("approver_user_id IS NULL OR approver_user_id <> proposer_agent_id", name="ck_swarm_approvals_no_self"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    task_id = Column(String(36), nullable=False, index=True)
    proposer_agent_id = Column(String(64), nullable=False)
    approver_user_id = Column(String(36), nullable=True)
    decision = Column(String(32), nullable=False, default="pending")
    reason = Column(Text, nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=_utcnow)
    decided_at = Column(DateTime, nullable=True)


class RiskScenarioModel(Base):
    """Persisted FAIR-inspired financial risk scenario and Monte Carlo summary (WO-12)."""

    __tablename__ = "risk_scenarios"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_risk_scenarios_project_org",
        ),
        CheckConstraint("name <> '' AND engine_id <> ''", name="ck_risk_scenarios_nonempty"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    engine_id = Column(String(32), nullable=False, default="E24")
    assumptions_json = Column(JSON, nullable=False, default=dict)
    frequency_min = Column(Float, nullable=False, default=0.0)
    frequency_mode = Column(Float, nullable=False, default=0.0)
    frequency_max = Column(Float, nullable=False, default=0.0)
    loss_min = Column(Float, nullable=False, default=0.0)
    loss_mode = Column(Float, nullable=False, default=0.0)
    loss_max = Column(Float, nullable=False, default=0.0)
    expected_annual_loss = Column(Float, nullable=False, default=0.0)
    p95_loss = Column(Float, nullable=False, default=0.0)
    created_by_user_id = Column(String(36), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)


class RemediationProposalModel(Base):
    """Persisted Resolve remediation proposal and human approval state (WO-13)."""

    __tablename__ = "remediation_proposals"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_remediation_proposals_project_org",
        ),
        CheckConstraint(
            "status IN ('proposed', 'retested', 'approved', 'rejected')",
            name="ck_remediation_proposals_status",
        ),
        CheckConstraint(
            "approver_user_id IS NULL OR approver_user_id <> proposer_agent_id",
            name="ck_remediation_proposals_no_self_approval",
        ),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    finding_id = Column(String(64), nullable=False, index=True)
    proposer_agent_id = Column(String(64), nullable=False)
    summary = Column(Text, nullable=False, default="")
    patch_diff = Column(Text, nullable=False, default="")
    status = Column(String(32), nullable=False, default="proposed")
    retest_passed = Column(Boolean, nullable=False, default=False)
    approver_user_id = Column(String(36), nullable=True)
    live_github_writes = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=_utcnow)
    decided_at = Column(DateTime, nullable=True)


class MonitoringEnrollmentModel(Base):
    """Persisted Sentinel monitoring target enrollment (WO-14)."""

    __tablename__ = "monitoring_enrollments"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_monitoring_enrollments_project_org",
        ),
        CheckConstraint("status IN ('ACTIVE', 'PAUSED', 'REVOKED')", name="ck_monitoring_enrollments_status"),
        CheckConstraint("target_uri <> ''", name="ck_monitoring_enrollments_uri"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    target_uri = Column(String(1024), nullable=False)
    categories_json = Column(JSON, nullable=False, default=list)
    status = Column(String(32), nullable=False, default="ACTIVE")
    consent_record_id = Column(String(64), nullable=True)
    created_by_user_id = Column(String(36), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)
    updated_at = Column(DateTime, nullable=False, default=_utcnow, onupdate=_utcnow)


class MonitoringAlertModel(Base):
    """Persisted Sentinel monitoring alert (WO-14)."""

    __tablename__ = "monitoring_alerts"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_monitoring_alerts_project_org",
        ),
        ForeignKeyConstraint(
            ["enrollment_id"],
            ["monitoring_enrollments.id"],
            ondelete="CASCADE",
            name="fk_monitoring_alerts_enrollment",
        ),
        CheckConstraint(
            "status IN ('open', 'acknowledged', 'resolved', 'reopened')",
            name="ck_monitoring_alerts_status",
        ),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    enrollment_id = Column(String(36), nullable=False, index=True)
    category = Column(String(64), nullable=False, index=True)
    severity = Column(String(32), nullable=False, default="MEDIUM")
    title = Column(String(512), nullable=False)
    status = Column(String(32), nullable=False, default="open")
    details_json = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, nullable=False, default=_utcnow)
    resolved_at = Column(DateTime, nullable=True)


class ReleaseGateDecisionModel(Base):
    """Persisted Gateway release-gate decision record (WO-15)."""

    __tablename__ = "release_gate_decisions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_release_gate_decisions_project_org",
        ),
        CheckConstraint("decision <> '' AND scan_id <> ''", name="ck_release_gate_decisions_nonempty"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    scan_id = Column(String(128), nullable=False, index=True)
    decision = Column(String(64), nullable=False)
    evaluated_findings = Column(Integer, nullable=False, default=0)
    missing_engines_json = Column(JSON, nullable=False, default=list)
    gate_breakdown_json = Column(JSON, nullable=False, default=list)
    coverage_limitations_json = Column(JSON, nullable=False, default=list)
    decided_by_user_id = Column(String(36), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)


class PlatformSettingModel(Base):
    """Persisted tenant/project platform settings (WO-16)."""

    __tablename__ = "platform_settings"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_platform_settings_project_org",
        ),
        UniqueConstraint("organization_id", "project_id", "setting_key", name="uq_platform_settings_key"),
        CheckConstraint("setting_key <> ''", name="ck_platform_settings_key"),
    )

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    setting_key = Column(String(128), nullable=False)
    setting_value_json = Column(JSON, nullable=False, default=dict)
    updated_by_user_id = Column(String(36), nullable=True)
    updated_at = Column(DateTime, nullable=False, default=_utcnow, onupdate=_utcnow)
