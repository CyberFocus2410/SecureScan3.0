"""SQLAlchemy ORM models for the Universal Evidence Engine (WO-04, Migration 015)."""
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)

from app.core.db import Base
from app.models.models import generate_uuid


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class EvidenceArtifactModel(Base):
    """Encrypted, redacted, retention-governed evidence blob metadata."""

    __tablename__ = "evidence_artifacts"
    __table_args__ = (
        CheckConstraint(
            "encryption_algorithm IN ('AES-256-GCM', 'FERNET')",
            name="ck_evidence_artifacts_algo",
        ),
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_evidence_artifacts_project_org",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    scan_id = Column(String(36), nullable=False, index=True)
    finding_id = Column(String(36), nullable=True, index=True)
    tier = Column(String(32), nullable=False)
    content_type = Column(String(100), nullable=False, default="application/json")
    storage_uri = Column(String(1024), nullable=False)
    blob_key = Column(String(512), nullable=False)
    encryption_algorithm = Column(String(32), nullable=False, default="AES-256-GCM")
    plaintext_sha256 = Column(String(64), nullable=False, index=True)
    ciphertext_sha256 = Column(String(64), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    retention_class = Column(String(32), nullable=False, default="standard_365d")
    retain_until = Column(DateTime, nullable=True)
    deletion_policy = Column(String(32), nullable=False, default="retention_aware_purge")
    legal_hold = Column(Boolean, nullable=False, default=False)
    purged = Column(Boolean, nullable=False, default=False)
    purged_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utc_now_naive, nullable=False)


class EvidenceChainEntryModel(Base):
    """Hash-chained tamper-evident ledger entry for evidence artifacts."""

    __tablename__ = "evidence_chain_entries"
    __table_args__ = (
        CheckConstraint(
            "action IN ('INGEST', 'EXPORT', 'RETENTION_PURGE', 'VERIFY')",
            name="ck_evidence_chain_action",
        ),
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_evidence_chain_project_org",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    seq = Column(Integer, nullable=False, unique=True)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    evidence_id = Column(
        String(36),
        ForeignKey("evidence_artifacts.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    action = Column(String(32), nullable=False)
    blob_digest_sha256 = Column(String(64), nullable=False)
    ciphertext_sha256 = Column(String(64), nullable=False)
    prev_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), nullable=False, unique=True)
    recorded_at = Column(DateTime, default=_utc_now_naive, nullable=False)


class CanonicalFindingModel(Base):
    """Master Plan §16 canonical finding persistence model."""

    __tablename__ = "canonical_findings"
    __table_args__ = (
        CheckConstraint(
            "evidence_state IN ('Pass', 'Fail', 'Potential Gap', 'Not Verified', "
            "'Not Applicable', 'Error', 'Upcoming')",
            name="ck_canonical_findings_evidence_state",
        ),
        CheckConstraint(
            "validation_state IN ('Discovered', 'Investigating', 'Corroborated', 'Validated', "
            "'Patch proposed', 'Retesting', 'Verified fixed', 'Still vulnerable', 'Inconclusive')",
            name="ck_canonical_findings_validation_state",
        ),
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_canonical_findings_project_org",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    scan_id = Column(String(36), nullable=False, index=True)
    asset_id = Column(String(128), nullable=False, index=True)
    fingerprint = Column(String(64), nullable=False, index=True)
    canonical_rule_id = Column(String(128), nullable=False, index=True)
    rule_id = Column(String(128), nullable=False)
    category = Column(String(64), nullable=False)
    title = Column(String(512), nullable=False)
    description = Column(Text, nullable=False, default="")
    severity = Column(String(20), nullable=False)
    confidence = Column(String(20), nullable=False)
    evidence_state = Column(String(32), nullable=False)
    validation_state = Column(String(32), nullable=False, default="Discovered")
    engine_id = Column(String(64), nullable=False)
    engine_version = Column(String(64), nullable=False)
    location_json = Column(JSON, nullable=False, default=dict)
    evidence_references_json = Column(JSON, nullable=False, default=list)
    related_findings_json = Column(JSON, nullable=False, default=list)
    contradictory_evidence_json = Column(JSON, nullable=False, default=list)
    compliance_controls_json = Column(JSON, nullable=False, default=list)
    verification_status_json = Column(JSON, nullable=False, default=dict)
    remediation_status_json = Column(JSON, nullable=False, default=dict)
    provenance_json = Column(JSON, nullable=False, default=dict)
    authorization_json = Column(JSON, nullable=False, default=dict)
    retention_json = Column(JSON, nullable=False, default=dict)
    raw_artifact_digest = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=_utc_now_naive, nullable=False)
    updated_at = Column(DateTime, default=_utc_now_naive, onupdate=_utc_now_naive, nullable=False)


class FindingHistoryModel(Base):
    """Append-only lifecycle transition history for canonical findings."""

    __tablename__ = "finding_history"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_finding_history_project_org",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    finding_id = Column(
        String(36),
        ForeignKey("canonical_findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    from_state = Column(String(32), nullable=False)
    to_state = Column(String(32), nullable=False)
    actor_id = Column(String(128), nullable=False)
    reason = Column(Text, nullable=False, default="")
    evidence_references_json = Column(JSON, nullable=False, default=list)
    occurred_at = Column(DateTime, default=_utc_now_naive, nullable=False)


class EvidenceLinkModel(Base):
    """Relational link between canonical findings and stored evidence artifacts."""

    __tablename__ = "evidence_links"
    __table_args__ = (
        UniqueConstraint(
            "finding_id",
            "evidence_id",
            "link_role",
            name="uq_evidence_links_finding_evidence_role",
        ),
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_evidence_links_project_org",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    finding_id = Column(
        String(36),
        ForeignKey("canonical_findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_id = Column(
        String(36),
        ForeignKey("evidence_artifacts.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    link_role = Column(String(32), nullable=False, default="primary")
    created_at = Column(DateTime, default=_utc_now_naive, nullable=False)
