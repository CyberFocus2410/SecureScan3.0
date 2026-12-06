"""Add Universal Evidence Engine tables (artifacts, hash chain, canonical findings, history, links)."""
from alembic import op
import sqlalchemy as sa


revision = "015_universal_evidence_engine"
down_revision = "014_resource_tenant_isolation"
branch_labels = None
depends_on = None

_NEW_TABLES = (
    "evidence_links",
    "finding_history",
    "canonical_findings",
    "evidence_chain_entries",
    "evidence_artifacts",
)


def upgrade():
    op.create_table(
        "evidence_artifacts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=True),
        sa.Column("tier", sa.String(length=32), nullable=False),
        sa.Column("content_type", sa.String(length=100), nullable=False),
        sa.Column("storage_uri", sa.String(length=1024), nullable=False),
        sa.Column("blob_key", sa.String(length=512), nullable=False),
        sa.Column("encryption_algorithm", sa.String(length=32), nullable=False),
        sa.Column("plaintext_sha256", sa.String(length=64), nullable=False),
        sa.Column("ciphertext_sha256", sa.String(length=64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("retention_class", sa.String(length=32), nullable=False),
        sa.Column("retain_until", sa.DateTime(), nullable=True),
        sa.Column("deletion_policy", sa.String(length=32), nullable=False),
        sa.Column("legal_hold", sa.Boolean(), nullable=False),
        sa.Column("purged", sa.Boolean(), nullable=False),
        sa.Column("purged_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "encryption_algorithm IN ('AES-256-GCM', 'FERNET')",
            name="ck_evidence_artifacts_algo",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_evidence_artifacts_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_evidence_artifacts_organization_id", "evidence_artifacts", ["organization_id"], unique=False)
    op.create_index("ix_evidence_artifacts_project_id", "evidence_artifacts", ["project_id"], unique=False)
    op.create_index("ix_evidence_artifacts_scan_id", "evidence_artifacts", ["scan_id"], unique=False)
    op.create_index("ix_evidence_artifacts_finding_id", "evidence_artifacts", ["finding_id"], unique=False)
    op.create_index("ix_evidence_artifacts_plaintext_sha256", "evidence_artifacts", ["plaintext_sha256"], unique=False)

    op.create_table(
        "evidence_chain_entries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("evidence_id", sa.String(length=36), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("blob_digest_sha256", sa.String(length=64), nullable=False),
        sa.Column("ciphertext_sha256", sa.String(length=64), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("entry_hash", sa.String(length=64), nullable=False),
        sa.Column("recorded_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "action IN ('INGEST', 'EXPORT', 'RETENTION_PURGE', 'VERIFY')",
            name="ck_evidence_chain_action",
        ),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_artifacts.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_evidence_chain_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("entry_hash"),
        sa.UniqueConstraint("seq"),
    )
    op.create_index("ix_evidence_chain_entries_organization_id", "evidence_chain_entries", ["organization_id"], unique=False)
    op.create_index("ix_evidence_chain_entries_project_id", "evidence_chain_entries", ["project_id"], unique=False)
    op.create_index("ix_evidence_chain_entries_evidence_id", "evidence_chain_entries", ["evidence_id"], unique=False)

    op.create_table(
        "canonical_findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("asset_id", sa.String(length=128), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("canonical_rule_id", sa.String(length=128), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("confidence", sa.String(length=20), nullable=False),
        sa.Column("evidence_state", sa.String(length=32), nullable=False),
        sa.Column("validation_state", sa.String(length=32), nullable=False),
        sa.Column("engine_id", sa.String(length=64), nullable=False),
        sa.Column("engine_version", sa.String(length=64), nullable=False),
        sa.Column("location_json", sa.JSON(), nullable=False),
        sa.Column("evidence_references_json", sa.JSON(), nullable=False),
        sa.Column("related_findings_json", sa.JSON(), nullable=False),
        sa.Column("contradictory_evidence_json", sa.JSON(), nullable=False),
        sa.Column("compliance_controls_json", sa.JSON(), nullable=False),
        sa.Column("verification_status_json", sa.JSON(), nullable=False),
        sa.Column("remediation_status_json", sa.JSON(), nullable=False),
        sa.Column("provenance_json", sa.JSON(), nullable=False),
        sa.Column("authorization_json", sa.JSON(), nullable=False),
        sa.Column("retention_json", sa.JSON(), nullable=False),
        sa.Column("raw_artifact_digest", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "evidence_state IN ('Pass', 'Fail', 'Potential Gap', 'Not Verified', "
            "'Not Applicable', 'Error', 'Upcoming')",
            name="ck_canonical_findings_evidence_state",
        ),
        sa.CheckConstraint(
            "validation_state IN ('Discovered', 'Investigating', 'Corroborated', 'Validated', "
            "'Patch proposed', 'Retesting', 'Verified fixed', 'Still vulnerable', 'Inconclusive')",
            name="ck_canonical_findings_validation_state",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_canonical_findings_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_canonical_findings_organization_id", "canonical_findings", ["organization_id"], unique=False)
    op.create_index("ix_canonical_findings_project_id", "canonical_findings", ["project_id"], unique=False)
    op.create_index("ix_canonical_findings_scan_id", "canonical_findings", ["scan_id"], unique=False)
    op.create_index("ix_canonical_findings_asset_id", "canonical_findings", ["asset_id"], unique=False)
    op.create_index("ix_canonical_findings_fingerprint", "canonical_findings", ["fingerprint"], unique=False)
    op.create_index("ix_canonical_findings_canonical_rule_id", "canonical_findings", ["canonical_rule_id"], unique=False)

    op.create_table(
        "finding_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("from_state", sa.String(length=32), nullable=False),
        sa.Column("to_state", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_references_json", sa.JSON(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["canonical_findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_finding_history_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_finding_history_finding_id", "finding_history", ["finding_id"], unique=False)
    op.create_index("ix_finding_history_organization_id", "finding_history", ["organization_id"], unique=False)
    op.create_index("ix_finding_history_project_id", "finding_history", ["project_id"], unique=False)

    op.create_table(
        "evidence_links",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("evidence_id", sa.String(length=36), nullable=False),
        sa.Column("link_role", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_artifacts.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["finding_id"], ["canonical_findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_evidence_links_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_id", "evidence_id", "link_role", name="uq_evidence_links_finding_evidence_role"),
    )
    op.create_index("ix_evidence_links_organization_id", "evidence_links", ["organization_id"], unique=False)
    op.create_index("ix_evidence_links_project_id", "evidence_links", ["project_id"], unique=False)
    op.create_index("ix_evidence_links_finding_id", "evidence_links", ["finding_id"], unique=False)
    op.create_index("ix_evidence_links_evidence_id", "evidence_links", ["evidence_id"], unique=False)


def downgrade():
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        for table in _NEW_TABLES:
            connection.execute(sa.text(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
    for table in _NEW_TABLES:
        if connection.execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first():
            raise RuntimeError(f"Downgrade would discard populated records in {table}")

    op.drop_index("ix_evidence_links_evidence_id", table_name="evidence_links")
    op.drop_index("ix_evidence_links_finding_id", table_name="evidence_links")
    op.drop_index("ix_evidence_links_project_id", table_name="evidence_links")
    op.drop_index("ix_evidence_links_organization_id", table_name="evidence_links")
    op.drop_table("evidence_links")

    op.drop_index("ix_finding_history_project_id", table_name="finding_history")
    op.drop_index("ix_finding_history_organization_id", table_name="finding_history")
    op.drop_index("ix_finding_history_finding_id", table_name="finding_history")
    op.drop_table("finding_history")

    op.drop_index("ix_canonical_findings_canonical_rule_id", table_name="canonical_findings")
    op.drop_index("ix_canonical_findings_fingerprint", table_name="canonical_findings")
    op.drop_index("ix_canonical_findings_asset_id", table_name="canonical_findings")
    op.drop_index("ix_canonical_findings_scan_id", table_name="canonical_findings")
    op.drop_index("ix_canonical_findings_project_id", table_name="canonical_findings")
    op.drop_index("ix_canonical_findings_organization_id", table_name="canonical_findings")
    op.drop_table("canonical_findings")

    op.drop_index("ix_evidence_chain_entries_evidence_id", table_name="evidence_chain_entries")
    op.drop_index("ix_evidence_chain_entries_project_id", table_name="evidence_chain_entries")
    op.drop_index("ix_evidence_chain_entries_organization_id", table_name="evidence_chain_entries")
    op.drop_table("evidence_chain_entries")

    op.drop_index("ix_evidence_artifacts_plaintext_sha256", table_name="evidence_artifacts")
    op.drop_index("ix_evidence_artifacts_finding_id", table_name="evidence_artifacts")
    op.drop_index("ix_evidence_artifacts_scan_id", table_name="evidence_artifacts")
    op.drop_index("ix_evidence_artifacts_project_id", table_name="evidence_artifacts")
    op.drop_index("ix_evidence_artifacts_organization_id", table_name="evidence_artifacts")
    op.drop_table("evidence_artifacts")
