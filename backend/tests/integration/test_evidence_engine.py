"""Integration tests for Universal Evidence Engine: DB, RBAC tenant isolation, and migration 015 (WO-04)."""
from __future__ import annotations

import logging
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import sessionmaker

from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.permissions import PrincipalType, RoleKey
from app.core.db import Base
from app.core.security import assert_no_raw_secret
from app.evidence.correlator import check_provenance_coverage, correlate_findings
from app.evidence.normalizers import normalize_adapter_output
from app.evidence.schemas import (
    FindingLifecycleMachine,
    FindingLifecycleState,
)
from app.evidence.store import LocalEncryptedFsEvidenceStore, TenantAccessDeniedError
from app.models.evidence import (
    CanonicalFindingModel,
    EvidenceArtifactModel,
    EvidenceChainEntryModel,
    EvidenceLinkModel,
    FindingHistoryModel,
)
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)
import app.models  # noqa: F401

pytestmark = pytest.mark.evidence


def _make_sqlite_session_factory(db_path: Path):
    url = "sqlite:///" + db_path.as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def test_migration_015_upgrade_downgrade_reupgrade_sqlite(tmp_path: Path):
    backend_dir = Path(__file__).resolve().parents[2]
    config = Config(str(backend_dir / "alembic.ini"))
    config.set_main_option("script_location", str(backend_dir / "migrations"))
    url = "sqlite:///" + (tmp_path / "mig015.db").as_posix()
    config.set_main_option("sqlalchemy.url", url)
    engine = create_engine(url)
    try:
        command.upgrade(config, "014_resource_tenant_isolation")
        pre_tables = set(inspect(engine).get_table_names())
        assert "canonical_findings" not in pre_tables
        assert "evidence_artifacts" not in pre_tables

        # Upgrade 014 -> 015
        command.upgrade(config, "015_universal_evidence_engine")
        inspector = inspect(engine)
        post_tables = set(inspector.get_table_names())
        expected_new = {
            "evidence_artifacts",
            "evidence_chain_entries",
            "canonical_findings",
            "finding_history",
            "evidence_links",
        }
        assert expected_new.issubset(post_tables)
        for tbl in expected_new:
            table_obj = Base.metadata.tables[tbl]
            assert {c["name"] for c in inspector.get_columns(tbl)} == set(table_obj.columns.keys())

        with engine.connect() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "015_universal_evidence_engine"

        # Downgrade 015 -> 014
        command.downgrade(config, "014_resource_tenant_isolation")
        after_down_tables = set(inspect(engine).get_table_names())
        assert expected_new.isdisjoint(after_down_tables)
        with engine.connect() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "014_resource_tenant_isolation"

        # Re-upgrade 014 -> 015
        command.upgrade(config, "015_universal_evidence_engine")
        assert expected_new.issubset(set(inspect(engine).get_table_names()))
    finally:
        engine.dispose()


def test_end_to_end_evidence_ingest_db_persistence_and_rbac_isolation(tmp_path: Path, caplog):
    engine, Session = _make_sqlite_session_factory(tmp_path / "e2e_evidence.db")
    caplog.set_level(logging.INFO)
    try:
        db = Session()
        user_a_dev = create_user(db, display_name="Tenant A Dev")
        user_a_viewer = create_user(db, display_name="Tenant A Viewer")
        user_b_owner = create_user(db, display_name="Tenant B Owner")

        org_a = create_organization(db, name="Org A", slug="org-a", created_by_user_id=user_a_dev.id)
        proj_a = create_project(db, organization_id=org_a.id, name="Proj A", slug="proj-a")
        add_organization_membership(db, organization_id=org_a.id, user_id=user_a_dev.id, role_key=RoleKey.DEVELOPER.value)
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=user_a_dev.id, role_key=RoleKey.SECURITY_ENGINEER.value)
        add_organization_membership(db, organization_id=org_a.id, user_id=user_a_viewer.id, role_key=RoleKey.VIEWER.value)
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=user_a_viewer.id, role_key=RoleKey.VIEWER.value)

        org_b = create_organization(db, name="Org B", slug="org-b", created_by_user_id=user_b_owner.id)
        proj_b = create_project(db, organization_id=org_b.id, name="Proj B", slug="proj-b")
        add_organization_membership(db, organization_id=org_b.id, user_id=user_b_owner.id, role_key=RoleKey.ORG_OWNER.value)
        add_project_membership(db, organization_id=org_b.id, project_id=proj_b.id, user_id=user_b_owner.id, role_key=RoleKey.ORG_OWNER.value)
        db.commit()

        raw_secret = "ghp_IntegrationSecretTokenValue9876543210ABCDEF"
        scan_id = str(uuid4())

        # Normalize multi-scanner outputs containing a raw secret
        gl_res = normalize_adapter_output(
            "gitleaks",
            [
                {
                    "RuleID": "github-pat",
                    "Description": "Exposed GitHub token",
                    "File": "app/config.py",
                    "StartLine": 4,
                    "EndLine": 4,
                    "Match": f"GITHUB_TOKEN='{raw_secret}'",
                }
            ],
            organization_id=org_a.id,
            project_id=proj_a.id,
            scan_id=scan_id,
            asset_id="repo-a",
            engine_version="8.21.2",
        )
        th_res = normalize_adapter_output(
            "trufflehog",
            [
                {
                    "DetectorName": "Github",
                    "Verified": True,
                    "Raw": raw_secret,
                    "SourceMetadata": {"Data": {"Filesystem": {"file": "app/config.py", "line": 4}}},
                }
            ],
            organization_id=org_a.id,
            project_id=proj_a.id,
            scan_id=scan_id,
            asset_id="repo-a",
            engine_version="3.88.3",
        )

        correlated = correlate_findings([*gl_res.findings, *th_res.findings])
        assert correlated.deduplicated_count == 1
        assert check_provenance_coverage(correlated.findings).coverage_ratio == 1.0
        finding = correlated.findings[0]

        store = LocalEncryptedFsEvidenceStore(tmp_path / "evidence_store")
        stored_rec = store.put_blob(
            organization_id=org_a.id,
            project_id=proj_a.id,
            scan_id=scan_id,
            finding_id=finding.finding_id,
            payload=finding.model_dump(mode="json"),
        )
        ev_ref = store.to_evidence_reference(stored_rec, redacted_excerpt="token=[REDACTED]")

        # Transition finding through Investigating -> Corroborated -> Validated
        f_inv, ev_inv = FindingLifecycleMachine.transition(
            finding, FindingLifecycleState.INVESTIGATING, actor_id=user_a_dev.id
        )
        f_cor, ev_cor = FindingLifecycleMachine.transition(
            f_inv, FindingLifecycleState.CORROBORATED, actor_id=user_a_dev.id
        )
        f_val, ev_val = FindingLifecycleMachine.transition(
            f_cor,
            FindingLifecycleState.VALIDATED,
            actor_id=user_a_dev.id,
            new_evidence_references=[ev_ref],
        )

        # Persist to SQLite tables created by migration 015 schema
        db.add(
            EvidenceArtifactModel(
                id=stored_rec.evidence_id,
                organization_id=org_a.id,
                project_id=proj_a.id,
                scan_id=scan_id,
                finding_id=f_val.finding_id,
                tier=stored_rec.tier.value,
                content_type=stored_rec.content_type,
                storage_uri=stored_rec.storage_uri,
                blob_key=stored_rec.blob_key,
                encryption_algorithm=stored_rec.encryption_algorithm,
                plaintext_sha256=stored_rec.plaintext_sha256,
                ciphertext_sha256=stored_rec.ciphertext_sha256,
                size_bytes=stored_rec.size_bytes,
                retention_class=stored_rec.retention.retention_class,
                deletion_policy=stored_rec.retention.deletion_policy,
                legal_hold=stored_rec.retention.legal_hold,
            )
        )
        db.add(
            CanonicalFindingModel(
                id=f_val.finding_id,
                organization_id=org_a.id,
                project_id=proj_a.id,
                scan_id=scan_id,
                asset_id=f_val.asset_id,
                fingerprint=f_val.fingerprint,
                canonical_rule_id=f_val.canonical_rule_id,
                rule_id=f_val.rule_id,
                category=f_val.category,
                title=f_val.title,
                description=f_val.description,
                severity=f_val.severity.value,
                confidence=f_val.confidence.value,
                evidence_state=f_val.evidence_state.value,
                validation_state=f_val.validation_state.value,
                engine_id=f_val.engine_id,
                engine_version=f_val.engine_version,
                location_json=f_val.location.model_dump(mode="json"),
                evidence_references_json=[r.model_dump(mode="json") for r in f_val.evidence_references],
                related_findings_json=f_val.related_findings,
                contradictory_evidence_json=[c.model_dump(mode="json") for c in f_val.contradictory_evidence],
                compliance_controls_json=f_val.compliance_controls,
                verification_status_json=f_val.verification_status.model_dump(mode="json"),
                remediation_status_json=f_val.remediation_status.model_dump(mode="json"),
                provenance_json=f_val.provenance.model_dump(mode="json"),
                authorization_json=f_val.authorization.model_dump(mode="json"),
                retention_json=f_val.retention.model_dump(mode="json"),
                raw_artifact_digest=stored_rec.plaintext_sha256,
            )
        )
        for ev in (ev_inv, ev_cor, ev_val):
            db.add(
                FindingHistoryModel(
                    id=ev.event_id,
                    finding_id=ev.finding_id,
                    organization_id=org_a.id,
                    project_id=proj_a.id,
                    from_state=ev.from_state.value,
                    to_state=ev.to_state.value,
                    actor_id=ev.actor_id,
                    reason=ev.reason,
                    evidence_references_json=[r.model_dump(mode="json") for r in ev.evidence_references],
                )
            )
        db.add(
            EvidenceLinkModel(
                organization_id=org_a.id,
                project_id=proj_a.id,
                finding_id=f_val.finding_id,
                evidence_id=stored_rec.evidence_id,
                link_role="primary",
            )
        )
        chain_entries = store._read_chain()
        for entry in chain_entries:
            db.add(
                EvidenceChainEntryModel(
                    id=entry.event_id,
                    seq=entry.seq,
                    organization_id=entry.organization_id,
                    project_id=entry.project_id,
                    evidence_id=stored_rec.evidence_id,
                    action=entry.action,
                    blob_digest_sha256=entry.blob_digest_sha256,
                    ciphertext_sha256=entry.ciphertext_sha256,
                    prev_hash=entry.prev_hash,
                    entry_hash=entry.entry_hash,
                )
            )
        db.commit()

        # Verify raw secret NEVER appears in DB rows, store, or logs
        for row in db.query(CanonicalFindingModel).all():
            assert_no_raw_secret(row.title, raw_secret)
            assert_no_raw_secret(row.description, raw_secret)
            assert_no_raw_secret(row.evidence_references_json, raw_secret)
        for row in db.query(EvidenceArtifactModel).all():
            assert_no_raw_secret(row.storage_uri, raw_secret)
        assert_no_raw_secret(caplog.text, raw_secret)

        # Verify RBAC default-deny tenant isolation on reads and exports
        p_a_eng = AuthenticatedPrincipal(user_id=user_a_dev.id, principal_type=PrincipalType.HUMAN_USER, is_active=True)
        p_a_viewer = AuthenticatedPrincipal(user_id=user_a_viewer.id, principal_type=PrincipalType.HUMAN_USER, is_active=True)
        p_b_owner = AuthenticatedPrincipal(user_id=user_b_owner.id, principal_type=PrincipalType.HUMAN_USER, is_active=True)

        # Authorized engineer in Org A / Proj A can read and export
        blob = store.authorize_and_get_blob(
            db, principal=p_a_eng, evidence_id=stored_rec.evidence_id, organization_id=org_a.id, project_id=proj_a.id
        )
        assert_no_raw_secret(blob, raw_secret)
        exported = store.authorize_and_export_evidence(
            db, principal=p_a_eng, evidence_id=stored_rec.evidence_id, organization_id=org_a.id, project_id=proj_a.id
        )
        assert exported["evidence_id"] == stored_rec.evidence_id

        # Viewer in Org A / Proj A can read, CANNOT export (lacks EVIDENCE_EXPORT)
        store.authorize_and_get_blob(
            db, principal=p_a_viewer, evidence_id=stored_rec.evidence_id, organization_id=org_a.id, project_id=proj_a.id
        )
        with pytest.raises(TenantAccessDeniedError):
            store.authorize_and_export_evidence(
                db, principal=p_a_viewer, evidence_id=stored_rec.evidence_id, organization_id=org_a.id, project_id=proj_a.id
            )

        # Anonymous or Org B owner CANNOT read or export Org A evidence
        with pytest.raises(TenantAccessDeniedError):
            store.authorize_and_get_blob(
                db, principal=None, evidence_id=stored_rec.evidence_id, organization_id=org_a.id, project_id=proj_a.id
            )
        with pytest.raises(TenantAccessDeniedError):
            store.authorize_and_get_blob(
                db, principal=p_b_owner, evidence_id=stored_rec.evidence_id, organization_id=org_a.id, project_id=proj_a.id
            )
        with pytest.raises(TenantAccessDeniedError):
            store.authorize_and_export_evidence(
                db, principal=p_b_owner, evidence_id=stored_rec.evidence_id, organization_id=org_a.id, project_id=proj_a.id
            )

        assert store.verify_chain().valid is True
        db.close()
    finally:
        engine.dispose()
