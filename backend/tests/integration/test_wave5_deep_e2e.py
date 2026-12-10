"""Wave 5 end-to-end DEEP audit integration test across real static, built-in, DAST, DPDP, OpenVEX, EPSS/KEV/ATT&CK, and Swarm stages."""
from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.core.assessment_execution import execution_capabilities
from app.core.db import Base
import app.models  # noqa: F401
from app.models.models import (
    AuditEventModel,
    AuditModel,
    FindingModel,
    RepositoryAccessModel,
    RepositoryModel,
    ScannerRunModel,
    TargetModel,
)
from app.models.persistence import SwarmTaskModel
from app.models.platform import OrganizationModel, ProjectModel
from app.scanners.runner import is_docker_sandbox_active
from app.scanners.tool_catalog import TOOL_CATALOG, get_dast_adapters, get_static_adapters
from app.workers import audit_worker

FIXTURE_DIR = Path(__file__).resolve().parents[3] / "fixtures" / "tool-matrix"


def test_wave5_tier_coverage_counts():
    assert len(TOOL_CATALOG) == 105
    q = len(get_static_adapters("QUICK"))
    s = len(get_static_adapters("STANDARD"))
    d = len(get_static_adapters("DEEP"))
    assert 0 < q < s < d
    assert len(get_dast_adapters("QUICK")) < len(get_dast_adapters("STANDARD")) < len(get_dast_adapters("DEEP"))


def test_wave5_deep_e2e_combined_audit_pipeline(tmp_path, monkeypatch):
    caps = execution_capabilities()
    if caps.get("static") != "AVAILABLE" or caps.get("dynamic") != "AVAILABLE":
        return

    db_path = tmp_path / "wave5_e2e.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(audit_worker, "SessionLocal", TestSession)
    monkeypatch.setattr(
        "app.scanners.wave4_integrations.EpssKevAttackEnricher._fetch_epss",
        staticmethod(lambda cves: {}),
    )
    monkeypatch.setattr(
        "app.scanners.wave4_integrations.EpssKevAttackEnricher._fetch_cisa_kev",
        staticmethod(lambda: set()),
    )

    uid = uuid.uuid4().hex[:8]
    with TestSession() as db:
        org = OrganizationModel(
            id=f"org-w5-{uid}",
            name=f"Wave5 Org {uid}",
            slug=f"wave5-org-{uid}",
            status="ACTIVE",
        )
        proj = ProjectModel(
            id=f"proj-w5-{uid}",
            organization_id=org.id,
            name=f"Wave5 Project {uid}",
            slug=f"wave5-proj-{uid}",
            status="ACTIVE",
        )
        repo = RepositoryModel(
            id=f"r-w5-{uid}",
            organization_id=org.id,
            project_id=proj.id,
            github_owner="CyberFocus2410",
            github_repo=f"tool-matrix-{uid}",
            canonical_url=f"https://github.com/CyberFocus2410/tool-matrix-{uid}",
            default_branch="main",
        )
        target = TargetModel(
            id=f"t-w5-{uid}",
            organization_id=org.id,
            project_id=proj.id,
            session_id=f"s-w5-{uid}",
            target_type="WEBSITE",
            url="https://securescan3.vercel.app",
            verified=False,
            created_at=datetime.utcnow(),
        )
        audit = AuditModel(
            id=f"a-w5-{uid}",
            organization_id=org.id,
            project_id=proj.id,
            session_id=f"s-w5-{uid}",
            repository_id=repo.id,
            target_id=target.id,
            scopes=["SECURITY", "DPDP", "DAST"],
            status="QUEUED",
            current_stage="QUEUED",
            coverage_json={"intensity": "DEEP"},
            created_at=datetime.utcnow(),
        )
        db.add(org)
        db.flush()
        db.add(proj)
        db.flush()
        db.add_all([repo, target, audit])
        db.flush()
        db.add(RepositoryAccessModel(repository_id=repo.id, session_id=f"s-w5-{uid}"))
        db.commit()

    audit_worker.execute_scan_pipeline(audit_id=f"a-w5-{uid}", worktree_dir=FIXTURE_DIR)

    with TestSession() as db:
        audit_row = db.query(AuditModel).filter_by(id=f"a-w5-{uid}").one()
        events = [(e.stage, e.state, e.message) for e in db.query(AuditEventModel).filter_by(audit_id=f"a-w5-{uid}").all()]
        assert audit_row.status in ("COMPLETED", "PARTIAL"), f"Unexpected status {audit_row.status}: {events}"

        cov = audit_row.coverage_json or {}
        assert cov.get("intensity") == "DEEP"
        assert "openvex_document" in cov
        assert cov["openvex_document"].get("@context") == "https://openvex.dev/ns/v0.2.0"
        assert "threat_intel_enrichment" in cov
        assert "dependency_track_vex" in cov

        runs = db.query(ScannerRunModel).filter_by(audit_id=f"a-w5-{uid}").all()
        run_by_name = {r.scanner: r for r in runs}
        assert len(runs) >= 35

        # Built-in deterministic analyzers always execute cleanly
        for b_name in ("sops-validator", "key-entropy", "cbomkit", "harden-runner", "openpii-classifier", "ai-bom"):
            assert b_name in run_by_name
            assert run_by_name[b_name].status == "COMPLETED"

        # Active verified-target-only scanners must NOT run against unverified targets
        for active_name in ("owasp-zap", "schemathesis", "arjun", "subjack"):
            if active_name in run_by_name:
                assert run_by_name[active_name].status == "NOT_APPLICABLE"
                assert run_by_name[active_name].error_code == "TARGET_NOT_VERIFIED"

        # Unconfigured credentialed scanners must stay honest NOT_VERIFIED
        for cred_name in ("ggshield", "prowler", "scoutsuite"):
            assert cred_name in run_by_name
            assert run_by_name[cred_name].status == "NOT_VERIFIED"
            assert run_by_name[cred_name].error_code == "CREDENTIALS_NOT_CONFIGURED"

        # Real findings + Threat Intel annotation persisted
        findings = db.query(FindingModel).filter_by(audit_id=f"a-w5-{uid}").all()
        assert len(findings) >= 10
        assert any("[ThreatIntel MITRE:" in (f.description or "") for f in findings)

        if is_docker_sandbox_active():
            assert run_by_name["ruff-security"].status == "COMPLETED"
            assert run_by_name["conftest"].status == "COMPLETED"
            assert run_by_name["presidio"].status == "COMPLETED"

        swarm_tasks = db.query(SwarmTaskModel).all()
        assert len(swarm_tasks) >= 5

    engine.dispose()
