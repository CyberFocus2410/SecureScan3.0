"""Execution capability activation and tenant-scoped upload/audit tests (AGENTS.md §4)."""
from __future__ import annotations

import io
from pathlib import Path
import zipfile

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.authorization.membership_service import bootstrap_organization_with_owner
from app.core.assessment_execution import execution_capabilities, require_static_execution
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
from app.models.models import AuditModel, RepositoryModel
from app.sandbox.docker import DockerSandbox
from app.services.platform_foundation import create_user, link_external_identity


def _sqlite_session_factory(tmp_path: Path):
    db_path = tmp_path / "exec_act.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(autocommit=False, autoflush=False, bind=engine)


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("sample-app/app.py", "import os\ndef run(cmd):\n    return os.system(cmd)\n")
        zf.writestr("sample-app/requirements.txt", "flask==2.0.1\n")
    return buf.getvalue()


def test_execution_gate_requires_opt_in_and_verified_docker_sandbox(monkeypatch) -> None:
    from fastapi import HTTPException

    monkeypatch.setattr(app_settings, "EXECUTION_ENABLED", False)
    assert execution_capabilities()["static"] == "UNAVAILABLE"
    with pytest.raises(HTTPException) as exc1:
        require_static_execution()
    assert exc1.value.status_code == 503

    monkeypatch.setattr(app_settings, "EXECUTION_ENABLED", True)
    monkeypatch.setattr(DockerSandbox, "is_available", lambda self: False)
    assert execution_capabilities()["static"] == "UNAVAILABLE"
    with pytest.raises(HTTPException) as exc2:
        require_static_execution()
    assert exc2.value.status_code == 503

    monkeypatch.setattr(DockerSandbox, "is_available", lambda self: True)
    assert execution_capabilities()["static"] == "AVAILABLE"


def test_authenticated_tenant_upload_and_audit_flow_with_sandbox_verified(tmp_path: Path, monkeypatch) -> None:
    engine, SessionLocal = _sqlite_session_factory(tmp_path)
    monkeypatch.setattr(app_settings, "EXECUTION_ENABLED", True)
    monkeypatch.setattr(app_settings, "ENVIRONMENT", "development")
    monkeypatch.setattr(app_settings, "WORKTREE_STORAGE_DIR", tmp_path / "worktrees")
    monkeypatch.setattr(app_settings, "TRUSTED_FRONTEND_ORIGINS", ["http://127.0.0.1:3000"])
    monkeypatch.setattr(DockerSandbox, "is_available", lambda self: True)

    # Run background task synchronously via stubbed execute_import_pipeline check
    dispatched: list[str] = []
    import app.api.v1.audits as audits_api
    monkeypatch.setattr(audits_api, "execute_import_pipeline", lambda aid: dispatched.append(aid))

    with SessionLocal() as db:
        u1 = create_user(db, display_name="Owner", email="owner@example.com", email_verified=True)
        link_external_identity(db, user_id=u1.id, provider_name="google", issuer="https://accounts.google.com", subject="g-o1")
        s1 = issue_authenticated_session(db, user=u1, issuer="https://accounts.google.com", subject="g-o1", provider_name="google")

        u2 = create_user(db, display_name="Outsider", email="out@example.com", email_verified=True)
        link_external_identity(db, user_id=u2.id, provider_name="google", issuer="https://accounts.google.com", subject="g-o2")
        s2 = issue_authenticated_session(db, user=u2, issuer="https://accounts.google.com", subject="g-o2", provider_name="google")
        db.commit()
        u1_id = u1.id
        cred1, csrf1 = s1.raw_credential, s1.csrf_token
        cred2 = s2.raw_credential

    def override_db():
        with SessionLocal() as db:
            yield db

    fastapi_app.dependency_overrides[get_db] = override_db
    try:
        client = TestClient(fastapi_app)
        h = client.get("/api/v1/health")
        assert h.status_code == 200
        assert h.json()["assessment_execution"]["status"] == "READY"

        headers1 = {"Cookie": f"{session_cookie_name(app_settings)}={cred1}", "X-CSRF-Token": csrf1, "Origin": "http://127.0.0.1:3000"}
        org_res = client.post("/api/v1/organizations", headers=headers1, json={"name": "Acme", "slug": "acme"})
        assert org_res.status_code == 201, org_res.text
        org_id = org_res.json()["id"]
        proj_res = client.post(f"/api/v1/organizations/{org_id}/projects", headers=headers1, json={"name": "Core", "slug": "core"})
        assert proj_res.status_code == 201, proj_res.text
        proj_id = proj_res.json()["id"]
        up = client.post(
            "/api/v1/repositories/upload",
            headers=headers1,
            data={"organization_id": org_id, "project_id": proj_id},
            files={"file": ("sample-app.zip", _zip_bytes(), "application/zip")},
        )
        assert up.status_code == 201, up.text
        repo_id = up.json()["id"]

        aud = client.post(
            "/api/v1/audits",
            headers=headers1,
            json={"repository_id": repo_id, "scopes": ["SECURITY", "DPDP"], "organization_id": org_id, "project_id": proj_id},
        )
        assert aud.status_code == 202, aud.text
        audit_id = aud.json()["audit_id"]
        assert dispatched == [audit_id]

        with SessionLocal() as db:
            repo_row = db.query(RepositoryModel).filter_by(id=repo_id).first()
            audit_row = db.query(AuditModel).filter_by(id=audit_id).first()
            assert repo_row is not None and repo_row.organization_id == org_id and repo_row.project_id == proj_id
            assert audit_row is not None and audit_row.organization_id == org_id and audit_row.project_id == proj_id

        # Cross-tenant outsider denied (404)
        headers2 = {"Cookie": f"{session_cookie_name(app_settings)}={cred2}"}
        assert client.get(f"/api/v1/repositories/{repo_id}", headers=headers2).status_code == 404
        assert client.get(f"/api/v1/audits/{audit_id}", headers=headers2).status_code == 404

        # Verify SecureScan 3.0 subsystem synthesis populates CanonicalFindings, Atlas, Risk, Remediation, Gateway, and Swarm
        from app.models.evidence import CanonicalFindingModel
        from app.models.models import FindingModel
        from app.models.persistence import (
            ReleaseGateDecisionModel,
            RemediationProposalModel,
            RiskScenarioModel,
            SwarmTaskModel,
        )
        from app.workers.platform_synthesis import materialize_platform_3_0_artifacts

        sample_dir = tmp_path / "sample-src"
        sample_dir.mkdir()
        (sample_dir / "app.py").write_text("import os\ndef run(cmd):\n    return os.system(cmd)\n", encoding="utf-8")

        with SessionLocal() as db:
            repo_row = db.query(RepositoryModel).filter_by(id=repo_id).one()
            audit_row = db.query(AuditModel).filter_by(id=audit_id).one()
            db.add(
                FindingModel(
                    id="f-synth-1",
                    audit_id=audit_id,
                    fingerprint="fp-synth-1",
                    scanner_name="bandit",
                    scanner_version="1.8.0",
                    category="injection",
                    severity="HIGH",
                    confidence="HIGH",
                    title="OS command injection",
                    description="os.system call",
                    file_path="app.py",
                    start_line=3,
                    end_line=3,
                    rule_id="B605",
                )
            )
            db.commit()
            counts = materialize_platform_3_0_artifacts(
                db,
                audit=audit_row,
                repo=repo_row,
                target_dir=sample_dir,
                coverage={"components": [{"component": "gitleaks", "status": "NOT_VERIFIED"}]},
            )
            assert counts["canonical_findings"] == 1
            assert counts["atlas_nodes"] >= 1
            assert counts["risk_scenarios"] == 1
            assert counts["remediation_proposals"] == 1
            assert counts["release_gate_decisions"] == 1
            assert counts["swarm_tasks"] == 5
            assert db.query(CanonicalFindingModel).filter_by(organization_id=org_id, project_id=proj_id).count() == 1
            assert db.query(RiskScenarioModel).filter_by(organization_id=org_id, project_id=proj_id).count() == 1
            assert db.query(RemediationProposalModel).filter_by(organization_id=org_id, project_id=proj_id).count() == 1
            assert db.query(ReleaseGateDecisionModel).filter_by(organization_id=org_id, project_id=proj_id).count() == 1
            assert db.query(SwarmTaskModel).filter_by(organization_id=org_id, project_id=proj_id).count() == 5
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
