"""Comprehensive Phase 02.5 tenant & project isolation, legacy transition, and migration 014 tests."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import os
from pathlib import Path
import threading
import uuid

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import sessionmaker

from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.membership_service import assign_organization_role, assign_project_role, bootstrap_organization_with_owner
from app.authorization.permissions import Permission, PrincipalType
from app.authorization.resource_isolation import (
    ResourceIsolationError,
    authorized_project_scopes,
    claim_legacy_audit,
    claim_legacy_repository,
    create_tenant_project,
)
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
import app.models  # noqa: F401
from app.models.models import (
    AuditModel,
    ControlResultModel,
    EvidenceModel,
    FindingModel,
    ReportArtifactModel,
    RepositoryAccessModel,
    RepositoryModel,
    SbomComponentModel,
    TargetModel,
)
from app.services.platform_foundation import add_project_membership, create_user
from app.workers.audit_worker import execute_scan_pipeline


def _sqlite_db(tmp_path):
    url = "sqlite:///" + (tmp_path / "tenant_iso.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _p(user_id: str) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(user_id=user_id, principal_type=PrincipalType.HUMAN_USER, is_active=True)


def _cookie_headers(cookie_name: str, cred: str, csrf: str | None = None) -> dict[str, str]:
    h = {"Cookie": f"{cookie_name}={cred}"}
    if csrf:
        h["Origin"] = "http://localhost:3000"
        h["X-CSRF-Token"] = csrf
    return h


def test_tenant_project_isolation_lists_exports_and_dashboard(tmp_path, monkeypatch):
    engine, Session = _sqlite_db(tmp_path)

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        u_oa = create_user(db, display_name="Owner A")
        u_pa1 = create_user(db, display_name="ProjA1 Dev")
        u_ob = create_user(db, display_name="Owner B")
        db.commit()

        org_a, _ = bootstrap_organization_with_owner(db, creator_principal=_p(u_oa.id), name="Org A", slug="iso-oa")
        org_b, _ = bootstrap_organization_with_owner(db, creator_principal=_p(u_ob.id), name="Org B", slug="iso-ob")
        proj_a1 = create_tenant_project(db, actor_principal=_p(u_oa.id), organization_id=org_a.id, name="Proj A1", slug="pa1")
        proj_a2 = create_tenant_project(db, actor_principal=_p(u_oa.id), organization_id=org_a.id, name="Proj A2", slug="pa2")
        proj_b1 = create_tenant_project(db, actor_principal=_p(u_ob.id), organization_id=org_b.id, name="Proj B1", slug="pb1")

        assign_organization_role(db, actor_principal=_p(u_oa.id), organization_id=org_a.id, target_user_id=u_pa1.id, target_role_key="viewer")
        assign_project_role(db, actor_principal=_p(u_oa.id), organization_id=org_a.id, project_id=proj_a1.id, target_user_id=u_pa1.id, target_role_key="security_engineer")
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a2.id, user_id=u_oa.id, role_key="security_engineer")
        add_project_membership(db, organization_id=org_b.id, project_id=proj_b1.id, user_id=u_ob.id, role_key="security_engineer")
        db.commit()

        # Seed tenant-owned resources in Proj A1, Proj A2, Proj B1, plus a legacy unassigned audit
        repo_a1 = RepositoryModel(id=str(uuid.uuid4()), organization_id=org_a.id, project_id=proj_a1.id, github_owner="ex", github_repo="a1", canonical_url="https://github.com/ex/a1")
        repo_a2 = RepositoryModel(id=str(uuid.uuid4()), organization_id=org_a.id, project_id=proj_a2.id, github_owner="ex", github_repo="a2", canonical_url="https://github.com/ex/a2")
        repo_b1 = RepositoryModel(id=str(uuid.uuid4()), organization_id=org_b.id, project_id=proj_b1.id, github_owner="ex", github_repo="b1", canonical_url="https://github.com/ex/b1")
        repo_leg = RepositoryModel(id=str(uuid.uuid4()), github_owner="ex", github_repo="leg", canonical_url="https://github.com/ex/leg")
        db.add_all([repo_a1, repo_a2, repo_b1, repo_leg])
        db.flush()

        art_dir = tmp_path / "artifacts"
        art_dir.mkdir()
        art_file = art_dir / "rep_a1.json"
        art_file.write_text('{"ok": true}', encoding="utf-8")
        monkeypatch.setattr("app.services.reports.REPORTS_STORAGE_DIR", str(art_dir))

        aud_a1 = AuditModel(id=str(uuid.uuid4()), organization_id=org_a.id, project_id=proj_a1.id, repository_id=repo_a1.id, session_id="t", scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED", coverage_json={"dpdp_readiness": {"score": 80}})
        aud_a2 = AuditModel(id=str(uuid.uuid4()), organization_id=org_a.id, project_id=proj_a2.id, repository_id=repo_a2.id, session_id="t", scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED")
        aud_b1 = AuditModel(id=str(uuid.uuid4()), organization_id=org_b.id, project_id=proj_b1.id, repository_id=repo_b1.id, session_id="t", scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED")
        aud_leg = AuditModel(id=str(uuid.uuid4()), repository_id=repo_leg.id, session_id="11111111-1111-4111-8111-111111111111", scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED")
        db.add_all([aud_a1, aud_a2, aud_b1, aud_leg])
        db.flush()

        for control_id, state in [("SEC-001", "PASS_EVIDENCED"), ("SEC-002", "NOT_VERIFIED")]:
            db.add(ControlResultModel(audit_id=aud_a1.id, domain="SECURITY", control_id=control_id,
                                      title=control_id, state=state, rationale="Fixture result"))

        f_a1 = FindingModel(id=str(uuid.uuid4()), audit_id=aud_a1.id, fingerprint="fp-a1", scanner_name="bandit", scanner_version="1.0", rule_id="B101", category="SAST", severity="HIGH", confidence="HIGH", title="A1 Finding", description="d", file_path="a.py", start_line=1, end_line=1)
        f_b1 = FindingModel(id=str(uuid.uuid4()), audit_id=aud_b1.id, fingerprint="fp-b1", scanner_name="bandit", scanner_version="1.0", rule_id="B101", category="SAST", severity="HIGH", confidence="HIGH", title="B1 Finding", description="d", file_path="b.py", start_line=1, end_line=1)
        db.add_all([f_a1, f_b1])
        db.flush()
        db.add(EvidenceModel(id=str(uuid.uuid4()), audit_id=aud_a1.id, finding_id=f_a1.id, tier="E1_SOURCE_CODE", path="a.py", start_line=1, end_line=1, redacted_excerpt="x=1", provenance="bandit"))
        db.add(SbomComponentModel(id=str(uuid.uuid4()), audit_id=aud_a1.id, name="fastapi", version="0.115.0", ecosystem="pypi", is_direct=True, scope="prod", depth=1))
        rep_a1 = ReportArtifactModel(id=str(uuid.uuid4()), audit_id=aud_a1.id, format="json", status="COMPLETED", safe_storage_key=str(art_file), expires_at=datetime.utcnow() + timedelta(days=1))
        db.add(rep_a1)
        db.commit()

        s_pa1 = issue_authenticated_session(db, user=u_pa1, issuer="https://idp", subject="pa1", provider_name="oidc")
        s_ob = issue_authenticated_session(db, user=u_ob, issuer="https://idp", subject="ob", provider_name="oidc")
        db.commit()
        u_pa1_id, org_a_id, proj_a1_id, proj_a2_id = u_pa1.id, org_a.id, proj_a1.id, proj_a2.id
        repo_a1_id, aud_a1_id, aud_a2_id, aud_b1_id, aud_leg_id = repo_a1.id, aud_a1.id, aud_a2.id, aud_b1.id, aud_leg.id
        f_a1_id, f_b1_id, rep_a1_id = f_a1.id, f_b1.id, rep_a1.id
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        h_pa1 = _cookie_headers(ck, s_pa1.raw_credential, s_pa1.csrf_token)
        h_ob = _cookie_headers(ck, s_ob.raw_credential, s_ob.csrf_token)

        # Same-project access succeeds
        assert client.get(f"/api/v1/repositories/{repo_a1_id}", headers=h_pa1).status_code == 200
        assert client.get(f"/api/v1/audits/{aud_a1_id}", headers=h_pa1).status_code == 200
        assert client.get(f"/api/v1/findings/{f_a1_id}", headers=h_pa1).status_code == 200
        assert client.get(f"/api/v1/audits/{aud_a1_id}/sbom/cyclonedx", headers=h_pa1).status_code == 200
        assert client.get(f"/api/v1/audits/{aud_a1_id}/dpdp/readiness", headers=h_pa1).status_code == 200
        assert client.get(f"/api/v1/reports/{rep_a1_id}", headers=h_pa1).status_code == 200
        assert client.get(f"/api/v1/reports/{rep_a1_id}/download", headers=h_pa1).status_code == 200

        # Tenant-scoped list, search, and dashboard only return Proj A1 (never Proj A2, Org B, or legacy)
        coverage_url = f"/api/v1/audits/{aud_a1_id}/security/coverage"
        response = client.get(coverage_url, params={"limit": 1, "offset": 1}, headers=h_pa1)
        assert response.status_code == 200
        coverage = response.json()
        assert [control["control_id"] for control in coverage["controls"]] == ["SEC-002"]
        assert coverage["summary"]["total_controls"] == 2
        assert coverage["summary"]["evidenced_pass"] == 1
        assert coverage["summary"]["coverage_ratio"] == 0.5
        assert client.get(coverage_url, headers=h_ob).status_code == 404
        project_list = f"/api/v1/organizations/{org_a_id}/projects"
        page = client.get(project_list, params={"limit": 1}, headers=h_pa1)
        assert page.status_code == 200
        assert [item["id"] for item in page.json()] == [proj_a1_id]
        assert client.get(project_list, params={"limit": 1, "offset": 1}, headers=h_pa1).json() == []
        assert client.get(project_list, headers=h_ob).status_code == 404
        audits_pa1 = client.get("/api/v1/audits", headers=h_pa1).json()
        assert [a["id"] for a in audits_pa1] == [aud_a1_id]
        assert client.get("/api/v1/audits?q=a2", headers=h_pa1).json() == []
        dash_pa1 = client.get(f"/api/v1/organizations/{org_a_id}/dashboard", headers=h_pa1).json()
        assert dash_pa1 == {"repositories": 1, "targets": 0, "audits": 1, "findings": 1}

        # Cross-project (A2), cross-org (B1), legacy (unassigned), and mixed-tenant compare all return 404
        for forbidden_url in (
            f"/api/v1/audits/{aud_a2_id}",
            f"/api/v1/audits/{aud_b1_id}",
            f"/api/v1/audits/{aud_leg_id}",
            f"/api/v1/findings/{f_b1_id}",
            f"/api/v1/audits/{aud_a1_id}/compare?base_audit_id={aud_b1_id}",
        ):
            assert client.get(forbidden_url, headers=h_pa1).status_code == 404

        # Org B cannot access Org A resources, SBOM, DPDP, or reports
        for ob_forbidden in (
            f"/api/v1/repositories/{repo_a1_id}",
            f"/api/v1/audits/{aud_a1_id}/security/findings",
            f"/api/v1/audits/{aud_a1_id}/sbom/cyclonedx",
            f"/api/v1/audits/{aud_a1_id}/sbom/spdx",
            f"/api/v1/audits/{aud_a1_id}/dpdp/readiness",
            f"/api/v1/reports/{rep_a1_id}",
            f"/api/v1/reports/{rep_a1_id}/download",
            f"/api/v1/organizations/{org_a_id}/dashboard",
        ):
            assert client.get(ob_forbidden, headers=h_ob).status_code == 404

        # Legacy X-Session-ID cannot access tenant-owned resources
        assert client.get(f"/api/v1/audits/{aud_a1_id}", headers={"X-Session-ID": "11111111-1111-4111-8111-111111111111"}).status_code == 404

        # Authorized user still cannot bypass INV-01 execution unavailability
        r_exec = client.post(
            "/api/v1/audits",
            json={"repository_id": repo_a1_id, "scopes": ["SECURITY"]},
            headers=h_pa1,
        )
        assert r_exec.status_code in (403, 404, 503)

        # Revoking project membership immediately revokes access
        db = Session()
        from app.models.platform import ProjectMembershipModel
        pm = db.query(ProjectMembershipModel).filter_by(project_id=proj_a1_id, user_id=u_pa1_id).first()
        pm.status = "REVOKED"
        db.commit()
        db.close()
        assert client.get(f"/api/v1/audits/{aud_a1_id}", headers=h_pa1).status_code == 404
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_legacy_ownership_transition_concurrency_and_lockout(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        owner = create_user(db, display_name="Owner")
        outsider = create_user(db, display_name="Outsider")
        db.commit()
        org, _ = bootstrap_organization_with_owner(db, creator_principal=_p(owner.id), name="ClaimOrg", slug="claim-org")
        org2, _ = bootstrap_organization_with_owner(db, creator_principal=_p(outsider.id), name="OtherOrg", slug="other-org")
        proj = create_tenant_project(db, actor_principal=_p(owner.id), organization_id=org.id, name="Dest", slug="dest")
        proj2 = create_tenant_project(db, actor_principal=_p(outsider.id), organization_id=org2.id, name="Other", slug="other")
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=owner.id, role_key="org_owner")
        add_project_membership(db, organization_id=org2.id, project_id=proj2.id, user_id=outsider.id, role_key="org_owner")

        leg_sess = "33333333-3333-4333-8333-333333333333"
        repo = RepositoryModel(id=str(uuid.uuid4()), github_owner="ex", github_repo="leg-claim", canonical_url="https://github.com/ex/leg-claim")
        db.add(repo)
        db.flush()
        db.add(RepositoryAccessModel(repository_id=repo.id, session_id=leg_sess))
        audit = AuditModel(id=str(uuid.uuid4()), repository_id=repo.id, session_id=leg_sess, scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED")
        db.add(audit)
        db.commit()

        # Wrong legacy session proof rejected
        with pytest.raises(ResourceIsolationError):
            claim_legacy_audit(db, actor_principal=_p(owner.id), audit_id=audit.id, legacy_session_id="44444444-4444-4444-8444-444444444444", organization_id=org.id, project_id=proj.id)

        # Concurrent claims: only one succeeds, duplicate claim fails 409
        audit_id, org_id, proj_id, owner_id = audit.id, org.id, proj.id, owner.id
        repo_id = repo.id
        db.close()

        barrier = threading.Barrier(2)

        def _claim():
            ldb = Session()
            try:
                barrier.wait()
                claim_legacy_audit(ldb, actor_principal=_p(owner_id), audit_id=audit_id, legacy_session_id=leg_sess, organization_id=org_id, project_id=proj_id)
                return "CLAIMED"
            except ResourceIsolationError:
                return "REJECTED"
            finally:
                ldb.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            r1 = pool.submit(_claim)
            r2 = pool.submit(_claim)
            outcomes = sorted([r1.result(), r2.result()])
        assert outcomes == ["CLAIMED", "REJECTED"]

        # Legacy RepositoryAccessModel grant is removed after claim
        db = Session()
        assert db.get(RepositoryAccessModel, (repo_id, leg_sess)) is None
        assert db.get(AuditModel, audit_id).project_id == proj_id
        db.close()
    finally:
        engine.dispose()


def test_worker_tenant_validation_and_db_fail_closed(tmp_path, monkeypatch):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        owner = create_user(db, display_name="W Owner")
        db.commit()
        org_a, _ = bootstrap_organization_with_owner(db, creator_principal=_p(owner.id), name="WA", slug="wa")
        org_b, _ = bootstrap_organization_with_owner(db, creator_principal=_p(owner.id), name="WB", slug="wb")
        proj_a = create_tenant_project(db, actor_principal=_p(owner.id), organization_id=org_a.id, name="PA", slug="pa")
        proj_b = create_tenant_project(db, actor_principal=_p(owner.id), organization_id=org_b.id, name="PB", slug="pb")

        repo_a = RepositoryModel(id=str(uuid.uuid4()), organization_id=org_a.id, project_id=proj_a.id, github_owner="ex", github_repo="wa", canonical_url="https://github.com/ex/wa")
        db.add(repo_a)
        db.flush()
        # Audit claims Org B / Proj B while repository belongs to Org A / Proj A
        bad_audit = AuditModel(id=str(uuid.uuid4()), organization_id=org_b.id, project_id=proj_b.id, repository_id=repo_a.id, session_id="t", scopes=["SECURITY"], status="QUEUED", current_stage="QUEUED")
        db.add(bad_audit)
        db.commit()
        bad_audit_id = bad_audit.id

        # Database constraint prevents mismatched (project_id, organization_id) directly
        with pytest.raises(IntegrityError):
            db.add(RepositoryModel(id=str(uuid.uuid4()), organization_id=org_a.id, project_id=proj_b.id, github_owner="x", github_repo="y", canonical_url="https://github.com/x/y"))
            db.commit()
        db.rollback()

        # Worker rejects mismatched tenant ownership before execution
        monkeypatch.setattr("app.workers.audit_worker.SessionLocal", Session)
        execute_scan_pipeline(bad_audit_id)
        db.expire_all()
        assert db.get(AuditModel, bad_audit_id).status == "FAILED"

        # DB failure in authorized_project_scopes fails closed
        def _boom(*_a, **_kw):
            raise OperationalError("SELECT 1", {}, Exception("db down"))

        monkeypatch.setattr(db, "query", _boom)
        assert authorized_project_scopes(db, _p(owner.id), Permission.ASSESSMENT_READ) == []
    finally:
        db.close()
        engine.dispose()


def test_migration_013_to_014_sqlite_and_postgres(tmp_path):
    backend = Path(__file__).resolve().parents[2]
    urls = ["sqlite:///" + (tmp_path / "phase02_5_mig.db").as_posix()]
    if pg_url := os.environ.get("SECURESCAN_PHASE025_DISPOSABLE_POSTGRES"):
        urls.append(pg_url)

    for url in urls:
        config = Config(str(backend / "alembic.ini"))
        config.set_main_option("script_location", str(backend / "migrations"))
        config.set_main_option("sqlalchemy.url", url)
        engine = create_engine(url)
        try:
            command.upgrade(config, "013_authorization_foundation")
            with engine.begin() as conn:
                conn.execute(text(
                    "INSERT INTO repositories (id, github_owner, github_repo, canonical_url, default_branch, created_at) "
                    "VALUES ('r-leg', 'legacy', 'repo', 'https://github.com/legacy/repo', 'main', CURRENT_TIMESTAMP)"
                ))

            command.upgrade(config, "014_resource_tenant_isolation")
            inspector = inspect(engine)
            assert set(inspector.get_table_names()) - {"alembic_version"} == set(Base.metadata.tables) - {
                "evidence_artifacts",
                "evidence_chain_entries",
                "canonical_findings",
                "finding_history",
                "evidence_links",
                "atlas_nodes",
                "atlas_edges",
                "swarm_tasks",
                "swarm_execution_leases",
                "swarm_approvals",
                "risk_scenarios",
                "remediation_proposals",
                "monitoring_enrollments",
                "monitoring_alerts",
                "release_gate_decisions",
                "platform_settings",
            }
            with engine.connect() as conn:
                row = conn.execute(text("SELECT organization_id, project_id FROM repositories WHERE id = 'r-leg'")).first()
                assert row == (None, None)

            # Safe downgrade when all rows are NULL
            command.downgrade(config, "013_authorization_foundation")
            cols = {c["name"] for c in inspect(engine).get_columns("repositories")}
            assert "organization_id" not in cols

            # Re-upgrade and assign tenant ownership -> unsafe downgrade rejected atomically
            command.upgrade(config, "014_resource_tenant_isolation")
            with engine.begin() as conn:
                conn.execute(text(
                    "INSERT INTO organizations (id, name, slug, status, created_at, updated_at) "
                    "VALUES ('o-1', 'Org1', 'org1', 'ACTIVE', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                ))
                conn.execute(text(
                    "INSERT INTO projects (id, organization_id, name, slug, status, created_at, updated_at) "
                    "VALUES ('p-1', 'o-1', 'Proj1', 'proj1', 'ACTIVE', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                ))
                conn.execute(text("UPDATE repositories SET organization_id = 'o-1', project_id = 'p-1' WHERE id = 'r-leg'"))

            with pytest.raises(RuntimeError, match="Downgrade would discard tenant ownership assignments"):
                command.downgrade(config, "013_authorization_foundation")
            with engine.connect() as conn:
                assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "014_resource_tenant_isolation"
        finally:
            engine.dispose()


def test_remediation_partial_claim_and_conflicting_parent_ownership(tmp_path):
    engine, Session = _sqlite_db(tmp_path)

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        owner = create_user(db, display_name="Owner")
        db.commit()
        org, _ = bootstrap_organization_with_owner(db, creator_principal=_p(owner.id), name="RemOrg", slug="rem-org")
        proj = create_tenant_project(db, actor_principal=_p(owner.id), organization_id=org.id, name="RemProj", slug="rem-proj")
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=owner.id, role_key="org_owner")

        leg_s1 = "66666666-6666-4666-8666-666666666666"
        leg_s2 = "77777777-7777-4777-8777-777777777777"

        # 1. Conflicting child legacy session causes rollback of claim_legacy_repository
        r_conf = RepositoryModel(id=str(uuid.uuid4()), github_owner="ex", github_repo="conf", canonical_url="https://github.com/ex/conf")
        db.add(r_conf)
        db.flush()
        db.add(RepositoryAccessModel(repository_id=r_conf.id, session_id=leg_s1))
        a_conf = AuditModel(id=str(uuid.uuid4()), repository_id=r_conf.id, session_id=leg_s2, scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED")
        db.add(a_conf)
        db.commit()

        with pytest.raises(ResourceIsolationError, match="different legacy session"):
            claim_legacy_repository(db, actor_principal=_p(owner.id), repository_id=r_conf.id, legacy_session_id=leg_s1, organization_id=org.id, project_id=proj.id)
        db.expire_all()
        assert db.get(RepositoryModel, r_conf.id).organization_id is None
        assert db.get(RepositoryAccessModel, (r_conf.id, leg_s1)) is not None

        # 2. Consistent legacy repo+audit claim transitions both and locks out X-Session-ID
        r_ok = RepositoryModel(id=str(uuid.uuid4()), github_owner="ex", github_repo="ok", canonical_url="https://github.com/ex/ok")
        db.add(r_ok)
        db.flush()
        db.add(RepositoryAccessModel(repository_id=r_ok.id, session_id=leg_s1))
        a_ok = AuditModel(id=str(uuid.uuid4()), repository_id=r_ok.id, session_id=leg_s1, scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED")
        db.add(a_ok)
        db.commit()

        claim_legacy_repository(db, actor_principal=_p(owner.id), repository_id=r_ok.id, legacy_session_id=leg_s1, organization_id=org.id, project_id=proj.id)
        db.expire_all()
        assert db.get(AuditModel, a_ok.id).organization_id == org.id
        assert db.get(AuditModel, a_ok.id).project_id == proj.id

        # 3. Synthetic partial state (unclaimed audit linked to tenant repo) also fails closed for legacy X-Session-ID
        r_ten = RepositoryModel(id=str(uuid.uuid4()), organization_id=org.id, project_id=proj.id, github_owner="ex", github_repo="ten", canonical_url="https://github.com/ex/ten")
        db.add(r_ten)
        db.flush()
        a_partial = AuditModel(id=str(uuid.uuid4()), repository_id=r_ten.id, session_id=leg_s1, scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED")
        db.add(a_partial)
        db.commit()

        sess = issue_authenticated_session(db, user=owner, issuer="https://idp", subject="own", provider_name="oidc")
        db.commit()
        a_ok_id, a_partial_id = a_ok.id, a_partial.id
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        h_own = _cookie_headers(ck, sess.raw_credential, sess.csrf_token)

        assert client.get(f"/api/v1/audits/{a_ok_id}", headers={"X-Session-ID": leg_s1}).status_code == 404
        assert client.get(f"/api/v1/audits/{a_partial_id}", headers={"X-Session-ID": leg_s1}).status_code == 404
        assert all(x["id"] not in {a_ok_id, a_partial_id} for x in client.get("/api/v1/audits", headers={"X-Session-ID": leg_s1}).json())
        assert client.get(f"/api/v1/audits/{a_ok_id}", headers=h_own).status_code == 200
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
