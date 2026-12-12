"""Comprehensive tests for Phase 02.4 centralized RBAC, anti-escalation, and migration 013."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import threading

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.authorization.engine import AuthorizationDeniedError, authorize
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.membership_service import (
    MembershipGovernanceError,
    admin_revoke_user_sessions_in_org,
    assign_organization_role,
    assign_project_role,
    bootstrap_organization_with_owner,
    revoke_organization_membership,
)
from app.authorization.permissions import Permission, PrincipalType, RoleKey
from app.core.assessment_execution import execution_capabilities
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
import app.models  # noqa: F401
from app.models.platform import AuthorizationAuditEventModel, OrganizationMembershipModel, UserModel
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)


def _sqlite_db(tmp_path):
    url = "sqlite:///" + (tmp_path / "rbac.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, Session


def _principal_for(user_id: str, session_id: str | None = None) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(user_id=user_id, principal_type=PrincipalType.HUMAN_USER, is_active=True)


def test_scoped_rbac_default_deny_and_non_propagation(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        owner = create_user(db, display_name="Owner")
        dev_org_only = create_user(db, display_name="Org Dev")
        proj_eng = create_user(db, display_name="Proj Eng")
        outsider = create_user(db, display_name="Outsider")
        db.commit()

        org_a, _ = bootstrap_organization_with_owner(db, creator_principal=_principal_for(owner.id), name="Org A", slug="org-a")
        org_b, _ = bootstrap_organization_with_owner(db, creator_principal=_principal_for(outsider.id), name="Org B", slug="org-b")
        proj_a = create_project(db, organization_id=org_a.id, name="Proj A", slug="proj-a")
        proj_b = create_project(db, organization_id=org_b.id, name="Proj B", slug="proj-b")
        add_organization_membership(db, organization_id=org_a.id, user_id=dev_org_only.id, role_key="developer")
        add_organization_membership(db, organization_id=org_a.id, user_id=proj_eng.id, role_key="viewer")
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=proj_eng.id, role_key="security_engineer")
        db.commit()

        # Org membership alone does NOT grant operational project access
        d_nonprop = authorize(db, AuthorizationRequest(
            principal=_principal_for(dev_org_only.id),
            permission=Permission.EVIDENCE_READ,
            organization_id=org_a.id,
            project_id=proj_a.id,
        ))
        assert d_nonprop.allowed is False
        assert d_nonprop.reason_code == "PROJECT_MEMBERSHIP_REQUIRED"

        # Explicit project membership grants scoped project permission
        d_proj = authorize(db, AuthorizationRequest(
            principal=_principal_for(proj_eng.id),
            permission=Permission.REMEDIATION_APPROVE,
            organization_id=org_a.id,
            project_id=proj_a.id,
        ))
        assert d_proj.allowed is True

        # Cross-project & cross-organization denied
        assert authorize(db, AuthorizationRequest(
            principal=_principal_for(proj_eng.id),
            permission=Permission.EVIDENCE_READ,
            organization_id=org_a.id,
            project_id=proj_b.id,
        )).allowed is False
        assert authorize(db, AuthorizationRequest(
            principal=_principal_for(outsider.id),
            permission=Permission.ORG_READ,
            organization_id=org_a.id,
        )).allowed is False

        # Execution capability remains denied even when role has ASSESSMENT_EXECUTE (INV-01)
        d_exec = authorize(db, AuthorizationRequest(
            principal=_principal_for(proj_eng.id),
            permission=Permission.ASSESSMENT_EXECUTE,
            organization_id=org_a.id,
            project_id=proj_a.id,
        ))
        assert d_exec.allowed is False
        assert d_exec.reason_code == "EXECUTION_CAPABILITY_UNAVAILABLE"
        assert d_exec.requires_execution_capability is True
        assert execution_capabilities() == {
            "static": "UNAVAILABLE",
            "dynamic": "UNAVAILABLE",
            "runtime_database": "UNAVAILABLE",
        }
        db.close()
    finally:
        engine.dispose()


@pytest.mark.parametrize("bad_perm", ["unknown:perm", "", "admin:*"])
def test_unknown_permission_and_missing_scope_fail_closed(tmp_path, bad_perm):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        u = create_user(db, display_name="U")
        db.commit()
        assert authorize(db, AuthorizationRequest(principal=_principal_for(u.id), permission=bad_perm, organization_id="org-1")).allowed is False
        assert authorize(db, AuthorizationRequest(principal=_principal_for(u.id), permission=Permission.ORG_READ, organization_id=None)).allowed is False
        db.close()
    finally:
        engine.dispose()


def test_privilege_escalation_final_owner_and_concurrency_protections(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        owner1 = create_user(db, display_name="Owner 1")
        owner2 = create_user(db, display_name="Owner 2")
        admin = create_user(db, display_name="Admin")
        dev = create_user(db, display_name="Dev")
        db.commit()

        org, _ = bootstrap_organization_with_owner(db, creator_principal=_principal_for(owner1.id), name="Acme", slug="acme")
        assign_organization_role(db, actor_principal=_principal_for(owner1.id), organization_id=org.id, target_user_id=owner2.id, target_role_key="org_owner")
        assign_organization_role(db, actor_principal=_principal_for(owner1.id), organization_id=org.id, target_user_id=admin.id, target_role_key="org_admin")
        assign_organization_role(db, actor_principal=_principal_for(owner1.id), organization_id=org.id, target_user_id=dev.id, target_role_key="developer")

        # Self-promotion blocked
        with pytest.raises(MembershipGovernanceError, match="Self-promotion"):
            assign_organization_role(db, actor_principal=_principal_for(admin.id), organization_id=org.id, target_user_id=admin.id, target_role_key="org_owner")

        # Org admin cannot create org_owner (delegation boundary)
        with pytest.raises(MembershipGovernanceError):
            assign_organization_role(db, actor_principal=_principal_for(admin.id), organization_id=org.id, target_user_id=dev.id, target_role_key="org_owner")

        # Non-human role cannot be assigned to human membership
        with pytest.raises(MembershipGovernanceError, match="Non-human"):
            assign_organization_role(db, actor_principal=_principal_for(owner1.id), organization_id=org.id, target_user_id=dev.id, target_role_key="agent_restricted")

        # Demote owner2 -> now owner1 is final active owner and cannot be demoted or revoked
        assign_organization_role(db, actor_principal=_principal_for(owner1.id), organization_id=org.id, target_user_id=owner2.id, target_role_key="viewer")
        with pytest.raises(MembershipGovernanceError, match="final active organization owner"):
            assign_organization_role(db, actor_principal=_principal_for(admin.id), organization_id=org.id, target_user_id=owner1.id, target_role_key="viewer")
        with pytest.raises(MembershipGovernanceError, match="final active organization owner"):
            revoke_organization_membership(db, actor_principal=_principal_for(owner1.id), organization_id=org.id, target_user_id=owner1.id)

        # Re-promote owner2 and test concurrent revocation: at least 1 active owner must survive
        assign_organization_role(db, actor_principal=_principal_for(owner1.id), organization_id=org.id, target_user_id=owner2.id, target_role_key="org_owner")
        owner1_id, owner2_id, org_id = owner1.id, owner2.id, org.id
        db.close()

        barrier = threading.Barrier(2)
        def _revoke(target_id, actor_id):
            ldb = Session()
            try:
                barrier.wait()
                revoke_organization_membership(ldb, actor_principal=_principal_for(actor_id), organization_id=org_id, target_user_id=target_id)
                return "REVOKED"
            except (MembershipGovernanceError, AuthorizationDeniedError):
                return "PROTECTED"
            finally:
                ldb.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_revoke, owner1_id, owner2_id)
            f2 = pool.submit(_revoke, owner2_id, owner1_id)
            r1, r2 = f1.result(), f2.result()

        db = Session()
        remaining_owners = db.query(OrganizationMembershipModel).filter_by(
            organization_id=org_id, role_key="org_owner", status="ACTIVE"
        ).count()
        assert remaining_owners >= 1
        assert "REVOKED" in (r1, r2)
        db.close()
    finally:
        engine.dispose()


def test_agent_service_principals_and_db_fail_closed(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        owner = create_user(db, display_name="Owner")
        viewer = create_user(db, display_name="Viewer")
        db.commit()
        org, _ = bootstrap_organization_with_owner(db, creator_principal=_principal_for(owner.id), name="AgentOrg", slug="agent-org")
        proj = create_project(db, organization_id=org.id, name="P1", slug="p1")
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=owner.id, role_key="developer")
        add_organization_membership(db, organization_id=org.id, user_id=viewer.id, role_key="viewer")
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=viewer.id, role_key="viewer")
        db.commit()

        agent_principal = AuthenticatedPrincipal(user_id="agent-a22", principal_type=PrincipalType.AGENT_PRINCIPAL, is_active=True)
        # Agent allowed within AGENT_RESTRICTED and delegator (owner) permissions
        assert authorize(db, AuthorizationRequest(
            principal=agent_principal,
            permission=Permission.REMEDIATION_PROPOSE,
            organization_id=org.id,
            project_id=proj.id,
            delegated_permissions=frozenset({Permission.EVIDENCE_READ, Permission.REMEDIATION_PROPOSE}),
            delegator_user_id=owner.id,
        )).allowed is True

        # Agent cannot exceed delegator (viewer lacks REMEDIATION_PROPOSE)
        assert authorize(db, AuthorizationRequest(
            principal=agent_principal,
            permission=Permission.REMEDIATION_PROPOSE,
            organization_id=org.id,
            project_id=proj.id,
            delegated_permissions=frozenset({Permission.REMEDIATION_PROPOSE}),
            delegator_user_id=viewer.id,
        )).allowed is False

        # Agent cannot approve remediation or administer org
        for forbidden in (Permission.REMEDIATION_APPROVE, Permission.ORG_ADMIN, Permission.ASSESSMENT_EXECUTE):
            assert authorize(db, AuthorizationRequest(
                principal=agent_principal,
                permission=forbidden,
                organization_id=org.id,
                project_id=proj.id,
                delegated_permissions=frozenset({forbidden}),
                delegator_user_id=owner.id,
            )).allowed is False

        # Service principal cannot hold admin permissions
        svc = AuthenticatedPrincipal(user_id="svc-worker", principal_type=PrincipalType.SERVICE_PRINCIPAL, is_active=True)
        assert authorize(db, AuthorizationRequest(principal=svc, permission=Permission.EVIDENCE_READ, organization_id=org.id, project_id=proj.id)).allowed is True
        assert authorize(db, AuthorizationRequest(principal=svc, permission=Permission.ORG_ADMIN, organization_id=org.id)).allowed is False

        # Database failure fails closed
        class _BrokenDb:
            def get(self, *a, **kw):
                raise OperationalError("db down", {}, Exception("down"))
            def rollback(self):
                pass

        assert authorize(_BrokenDb(), AuthorizationRequest(
            principal=_principal_for(owner.id),
            permission=Permission.ORG_READ,
            organization_id=org.id,
        )).allowed is False
        db.close()
    finally:
        engine.dispose()


def test_api_rbac_scoped_admin_revocation_and_legacy_preservation(tmp_path):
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
        owner_a = create_user(db, display_name="Owner A")
        member_a = create_user(db, display_name="Member A")
        owner_b = create_user(db, display_name="Owner B")
        db.commit()
        s_oa = issue_authenticated_session(db, user=owner_a, issuer="https://idp", subject="oa", provider_name="oidc")
        s_ma = issue_authenticated_session(db, user=member_a, issuer="https://idp", subject="ma", provider_name="oidc")
        s_ob = issue_authenticated_session(db, user=owner_b, issuer="https://idp", subject="ob", provider_name="oidc")
        owner_a_id, member_a_id, owner_b_id = owner_a.id, member_a.id, owner_b.id
        db.close()

        client = TestClient(fastapi_app)
        cookie_name = session_cookie_name(app_settings)

        # Bootstrap Org A and Org B via API
        r_org_a = client.post(
            "/api/v1/organizations",
            json={"name": "Org A", "slug": "org-a-api"},
            headers={"Cookie": f"{cookie_name}={s_oa.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": s_oa.csrf_token},
        )
        assert r_org_a.status_code == 201
        org_a_id = r_org_a.json()["id"]

        r_org_b = client.post(
            "/api/v1/organizations",
            json={"name": "Org B", "slug": "org-b-api"},
            headers={"Cookie": f"{cookie_name}={s_ob.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": s_ob.csrf_token},
        )
        assert r_org_b.status_code == 201
        org_b_id = r_org_b.json()["id"]

        # Owner A assigns member_a as developer in Org A
        assert client.post(
            f"/api/v1/organizations/{org_a_id}/members/{member_a_id}/role",
            json={"role_key": "developer"},
            headers={"Cookie": f"{cookie_name}={s_oa.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": s_oa.csrf_token},
        ).status_code == 200

        # Non-member Owner B gets 404 (no existence disclosure) on Org A members
        assert client.get(
            f"/api/v1/organizations/{org_a_id}/members",
            headers={"Cookie": f"{cookie_name}={s_ob.raw_credential}"},
        ).status_code == 404

        # Owner B cannot revoke Member A's sessions via Org B or Org A
        assert client.post(
            f"/api/v1/organizations/{org_b_id}/users/{member_a_id}/sessions/revoke",
            headers={"Cookie": f"{cookie_name}={s_ob.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": s_ob.csrf_token},
        ).status_code == 404
        assert client.post(
            f"/api/v1/organizations/{org_a_id}/users/{member_a_id}/sessions/revoke",
            headers={"Cookie": f"{cookie_name}={s_ob.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": s_ob.csrf_token},
        ).status_code == 404

        # Owner A cannot globally revoke Member A's sessions via org authority (403)
        rev = client.post(
            f"/api/v1/organizations/{org_a_id}/users/{member_a_id}/sessions/revoke",
            headers={"Cookie": f"{cookie_name}={s_oa.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": s_oa.csrf_token},
        )
        assert rev.status_code == 403
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{cookie_name}={s_ma.raw_credential}"}).status_code == 200

        # Owner A can revoke Member A's Org A membership without affecting Member A's global session
        mem_rev = client.post(
            f"/api/v1/organizations/{org_a_id}/members/{member_a_id}/revoke",
            headers={"Cookie": f"{cookie_name}={s_oa.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": s_oa.csrf_token},
        )
        assert mem_rev.status_code == 200
        assert client.get(f"/api/v1/organizations/{org_a_id}/members", headers={"Cookie": f"{cookie_name}={s_ma.raw_credential}"}).status_code == 404
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{cookie_name}={s_ma.raw_credential}"}).status_code == 200

        # Owner A self-revocation remains functional
        self_rev = client.post(
            f"/api/v1/organizations/{org_a_id}/users/{owner_a_id}/sessions/revoke",
            headers={"Cookie": f"{cookie_name}={s_oa.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": s_oa.csrf_token},
        )
        assert self_rev.status_code == 200
        assert self_rev.json()["revoked_count"] == 1
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{cookie_name}={s_oa.raw_credential}"}).status_code == 401

        # Legacy session-scoped repository access remains intact
        r1 = client.post("/api/v1/repositories", json={"github_url": "https://github.com/example/legacy"}, headers={"X-Session-ID": "11111111-1111-4111-8111-111111111111"})
        assert r1.status_code == 200
        assert client.get(f"/api/v1/repositories/{r1.json()['id']}", headers={"X-Session-ID": "22222222-2222-4222-8222-222222222222"}).status_code == 403
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_migration_012_to_013_sqlite_and_postgres(tmp_path):
    backend = Path(__file__).resolve().parents[2]
    urls = ["sqlite:///" + (tmp_path / "phase02_4_mig.db").as_posix()]
    if pg_url := os.environ.get("SECURESCAN_PHASE024_DISPOSABLE_POSTGRES"):
        urls.append(pg_url)

    for url in urls:
        config = Config(str(backend / "alembic.ini"))
        config.set_main_option("script_location", str(backend / "migrations"))
        config.set_main_option("sqlalchemy.url", url)
        engine = create_engine(url)
        try:
            command.upgrade(config, "012_authenticated_sessions")
            command.upgrade(config, "013_authorization_foundation")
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

            command.downgrade(config, "012_authenticated_sessions")
            assert "authorization_audit_events" not in inspect(engine).get_table_names()

            command.upgrade(config, "013_authorization_foundation")
            with engine.begin() as conn:
                conn.execute(text(
                    "INSERT INTO authorization_audit_events "
                    "(id, principal_type, permission, decision, reason_code, created_at) "
                    "VALUES ('ae-1', 'human_user', 'org:read', 'ALLOW', 'ALLOWED', CURRENT_TIMESTAMP)"
                ))
            with pytest.raises(RuntimeError, match="Downgrade would discard populated authorization audit events"):
                command.downgrade(config, "012_authenticated_sessions")
            with engine.connect() as conn:
                assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "013_authorization_foundation"
        finally:
            engine.dispose()


def test_remediation_cross_tenant_session_revocation_blocked(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        owner_a = create_user(db, display_name="Owner A")
        owner_b = create_user(db, display_name="Owner B")
        multi = create_user(db, display_name="Multi Org")
        db.commit()
        org_a, _ = bootstrap_organization_with_owner(db, creator_principal=_principal_for(owner_a.id), name="Org A", slug="remed-oa")
        org_b, _ = bootstrap_organization_with_owner(db, creator_principal=_principal_for(owner_b.id), name="Org B", slug="remed-ob")
        add_organization_membership(db, organization_id=org_a.id, user_id=multi.id, role_key="viewer")
        add_organization_membership(db, organization_id=org_b.id, user_id=multi.id, role_key="org_owner")
        db.commit()
        issue_authenticated_session(db, user=multi, issuer="https://idp", subject="multi", provider_name="oidc")
        issue_authenticated_session(db, user=owner_a, issuer="https://idp", subject="oa", provider_name="oidc")
        db.commit()

        with pytest.raises(MembershipGovernanceError, match="Cross-user global session revocation"):
            admin_revoke_user_sessions_in_org(db, actor_principal=_principal_for(owner_a.id), organization_id=org_a.id, target_user_id=multi.id)

        # Org B access and global session remain intact
        assert authorize(db, AuthorizationRequest(principal=_principal_for(multi.id), permission=Permission.ORG_ADMIN, organization_id=org_b.id)).allowed is True
        # Self-revocation remains functional
        assert admin_revoke_user_sessions_in_org(db, actor_principal=_principal_for(owner_a.id), organization_id=org_a.id, target_user_id=owner_a.id) == 1
    finally:
        db.close()
        engine.dispose()


def test_remediation_agent_delegation_requires_active_trusted_delegator(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        dev = create_user(db, display_name="Dev")
        disabled_u = create_user(db, display_name="Disabled", status="DISABLED")
        suspended_u = create_user(db, display_name="Suspended", status="SUSPENDED")
        db.commit()
        org_a, _ = bootstrap_organization_with_owner(db, creator_principal=_principal_for(dev.id), name="OA", slug="ag-oa")
        org_b, _ = bootstrap_organization_with_owner(db, creator_principal=_principal_for(dev.id), name="OB", slug="ag-ob")
        proj_a = create_project(db, organization_id=org_a.id, name="PA", slug="pa")
        proj_b = create_project(db, organization_id=org_b.id, name="PB", slug="pb")
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=dev.id, role_key="developer")
        add_organization_membership(db, organization_id=org_a.id, user_id=disabled_u.id, role_key="developer")
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=disabled_u.id, role_key="developer")
        add_organization_membership(db, organization_id=org_a.id, user_id=suspended_u.id, role_key="developer")
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=suspended_u.id, role_key="developer")
        db.commit()

        agent = AuthenticatedPrincipal(user_id="agent-x", principal_type=PrincipalType.AGENT_PRINCIPAL, is_active=True)
        for bad_delegator in (None, "", "nonexistent-user", disabled_u.id, suspended_u.id):
            assert authorize(db, AuthorizationRequest(
                principal=agent,
                permission=Permission.REMEDIATION_PROPOSE,
                organization_id=org_a.id,
                project_id=proj_a.id,
                delegated_permissions=frozenset({Permission.REMEDIATION_PROPOSE}),
                delegator_user_id=bad_delegator,
            )).allowed is False

        # Cross-project / cross-org delegation denied
        assert authorize(db, AuthorizationRequest(
            principal=agent,
            permission=Permission.REMEDIATION_PROPOSE,
            organization_id=org_a.id,
            project_id=proj_b.id,
            delegated_permissions=frozenset({Permission.REMEDIATION_PROPOSE}),
            delegator_user_id=dev.id,
        )).allowed is False

        # Valid bounded delegation succeeds, but ASSESSMENT_EXECUTE still denied (INV-01)
        assert authorize(db, AuthorizationRequest(
            principal=agent,
            permission=Permission.REMEDIATION_PROPOSE,
            organization_id=org_a.id,
            project_id=proj_a.id,
            delegated_permissions=frozenset({Permission.REMEDIATION_PROPOSE}),
            delegator_user_id=dev.id,
        )).allowed is True
        assert authorize(db, AuthorizationRequest(
            principal=_principal_for(dev.id),
            permission=Permission.ASSESSMENT_EXECUTE,
            organization_id=org_a.id,
            project_id=proj_a.id,
        )).allowed is False
    finally:
        db.close()
        engine.dispose()


def test_remediation_final_usable_owner_excludes_disabled_suspended_pending(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        u1 = create_user(db, display_name="Usable Owner")
        u_dis = create_user(db, display_name="Disabled Owner")
        u_sus = create_user(db, display_name="Suspended Owner")
        u_pen = create_user(db, display_name="Pending Owner")
        u_ok = create_user(db, display_name="Active Second Owner")
        db.commit()

        org, _ = bootstrap_organization_with_owner(db, creator_principal=_principal_for(u1.id), name="OwnOrg", slug="own-org")
        for u_extra, st in ((u_dis, "DISABLED"), (u_sus, "SUSPENDED"), (u_pen, "PENDING")):
            assign_organization_role(db, actor_principal=_principal_for(u1.id), organization_id=org.id, target_user_id=u_extra.id, target_role_key="org_owner")
            db.get(UserModel, u_extra.id).status = st
            db.commit()

        # u1 is the only usable (ACTIVE user + ACTIVE org_owner) owner -> cannot be revoked
        with pytest.raises(MembershipGovernanceError, match="final active organization owner"):
            revoke_organization_membership(db, actor_principal=_principal_for(u1.id), organization_id=org.id, target_user_id=u1.id)

        # Adding a second ACTIVE usable owner allows u1 to be revoked safely
        assign_organization_role(db, actor_principal=_principal_for(u1.id), organization_id=org.id, target_user_id=u_ok.id, target_role_key="org_owner")
        assert revoke_organization_membership(db, actor_principal=_principal_for(u_ok.id), organization_id=org.id, target_user_id=u1.id) is True
    finally:
        db.close()
        engine.dispose()
