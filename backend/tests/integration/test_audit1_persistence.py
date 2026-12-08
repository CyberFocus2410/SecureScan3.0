"""AUDIT 1 regression tests: restart persistence and cross-tenant isolation for 017 tables."""
from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
import pytest

from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.authorization.permissions import RoleKey
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
from app.models.persistence import (
    MonitoringAlertModel,
    MonitoringEnrollmentModel,
    PlatformSettingModel,
    ReleaseGateDecisionModel,
    RemediationProposalModel,
    RiskScenarioModel,
    SwarmApprovalModel,
    SwarmTaskModel,
)
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)
import app.models  # noqa: F401


def _sqlite_session_factory(tmp_path):
    url = "sqlite:///" + (tmp_path / "audit1_persist.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _headers(cred: str, csrf: str | None = None) -> dict[str, str]:
    h = {"Cookie": f"{session_cookie_name(app_settings)}={cred}"}
    if csrf:
        h["Origin"] = "http://localhost:3000"
        h["X-CSRF-Token"] = csrf
    return h


def test_audit1_persistence_survives_new_session_and_isolates_tenants(tmp_path) -> None:
    engine, SessionLocal = _sqlite_session_factory(tmp_path)

    with SessionLocal() as db:
        u1 = create_user(db, email="owner1@example.com", display_name="Owner 1")
        u2 = create_user(db, email="owner2@example.com", display_name="Owner 2")
        org1 = create_organization(db, name="Org One", slug="org-one", created_by_user_id=u1.id)
        org2 = create_organization(db, name="Org Two", slug="org-two", created_by_user_id=u2.id)
        proj1 = create_project(db, organization_id=org1.id, name="Proj One", slug="proj-one", created_by_user_id=u1.id)
        proj2 = create_project(db, organization_id=org2.id, name="Proj Two", slug="proj-two", created_by_user_id=u2.id)
        add_organization_membership(db, organization_id=org1.id, user_id=u1.id, role_key=RoleKey.ORG_OWNER)
        add_organization_membership(db, organization_id=org2.id, user_id=u2.id, role_key=RoleKey.ORG_OWNER)
        add_project_membership(db, organization_id=org1.id, project_id=proj1.id, user_id=u1.id, role_key=RoleKey.ORG_OWNER)
        add_project_membership(db, organization_id=org2.id, project_id=proj2.id, user_id=u2.id, role_key=RoleKey.ORG_OWNER)

        # Seed persisted records in Org 1 / Proj 1
        task = SwarmTaskModel(
            organization_id=org1.id,
            project_id=proj1.id,
            agent_id="A01",
            task_type="triage",
            status="completed",
            created_by_user_id=u1.id,
        )
        db.add(task)
        db.flush()
        db.add(
            SwarmApprovalModel(
                organization_id=org1.id,
                project_id=proj1.id,
                task_id=task.id,
                proposer_agent_id="A01",
                approver_user_id=u1.id,
                decision="approved",
                reason="Human verified",
            )
        )
        db.add(
            RiskScenarioModel(
                organization_id=org1.id,
                project_id=proj1.id,
                name="Credential Leak Exposure",
                engine_id="E24",
                assumptions_json={"source": "fixture"},
                expected_annual_loss=42000.0,
                p95_loss=120000.0,
                created_by_user_id=u1.id,
            )
        )
        db.add(
            RemediationProposalModel(
                organization_id=org1.id,
                project_id=proj1.id,
                finding_id="finding-1",
                proposer_agent_id="A14",
                summary="Parameterized SQL query",
                patch_diff="--- a/app.py\n+++ b/app.py",
                status="retested",
                retest_passed=True,
                live_github_writes=False,
            )
        )
        enr = MonitoringEnrollmentModel(
            organization_id=org1.id,
            project_id=proj1.id,
            target_uri="https://app.example.com",
            categories_json=["tls_cert_expiry"],
            status="ACTIVE",
            created_by_user_id=u1.id,
        )
        db.add(enr)
        db.flush()
        db.add(
            MonitoringAlertModel(
                organization_id=org1.id,
                project_id=proj1.id,
                enrollment_id=enr.id,
                category="tls_cert_expiry",
                severity="HIGH",
                title="TLS cert expires in 7 days",
                status="open",
            )
        )
        db.add(
            ReleaseGateDecisionModel(
                organization_id=org1.id,
                project_id=proj1.id,
                scan_id="scan-1",
                decision="insufficient_evidence",
                evaluated_findings=0,
                missing_engines_json=["E01"],
                gate_breakdown_json=[],
                coverage_limitations_json=["Static engine disabled"],
                decided_by_user_id=u1.id,
            )
        )
        db.commit()

        s1 = issue_authenticated_session(db, user=u1, issuer="https://idp.example.com", subject="sub-1", provider_name="oidc")
        s2 = issue_authenticated_session(db, user=u2, issuer="https://idp.example.com", subject="sub-2", provider_name="oidc")
        db.commit()
        org1_id, proj1_id = org1.id, proj1.id
        org2_id, proj2_id = org2.id, proj2.id
        cred1, csrf1 = s1.raw_credential, s1.csrf_token
        cred2, csrf2 = s2.raw_credential, s2.csrf_token

    def override_get_db():
        with SessionLocal() as s:
            yield s

    fastapi_app.dependency_overrides[get_db] = override_get_db
    try:
        client = TestClient(fastapi_app)

        # User 1 sees all persisted Org 1 records across a fresh DB session
        r_swarm = client.get(
            f"/api/v1/platform/swarm?organization_id={org1_id}&project_id={proj1_id}",
            headers=_headers(cred1),
        )
        assert r_swarm.status_code == 200
        assert r_swarm.json()["persisted_tasks_count"] == 1
        assert r_swarm.json()["persisted_approvals_count"] == 1

        r_risk = client.get(
            f"/api/v1/platform/financial-risk?organization_id={org1_id}&project_id={proj1_id}",
            headers=_headers(cred1),
        )
        assert r_risk.status_code == 200
        assert len(r_risk.json()["persisted_scenarios"]) == 1
        assert r_risk.json()["persisted_scenarios"][0]["name"] == "Credential Leak Exposure"

        r_rem = client.get(
            f"/api/v1/platform/remediation/approvals?organization_id={org1_id}&project_id={proj1_id}",
            headers=_headers(cred1),
        )
        assert r_rem.status_code == 200
        assert len(r_rem.json()["items"]) == 1
        assert r_rem.json()["items"][0]["summary"] == "Parameterized SQL query"

        r_mon = client.get(
            f"/api/v1/platform/monitoring?organization_id={org1_id}&project_id={proj1_id}",
            headers=_headers(cred1),
        )
        assert r_mon.status_code == 200
        assert len(r_mon.json()["enrolled_targets"]) == 1
        assert r_mon.json()["alerts_count"] == 1

        r_gate = client.get(
            f"/api/v1/platform/release-gates?organization_id={org1_id}&project_id={proj1_id}",
            headers=_headers(cred1),
        )
        assert r_gate.status_code == 200
        assert r_gate.json()["decision"] == "insufficient_evidence"

        # Platform settings upsert & persistence
        r_put = client.put(
            "/api/v1/platform/settings",
            json={
                "organization_id": org1_id,
                "project_id": proj1_id,
                "setting_key": "retention_days",
                "setting_value": {"days": 90},
            },
            headers=_headers(cred1, csrf1),
        )
        assert r_put.status_code == 200
        assert r_put.json()["setting_value"] == {"days": 90}

        r_get_set = client.get(
            f"/api/v1/platform/settings?organization_id={org1_id}&project_id={proj1_id}",
            headers=_headers(cred1),
        )
        assert r_get_set.status_code == 200
        assert len(r_get_set.json()["settings"]) == 1
        assert r_get_set.json()["settings"][0]["setting_key"] == "retention_days"

        # Cross-tenant isolation: User 2 cannot read or write any Org 1 / Proj 1 persisted resource (404)
        for path in [
            f"/api/v1/platform/swarm?organization_id={org1_id}&project_id={proj1_id}",
            f"/api/v1/platform/financial-risk?organization_id={org1_id}&project_id={proj1_id}",
            f"/api/v1/platform/remediation/approvals?organization_id={org1_id}&project_id={proj1_id}",
            f"/api/v1/platform/monitoring?organization_id={org1_id}&project_id={proj1_id}",
            f"/api/v1/platform/release-gates?organization_id={org1_id}&project_id={proj1_id}",
            f"/api/v1/platform/settings?organization_id={org1_id}&project_id={proj1_id}",
        ]:
            assert client.get(path, headers=_headers(cred2)).status_code == 404

        r_cross_put = client.put(
            "/api/v1/platform/settings",
            json={
                "organization_id": org1_id,
                "project_id": proj1_id,
                "setting_key": "tamper",
                "setting_value": {"evil": True},
            },
            headers=_headers(cred2, csrf2),
        )
        assert r_cross_put.status_code == 404

        # User 2's own Org 2 / Proj 2 sees zero of Org 1's records
        r_own2 = client.get(
            f"/api/v1/platform/monitoring?organization_id={org2_id}&project_id={proj2_id}",
            headers=_headers(cred2),
        )
        assert r_own2.status_code == 200
        assert r_own2.json()["enrolled_targets"] == []
        assert r_own2.json()["alerts_count"] == 0
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
