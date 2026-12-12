"""WP-03A focused regression tests closing BLOCKER-01, BLOCKER-02, and MINOR-02:
- Bootstrap authorization (viewer in 0-project org, viewer in org with inaccessible project,
  developer with authorized project, slug collision with unrelated org, disabled user / revoked
  session, CSRF enforcement, transactional rollback on failure)
- Synchronized concurrent bootstrap with independent DB sessions (both threads reach
  create_organization concurrently -> zero HTTP 500, exactly 1 org + 1 project + 1 membership)
- Deduplicated corroborating_evidence_count (no double-counting across EvidenceModel + raw_data)
"""
from __future__ import annotations

import hashlib
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import app.models  # noqa: F401
from app.api.v1 import workspace_views
from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session, revoke_session
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
from app.models.models import AuditModel, EvidenceModel, FindingModel, RepositoryModel
from app.models.platform import (
    OrganizationMembershipModel,
    OrganizationModel,
    ProjectMembershipModel,
    ProjectModel,
    UserModel,
)
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)


def _sqlite_db(tmp_path: Path, name: str = "wp03a.db"):
    url = "sqlite:///" + (tmp_path / name).as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _hdr(ck: str, cred: str, csrf: str | None = None) -> dict[str, str]:
    h = {"Cookie": f"{ck}={cred}"}
    if csrf is not None:
        h["Origin"] = "http://localhost:3000"
        h["X-CSRF-Token"] = csrf
    return h


def test_viewer_in_org_with_zero_projects_cannot_escalate_or_create_project(tmp_path: Path) -> None:
    """Preserved BLOCKER-01 reproduction: viewer in Victim Corp (0 projects) must NOT create a
    project in Victim Corp and must NOT receive org_owner in Victim Corp."""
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
        owner = create_user(db, email="owner1@wp03a.test", display_name="Owner 1")
        viewer = create_user(db, email="viewer1@wp03a.test", display_name="Viewer 1")
        s_viewer = issue_authenticated_session(db, user=viewer, issuer="https://idp.test", subject="v1", provider_name="oidc")
        victim = create_organization(db, name="Victim Corp", slug="victim-corp-0", created_by_user_id=owner.id)
        add_organization_membership(db, organization_id=victim.id, user_id=owner.id, role_key="org_owner", status="ACTIVE")
        add_organization_membership(db, organization_id=victim.id, user_id=viewer.id, role_key="viewer", status="ACTIVE")
        db.commit()
        victim_id, viewer_id = victim.id, viewer.id
        db.close()

        ck = session_cookie_name(app_settings)
        client = TestClient(fastapi_app)
        res = client.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, s_viewer.raw_credential, s_viewer.csrf_token))
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["created"] is True
        assert body["organization_id"] != victim_id
        assert body["organization_name"] != "Victim Corp"

        # Inspect persisted rows: Victim Corp STILL has 0 projects, viewer STILL only viewer in Victim Corp
        db = Session()
        assert db.query(ProjectModel).filter(ProjectModel.organization_id == victim_id).count() == 0
        victim_mem = (
            db.query(OrganizationMembershipModel)
            .filter(OrganizationMembershipModel.organization_id == victim_id, OrganizationMembershipModel.user_id == viewer_id)
            .one()
        )
        assert victim_mem.role_key == "viewer"
        assert (
            db.query(ProjectMembershipModel)
            .filter(ProjectMembershipModel.organization_id == victim_id, ProjectMembershipModel.user_id == viewer_id)
            .count()
            == 0
        )
        db.close()
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_viewer_in_org_with_inaccessible_project_cannot_disclose_project(tmp_path: Path) -> None:
    """Viewer in Victim Corp without ProjectMembershipModel on Secret Project must NOT receive
    Secret Project's ID or name from /bootstrap."""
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
        owner = create_user(db, email="owner2@wp03a.test", display_name="Owner 2")
        viewer = create_user(db, email="viewer2@wp03a.test", display_name="Viewer 2")
        s_viewer = issue_authenticated_session(db, user=viewer, issuer="https://idp.test", subject="v2", provider_name="oidc")
        victim = create_organization(db, name="Secret Org", slug="secret-org", created_by_user_id=owner.id)
        add_organization_membership(db, organization_id=victim.id, user_id=owner.id, role_key="org_owner", status="ACTIVE")
        add_organization_membership(db, organization_id=victim.id, user_id=viewer.id, role_key="viewer", status="ACTIVE")
        secret_proj = create_project(db, organization_id=victim.id, name="Classified Project", slug="classified", created_by_user_id=owner.id)
        add_project_membership(db, organization_id=victim.id, project_id=secret_proj.id, user_id=owner.id, role_key="org_owner", status="ACTIVE")
        db.commit()
        victim_id, secret_proj_id = victim.id, secret_proj.id
        db.close()

        ck = session_cookie_name(app_settings)
        client = TestClient(fastapi_app)
        res = client.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, s_viewer.raw_credential, s_viewer.csrf_token))
        assert res.status_code == 200
        body = res.json()
        assert body["organization_id"] != victim_id
        assert body["project_id"] != secret_proj_id
        assert "Classified" not in body["project_name"]
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_authorized_existing_project_returned_with_unchanged_role(tmp_path: Path) -> None:
    """Developer with effective PROJECT_READ on Team Project gets it returned with created=False
    and zero role elevation."""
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
        owner = create_user(db, email="owner3@wp03a.test", display_name="Owner 3")
        dev = create_user(db, email="dev3@wp03a.test", display_name="Dev 3")
        s_dev = issue_authenticated_session(db, user=dev, issuer="https://idp.test", subject="d3", provider_name="oidc")
        org = create_organization(db, name="Team Org", slug="team-org", created_by_user_id=owner.id)
        add_organization_membership(db, organization_id=org.id, user_id=owner.id, role_key="org_owner", status="ACTIVE")
        add_organization_membership(db, organization_id=org.id, user_id=dev.id, role_key="developer", status="ACTIVE")
        proj = create_project(db, organization_id=org.id, name="Team App", slug="team-app", created_by_user_id=owner.id)
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=dev.id, role_key="developer", status="ACTIVE")
        db.commit()
        org_id, proj_id, dev_id = org.id, proj.id, dev.id
        db.close()

        ck = session_cookie_name(app_settings)
        client = TestClient(fastapi_app)
        res = client.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, s_dev.raw_credential, s_dev.csrf_token))
        assert res.status_code == 200
        body = res.json()
        assert body["created"] is False
        assert body["organization_id"] == org_id
        assert body["project_id"] == proj_id

        db = Session()
        pm = db.query(ProjectMembershipModel).filter(ProjectMembershipModel.project_id == proj_id, ProjectMembershipModel.user_id == dev_id).one()
        om = db.query(OrganizationMembershipModel).filter(OrganizationMembershipModel.organization_id == org_id, OrganizationMembershipModel.user_id == dev_id).one()
        assert pm.role_key == "developer"
        assert om.role_key == "developer"
        db.close()
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_personal_workspace_slug_collision_with_unrelated_org_denied_and_isolated(tmp_path: Path) -> None:
    """If an unrelated user already owns slug personal-<user_a.id>, User A must NOT gain access
    to it and must receive a separate isolated personal organization."""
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
        attacker = create_user(db, email="attacker@wp03a.test", display_name="Attacker")
        alice = create_user(db, email="alice@wp03a.test", display_name="Alice")
        s_alice = issue_authenticated_session(db, user=alice, issuer="https://idp.test", subject="alice", provider_name="oidc")
        # Attacker pre-squats Alice's deterministic primary slug
        squatted = create_organization(db, name="Squatted Org", slug=f"personal-{alice.id.lower()}", created_by_user_id=attacker.id)
        add_organization_membership(db, organization_id=squatted.id, user_id=attacker.id, role_key="org_owner", status="ACTIVE")
        db.commit()
        squatted_id, alice_id = squatted.id, alice.id
        db.close()

        ck = session_cookie_name(app_settings)
        client = TestClient(fastapi_app)
        res = client.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, s_alice.raw_credential, s_alice.csrf_token))
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["created"] is True
        assert body["organization_id"] != squatted_id

        # Second call is idempotent on Alice's isolated org
        res2 = client.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, s_alice.raw_credential, s_alice.csrf_token))
        assert res2.status_code == 200
        assert res2.json()["created"] is False
        assert res2.json()["organization_id"] == body["organization_id"]

        db = Session()
        assert (
            db.query(OrganizationMembershipModel)
            .filter(OrganizationMembershipModel.organization_id == squatted_id, OrganizationMembershipModel.user_id == alice_id)
            .count()
            == 0
        )
        db.close()
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_disabled_user_revoked_session_and_invalid_csrf_rejected(tmp_path: Path) -> None:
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
        u_dis = create_user(db, email="dis@wp03a.test", display_name="Disabled")
        u_rev = create_user(db, email="rev@wp03a.test", display_name="Revoked")
        u_ok = create_user(db, email="ok@wp03a.test", display_name="OK")
        s_dis = issue_authenticated_session(db, user=u_dis, issuer="https://idp.test", subject="dis", provider_name="oidc")
        s_rev = issue_authenticated_session(db, user=u_rev, issuer="https://idp.test", subject="rev", provider_name="oidc")
        s_ok = issue_authenticated_session(db, user=u_ok, issuer="https://idp.test", subject="ok", provider_name="oidc")
        db.query(UserModel).filter(UserModel.id == u_dis.id).update({"status": "DISABLED"})
        revoke_session(db, session_id=s_rev.session.id, actor_user_id=u_rev.id, reason="logout")
        db.commit()
        db.close()

        ck = session_cookie_name(app_settings)
        client = TestClient(fastapi_app)

        assert client.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, s_dis.raw_credential, s_dis.csrf_token)).status_code == 403
        assert client.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, s_rev.raw_credential, s_rev.csrf_token)).status_code == 401
        assert client.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, s_ok.raw_credential)).status_code == 403
        assert client.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, s_ok.raw_credential, "wrong-csrf")).status_code == 403

        db = Session()
        assert db.query(OrganizationModel).count() == 0
        assert db.query(ProjectModel).count() == 0
        db.close()
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_transactional_rollback_leaves_no_partial_org_on_project_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """If create_project fails mid-bootstrap, the entire org + membership creation must roll back."""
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
        u = create_user(db, email="rb@wp03a.test", display_name="Rollback User")
        sess = issue_authenticated_session(db, user=u, issuer="https://idp.test", subject="rb", provider_name="oidc")
        db.commit()
        db.close()

        def _boom(*args, **kwargs):
            raise RuntimeError("simulated project failure")

        monkeypatch.setattr(workspace_views, "create_project", _boom)
        ck = session_cookie_name(app_settings)
        client = TestClient(fastapi_app, raise_server_exceptions=False)
        res = client.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, sess.raw_credential, sess.csrf_token))
        assert res.status_code == 500

        db = Session()
        assert db.query(OrganizationModel).count() == 0
        assert db.query(OrganizationMembershipModel).count() == 0
        assert db.query(ProjectModel).count() == 0
        assert db.query(ProjectMembershipModel).count() == 0
        db.close()
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_concurrent_bootstrap_synchronized_barrier_sqlite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two independent DB sessions synchronized via Barrier(2) at the exact create_organization
    boundary: both must succeed (one created=True, one created=False), zero HTTP 500, exactly
    1 org, 1 project, 1 org membership, and 1 project membership."""
    engine, Session = _sqlite_db(tmp_path, "concurrent.db")

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        u = create_user(db, email="conc@wp03a.test", display_name="Concurrent User")
        sess = issue_authenticated_session(db, user=u, issuer="https://idp.test", subject="conc", provider_name="oidc")
        db.commit()
        uid = u.id
        db.close()

        real_create_org = workspace_views.create_organization
        barrier = threading.Barrier(2, timeout=5.0)
        barrier_used = {"done": False}
        lock = threading.Lock()

        def _synced_create_org(*args, **kwargs):
            wait = False
            with lock:
                if not barrier_used["done"]:
                    wait = True
            if wait:
                try:
                    barrier.wait()
                finally:
                    with lock:
                        barrier_used["done"] = True
            return real_create_org(*args, **kwargs)

        monkeypatch.setattr(workspace_views, "create_organization", _synced_create_org)

        ck = session_cookie_name(app_settings)

        def _worker(_: int) -> dict:
            c = TestClient(fastapi_app, raise_server_exceptions=False)
            r = c.post("/api/v1/platform/workspace/bootstrap", headers=_hdr(ck, sess.raw_credential, sess.csrf_token))
            return {"status": r.status_code, "json": r.json() if r.status_code == 200 else r.text}

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(_worker, [0, 1]))

        assert all(r["status"] == 200 for r in results), f"Expected 200 for both concurrent requests, got {results}"
        created_flags = sorted(r["json"]["created"] for r in results)
        assert created_flags == [False, True], f"Expected exactly one created=True and one created=False: {results}"
        assert results[0]["json"]["organization_id"] == results[1]["json"]["organization_id"]
        assert results[0]["json"]["project_id"] == results[1]["json"]["project_id"]

        db = Session()
        assert db.query(OrganizationModel).count() == 1
        assert db.query(ProjectModel).count() == 1
        assert db.query(OrganizationMembershipModel).filter(OrganizationMembershipModel.user_id == uid).count() == 1
        assert db.query(ProjectMembershipModel).filter(ProjectMembershipModel.user_id == uid).count() == 1
        db.close()
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_corroborating_evidence_count_deduplicates_without_double_counting(tmp_path: Path) -> None:
    """MINOR-02 regression: corroborating_evidence_count accurately counts both extra EvidenceModel
    rows and embedded raw_data['corroborating_evidence'] entries without double-counting."""
    engine, Session = _sqlite_db(tmp_path, "corrob.db")

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        u = create_user(db, email="corrob@wp03a.test", display_name="Corrob")
        sess = issue_authenticated_session(db, user=u, issuer="https://idp.test", subject="corrob", provider_name="oidc")
        org = create_organization(db, name="Corrob Org", slug="corrob-org", created_by_user_id=u.id)
        add_organization_membership(db, organization_id=org.id, user_id=u.id, role_key="org_owner", status="ACTIVE")
        proj = create_project(db, organization_id=org.id, name="Corrob Proj", slug="corrob-proj", created_by_user_id=u.id)
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=u.id, role_key="org_owner", status="ACTIVE")

        repo = RepositoryModel(id=str(uuid.uuid4()), organization_id=org.id, project_id=proj.id, canonical_url="https://github.com/c/app", github_owner="c", github_repo="app", default_branch="main")
        db.add(repo)
        db.flush()
        audit = AuditModel(id=str(uuid.uuid4()), session_id="s-corrob", organization_id=org.id, project_id=proj.id, repository_id=repo.id, status="COMPLETED")
        db.add(audit)
        db.flush()
        finding = FindingModel(
            id=str(uuid.uuid4()),
            audit_id=audit.id,
            fingerprint=hashlib.sha256(b"corrob-1").hexdigest()[:32],
            scanner_name="gitleaks",
            scanner_version="8.24.0",
            rule_id="aws-key",
            title="AWS Key",
            description="desc",
            category="secrets",
            severity="CRITICAL",
            confidence="HIGH",
            file_path="app.py",
            start_line=10,
            end_line=10,
        )
        db.add(finding)
        db.flush()

        # Primary EvidenceModel + embedded corroborating entries (talisman + trufflehog)
        ev1 = EvidenceModel(
            id=str(uuid.uuid4()),
            audit_id=audit.id,
            finding_id=finding.id,
            tier="E1_SOURCE_CODE",
            path="app.py",
            start_line=10,
            end_line=10,
            redacted_excerpt="[REDACTED]",
            raw_data={
                "scanner": "gitleaks",
                "rule_id": "aws-key",
                "evidence_digest": "1" * 64,
                "corroborating_evidence": [
                    {"scanner": "talisman", "rule_id": "aws-key", "file_path": "app.py", "start_line": 10, "evidence_digest": "2" * 64},
                    {"scanner": "trufflehog", "rule_id": "aws-key", "file_path": "app.py", "start_line": 10, "evidence_digest": "3" * 64},
                ],
            },
            provenance="gitleaks:8.24.0",
        )
        # Duplicate talisman as a separate EvidenceModel row (must NOT double-count!)
        ev2 = EvidenceModel(
            id=str(uuid.uuid4()),
            audit_id=audit.id,
            finding_id=finding.id,
            tier="E1_SOURCE_CODE",
            path="app.py",
            start_line=10,
            end_line=10,
            redacted_excerpt="[REDACTED]",
            raw_data={"scanner": "talisman", "rule_id": "aws-key", "evidence_digest": "2" * 64},
            provenance="talisman:1.37.0",
        )
        db.add_all([ev1, ev2])
        db.commit()
        org_id, proj_id = org.id, proj.id
        db.close()

        ck = session_cookie_name(app_settings)
        client = TestClient(fastapi_app)
        res = client.get(f"/api/v1/platform/workspace/findings?organization_id={org_id}&project_id={proj_id}", headers=_hdr(ck, sess.raw_credential))
        assert res.status_code == 200
        assert res.json()["items"][0]["corroborating_evidence_count"] == 2
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
