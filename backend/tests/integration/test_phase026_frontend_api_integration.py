"""Phase 02.6 backend API integration tests for frontend session, org, and project endpoints."""
from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.services.platform_foundation import create_user
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
import app.models  # noqa: F401


def _sqlite_db(tmp_path):
    url = "sqlite:///" + (tmp_path / "phase026_api.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _cookie_headers(cookie_name: str, cred: str, csrf: str | None = None) -> dict[str, str]:
    h = {"Cookie": f"{cookie_name}={cred}"}
    if csrf:
        h["Origin"] = "http://localhost:3000"
        h["X-CSRF-Token"] = csrf
    return h


def test_phase026_sessions_and_tenant_endpoints_fail_closed(tmp_path) -> None:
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
        u_a = create_user(db, display_name="Phase026 User A")
        u_b = create_user(db, display_name="Phase026 User B")
        s_a = issue_authenticated_session(db, user=u_a, issuer="https://idp.example.com", subject="sub-a", provider_name="oidc")
        s_b = issue_authenticated_session(db, user=u_b, issuer="https://idp.example.com", subject="sub-b", provider_name="oidc")
        db.commit()
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        h_a = _cookie_headers(ck, s_a.raw_credential, s_a.csrf_token)
        h_b = _cookie_headers(ck, s_b.raw_credential, s_b.csrf_token)

        # Own sessions endpoint returns only User A's sessions
        sess_a = client.get("/api/v1/auth/sessions", headers=h_a)
        assert sess_a.status_code == 200
        assert len(sess_a.json()) == 1

        # User A creates organization + project
        org_res = client.post(
            "/api/v1/organizations",
            json={"name": "Alpha Org", "slug": "alpha-org-p026"},
            headers=h_a,
        )
        assert org_res.status_code == 201
        org_id = org_res.json()["id"]

        proj_res = client.post(
            f"/api/v1/organizations/{org_id}/projects",
            json={"name": "Core App", "slug": "core-app-p026"},
            headers=h_a,
        )
        assert proj_res.status_code == 201
        project_id = proj_res.json()["id"]

        # User A lists organizations, projects, project detail, project members
        orgs_a = client.get("/api/v1/organizations", headers=h_a)
        assert orgs_a.status_code == 200
        assert any(o["id"] == org_id for o in orgs_a.json())

        org_detail_a = client.get(f"/api/v1/organizations/{org_id}", headers=h_a)
        assert org_detail_a.status_code == 200
        assert org_detail_a.json()["slug"] == "alpha-org-p026"

        projs_a = client.get(f"/api/v1/organizations/{org_id}/projects", headers=h_a)
        assert projs_a.status_code == 200
        assert any(p["id"] == project_id for p in projs_a.json())

        proj_detail_a = client.get(f"/api/v1/organizations/{org_id}/projects/{project_id}", headers=h_a)
        assert proj_detail_a.status_code == 200

        members_a = client.get(f"/api/v1/organizations/{org_id}/projects/{project_id}/members", headers=h_a)
        assert members_a.status_code == 200

        # User B (outsider) cannot read User A's org, projects, or project members -> 404
        orgs_b = client.get("/api/v1/organizations", headers=h_b)
        assert orgs_b.status_code == 200
        assert all(o["id"] != org_id for o in orgs_b.json())
        assert client.get(f"/api/v1/organizations/{org_id}", headers=h_b).status_code == 404
        assert client.get(f"/api/v1/organizations/{org_id}/projects", headers=h_b).status_code == 404
        assert client.get(f"/api/v1/organizations/{org_id}/projects/{project_id}", headers=h_b).status_code == 404
        assert client.get(f"/api/v1/organizations/{org_id}/projects/{project_id}/members", headers=h_b).status_code == 404
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_phase026_health_capabilities_remain_unavailable() -> None:
    client = TestClient(fastapi_app)
    res = client.get("/api/v1/health")
    assert res.status_code in (200, 503)
    caps = res.json()["assessment_execution"]["capabilities"]
    assert caps and all(v == "UNAVAILABLE" for v in caps.values())
