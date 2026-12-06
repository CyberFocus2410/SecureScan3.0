"""Phase 02.6 OpenAPI contract, security headers, audit-log, and auth rate-limit tests."""
from __future__ import annotations

from pathlib import Path
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.authorization.permissions import RoleKey
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
from app.services.platform_foundation import create_user
import app.models  # noqa: F401
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
from generate_openapi_types import OUT_PATH, render  # noqa: E402


def _sqlite_db(tmp_path):
    url = "sqlite:///" + (tmp_path / "phase026_contract.db").as_posix()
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


def test_openapi_typescript_contract_in_sync() -> None:
    spec = fastapi_app.openapi()
    assert "/api/v1/organizations/{org_id}/audit-logs" in spec["paths"]
    assert "/api/v1/repositories" in spec["paths"]
    assert "get" in spec["paths"]["/api/v1/repositories"]
    assert OUT_PATH.exists()
    assert OUT_PATH.read_text(encoding="utf-8").replace("\r\n", "\n") == render()


def test_security_headers_present_on_api_and_auth_routes() -> None:
    client = TestClient(fastapi_app)
    res = client.get("/api/v1/health")
    assert res.status_code in (200, 503)
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in res.headers.get("Content-Security-Policy", "")
    assert res.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"


def test_auth_endpoints_have_tighter_rate_limit() -> None:
    client = TestClient(fastapi_app)
    hit_429 = False
    for _ in range(35):
        r = client.get("/api/v1/auth/me")
        if r.status_code == 429:
            hit_429 = True
            assert "Retry-After" in r.headers
            assert r.json()["error"]["code"] == "ERR_QUOTA_EXCEEDED"
            break
    assert hit_429, "Expected /api/v1/auth/* to enforce tighter 30 req/min rate limit"


def test_org_audit_logs_and_repositories_scoped_default_deny(tmp_path) -> None:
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
        viewer = create_user(db, display_name="Viewer")
        outsider = create_user(db, display_name="Outsider")
        owner_id = owner.id
        viewer_id = viewer.id
        s_owner = issue_authenticated_session(db, user=owner, issuer="https://idp.example.com", subject="s-owner", provider_name="oidc")
        s_viewer = issue_authenticated_session(db, user=viewer, issuer="https://idp.example.com", subject="s-viewer", provider_name="oidc")
        s_outsider = issue_authenticated_session(db, user=outsider, issuer="https://idp.example.com", subject="s-out", provider_name="oidc")
        db.commit()
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        h_owner = _cookie_headers(ck, s_owner.raw_credential, s_owner.csrf_token)
        h_viewer = _cookie_headers(ck, s_viewer.raw_credential, s_viewer.csrf_token)
        h_outsider = _cookie_headers(ck, s_outsider.raw_credential, s_outsider.csrf_token)

        org_res = client.post("/api/v1/organizations", json={"name": "Audit Org", "slug": "audit-org-026"}, headers=h_owner)
        assert org_res.status_code == 201
        org_id = org_res.json()["id"]

        proj_res = client.post(f"/api/v1/organizations/{org_id}/projects", json={"name": "Proj", "slug": "proj-026"}, headers=h_owner)
        assert proj_res.status_code == 201
        proj_id = proj_res.json()["id"]

        # Assign viewer to org (viewer lacks AUDIT_LOG_READ), then assign viewer to project as developer
        role_res = client.post(
            f"/api/v1/organizations/{org_id}/members/{viewer_id}/role",
            json={"role_key": RoleKey.VIEWER.value},
            headers=h_owner,
        )
        assert role_res.status_code == 200
        proj_role_res = client.post(
            f"/api/v1/organizations/{org_id}/projects/{proj_id}/members/{viewer_id}/role",
            json={"role_key": RoleKey.DEVELOPER.value},
            headers=h_owner,
        )
        assert proj_role_res.status_code == 200

        # Owner can read org audit logs and see the ROLE_CHANGE event
        logs_res = client.get(f"/api/v1/organizations/{org_id}/audit-logs", headers=h_owner)
        assert logs_res.status_code == 200
        assert any(ev["decision"] == "ROLE_CHANGE" for ev in logs_res.json())

        # Viewer lacks AUDIT_LOG_READ -> denied (404)
        assert client.get(f"/api/v1/organizations/{org_id}/audit-logs", headers=h_viewer).status_code == 404
        # Outsider denied (404)
        assert client.get(f"/api/v1/organizations/{org_id}/audit-logs", headers=h_outsider).status_code == 404

        # Seed scoped repository (REPOSITORY_INGEST is execution-gated until Phase 03) and verify scoped listing
        import uuid
        from app.models.models import RepositoryModel
        repo_uuid = str(uuid.uuid4())
        db2 = Session()
        db2.add(RepositoryModel(
            id=repo_uuid,
            organization_id=org_id,
            project_id=proj_id,
            github_owner="octocat",
            github_repo="Hello-World",
            canonical_url="https://github.com/octocat/Hello-World",
            default_branch="main",
            detected_languages=[],
            detected_frameworks=[],
        ))
        db2.commit()
        db2.close()
        list_res = client.get(f"/api/v1/repositories?organization_id={org_id}&project_id={proj_id}", headers=h_viewer)
        assert list_res.status_code == 200
        assert len(list_res.json()) == 1
        assert list_res.json()[0]["id"] == repo_uuid
        assert client.get(f"/api/v1/repositories?organization_id={org_id}&project_id={proj_id}", headers=h_outsider).status_code == 404
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
