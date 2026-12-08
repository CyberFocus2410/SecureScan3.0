"""Route-inventory default-deny security test (ACCEPTANCE_GATES §B).

Enumerates EVERY FastAPI route in app.routes and asserts:
1. Only explicit public routes succeed without authentication.
2. Every protected route returns 401 when called with no cookie and no X-Session-ID.
3. Every cookie-authenticated mutating route rejects missing CSRF token (403).
"""
from __future__ import annotations

import re
import uuid
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.core.rate_limit import auth_limiter, limiter
from app.main import app as fastapi_app
from app.services.platform_foundation import create_user
import app.models  # noqa: F401

PUBLIC_ALLOWLIST: frozenset[tuple[str, str]] = frozenset({
    ("GET", "/"),
    ("GET", "/openapi.json"),
    ("GET", "/docs"),
    ("GET", "/docs/oauth2-redirect"),
    ("GET", "/redoc"),
    ("GET", "/api/v1/live"),
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/auth/oidc/login"),
    ("GET", "/api/v1/auth/oidc/callback"),
    ("GET", "/api/v1/auth/providers"),
    ("GET", "/api/v1/auth/{provider}/login"),
    ("GET", "/api/v1/auth/{provider}/callback"),
})


def _concrete_path(path: str) -> str:
    return re.sub(r"\{[^}]+\}", str(uuid.uuid4()), path)


def _all_api_routes() -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    for r in fastapi_app.routes:
        if isinstance(r, APIRoute):
            for m in sorted(r.methods or ()):
                if m in {"HEAD", "OPTIONS"}:
                    continue
                items.append((m, r.path))
    for path, methods in (fastapi_app.openapi().get("paths") or {}).items():
        if isinstance(methods, dict):
            for m in methods:
                mu = m.upper()
                if mu in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                    items.append((mu, path))
    return sorted(set(items))


def test_every_non_public_route_denies_unauthenticated(tmp_path) -> None:
    url = "sqlite:///" + (tmp_path / "route_inv_unauth.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        client = TestClient(fastapi_app, raise_server_exceptions=False)
        routes = _all_api_routes()
        assert len(routes) >= 60, f"Unexpectedly small route inventory: {len(routes)}"
        failures: list[str] = []
        for method, path in routes:
            limiter.reset()
            auth_limiter.reset()
            if (method, path) in PUBLIC_ALLOWLIST:
                continue
            res = client.request(method, _concrete_path(path), json={} if method in {"POST", "PUT", "PATCH"} else None)
            if (method, path) == ("GET", "/api/v1/admin/tools"):
                if res.status_code not in (401, 403):
                    failures.append(f"{method} {path} -> {res.status_code} (expected 401/403)")
            elif res.status_code != 401:
                failures.append(f"{method} {path} -> {res.status_code} (expected 401)")
        assert not failures, "Routes missing unauthenticated 401 default-deny:\n" + "\n".join(failures)
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_authenticated_mutating_routes_require_csrf(tmp_path) -> None:
    url = "sqlite:///" + (tmp_path / "route_inv_csrf.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        u = create_user(db, display_name="CSRF Test User")
        s = issue_authenticated_session(db, user=u, issuer="https://idp.example.com", subject="csrf-sub", provider_name="oidc")
        db.commit()
        db.close()

        client = TestClient(fastapi_app, raise_server_exceptions=False)
        ck = session_cookie_name(app_settings)
        headers_no_csrf = {"Cookie": f"{ck}={s.raw_credential}"}

        failures: list[str] = []
        for method, path in _all_api_routes():
            limiter.reset()
            auth_limiter.reset()
            if method not in {"POST", "PUT", "PATCH", "DELETE"}:
                continue
            if (method, path) in PUBLIC_ALLOWLIST:
                continue
            res = client.request(method, _concrete_path(path), headers=headers_no_csrf, json={})
            if res.status_code != 403:
                failures.append(f"{method} {path} without CSRF -> {res.status_code} (expected 403)")
        assert not failures, "Mutating routes did not reject missing CSRF with 403:\n" + "\n".join(failures)
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
