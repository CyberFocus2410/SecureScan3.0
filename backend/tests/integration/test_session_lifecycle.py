"""Comprehensive tests for Phase 02.3 session lifecycle, CSRF, rotation, and revocation."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import os
from pathlib import Path
import threading
from urllib.parse import parse_qs, urlparse

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from app.auth.oidc_service import complete_oidc_callback, initiate_oidc_login
from app.auth.oidc_verifier import JwksCache
from app.auth.session_deps import session_cookie_name, set_session_cookie
from app.auth.session_service import (
    SessionSecurityError,
    issue_authenticated_session,
    renew_and_rotate_session,
    revoke_all_user_sessions,
    revoke_session,
    validate_authenticated_session,
)
from app.core.assessment_execution import execution_capabilities
from app.core.config import Settings, settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
import app.models  # noqa: F401
from app.models.platform import AuthenticatedSessionModel, SessionAuditEventModel
from app.services.platform_foundation import create_user, link_external_identity
from tests.integration.test_oidc_authentication import (
    _LocalOidcProviderFixture,
    _make_config,
    _mock_public_oidc_dns,  # noqa: F401
)


def _sqlite_db(tmp_path):
    url = "sqlite:///" + (tmp_path / "sessions.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, Session


def test_oidc_login_issues_opaque_session_and_failed_login_issues_none(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    provider = _LocalOidcProviderFixture()
    cfg = _make_config(auto_provision_users=False)
    cache = JwksCache()
    transport = provider.transport()

    try:
        db = Session()
        user = create_user(db, display_name="Session User")
        link_external_identity(db, user_id=user.id, provider_name="keycloak-test", issuer=cfg.issuer, subject="sub-sess-1")
        db.commit()

        # Failed login creates no session
        init_fail = initiate_oidc_login(db, config=cfg, transport=transport)
        qs_fail = parse_qs(urlparse(init_fail.authorization_url).query)
        provider.next_id_token = provider.sign_id_token(sub="sub-unknown", nonce=qs_fail["nonce"][0])
        with pytest.raises(Exception):
            complete_oidc_callback(
                db, config=cfg, code="c", state=qs_fail["state"][0],
                client_binding_token=init_fail.client_binding_token, jwks_cache=cache, transport=transport,
            )
        assert db.query(AuthenticatedSessionModel).count() == 0

        # Valid login issues real session with hashed credential only
        init_ok = initiate_oidc_login(db, config=cfg, transport=transport)
        qs_ok = parse_qs(urlparse(init_ok.authorization_url).query)
        provider.next_id_token = provider.sign_id_token(sub="sub-sess-1", nonce=qs_ok["nonce"][0])
        res = complete_oidc_callback(
            db, config=cfg, code="c-ok", state=qs_ok["state"][0],
            client_binding_token=init_ok.client_binding_token, jwks_cache=cache, transport=transport,
        )
        assert res.session_issued is True
        assert res.session_status == "ACTIVE"
        assert len(res.raw_credential) >= 40
        row = db.query(AuthenticatedSessionModel).filter_by(id=res.session_id).one()
        assert row.credential_hash != res.raw_credential
        assert row.csrf_token_hash != res.csrf_token
        assert db.query(SessionAuditEventModel).filter_by(session_id=res.session_id, event_type="ISSUED").count() == 1
        db.close()
    finally:
        engine.dispose()


def test_cookie_attributes_in_production_vs_test():
    from fastapi import Response
    prod_cfg = Settings(ENVIRONMENT="production")
    assert session_cookie_name(prod_cfg) == "__Host-securescan_session"
    resp = Response()
    set_session_cookie(resp, "opaque-cred-value", cfg=prod_cfg)
    set_cookie = resp.headers["set-cookie"].lower()
    assert "__host-securescan_session=" in set_cookie
    assert "httponly" in set_cookie
    assert "secure" in set_cookie
    assert "samesite=lax" in set_cookie
    assert "path=/" in set_cookie
    assert "domain=" not in set_cookie


@pytest.mark.parametrize("bad_cred", [None, "", "short", "unknown-" + ("x" * 40)])
def test_unknown_and_malformed_credentials_rejected(tmp_path, bad_cred):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        with pytest.raises(SessionSecurityError):
            validate_authenticated_session(db, raw_credential=bad_cred)
        db.close()
    finally:
        engine.dispose()


def test_idle_and_absolute_expiration_and_rotation_bounds(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        user = create_user(db, display_name="Exp User")
        db.commit()
        cfg = Settings(SESSION_IDLE_TTL_SECONDS=120, SESSION_ABSOLUTE_TTL_SECONDS=300)
        t0 = datetime(2026, 12, 6, 12, 0, 0)
        issued = issue_authenticated_session(
            db, user=user, issuer="https://idp.example.com", subject="s1", provider_name="oidc", cfg=cfg, now=t0
        )

        # Renewal at t0 + 100s rotates credential and never extends absolute_expires_at
        t1 = t0 + timedelta(seconds=100)
        rotated = renew_and_rotate_session(db, raw_credential=issued.raw_credential, cfg=cfg, now=t1)
        assert rotated.raw_credential != issued.raw_credential
        assert rotated.session.rotation_count == 1
        assert rotated.session.absolute_expires_at == t0 + timedelta(seconds=300)

        # Old credential is invalidated immediately
        with pytest.raises(SessionSecurityError):
            validate_authenticated_session(db, raw_credential=issued.raw_credential, cfg=cfg, now=t1)

        # Idle expiration at t1 + 125s
        with pytest.raises(SessionSecurityError, match="expired"):
            validate_authenticated_session(db, raw_credential=rotated.raw_credential, cfg=cfg, now=t1 + timedelta(seconds=125))

        # Absolute expiration at t0 + 301s even after periodic activity
        issued2 = issue_authenticated_session(
            db, user=user, issuer="https://idp.example.com", subject="s1", provider_name="oidc", cfg=cfg, now=t0
        )
        validate_authenticated_session(db, raw_credential=issued2.raw_credential, cfg=cfg, now=t0 + timedelta(seconds=100))
        validate_authenticated_session(db, raw_credential=issued2.raw_credential, cfg=cfg, now=t0 + timedelta(seconds=200))
        validate_authenticated_session(db, raw_credential=issued2.raw_credential, cfg=cfg, now=t0 + timedelta(seconds=250))
        with pytest.raises(SessionSecurityError, match="expired"):
            validate_authenticated_session(db, raw_credential=issued2.raw_credential, cfg=cfg, now=t0 + timedelta(seconds=301))
        db.close()
    finally:
        engine.dispose()


def test_concurrent_rotation_and_revocation_cannot_resurrect(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    try:
        db = Session()
        user = create_user(db, display_name="Conc User")
        db.commit()
        issued = issue_authenticated_session(
            db, user=user, issuer="https://idp.example.com", subject="s-conc", provider_name="oidc"
        )

        # Concurrent renewal: exactly 1 succeeds, 1 fails
        barrier = threading.Barrier(2)
        def _renew():
            local_db = Session()
            try:
                barrier.wait()
                renew_and_rotate_session(local_db, raw_credential=issued.raw_credential)
                return "OK"
            except SessionSecurityError:
                return "REJECTED"
            finally:
                local_db.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: _renew(), range(2)))
        assert sorted(outcomes) == ["OK", "REJECTED"]

        # Revoked session cannot be resurrected by renewal
        issued2 = issue_authenticated_session(
            db, user=user, issuer="https://idp.example.com", subject="s-conc", provider_name="oidc"
        )
        assert revoke_session(db, session_id=issued2.session.id, actor_user_id=user.id, reason="logout") is True
        with pytest.raises(SessionSecurityError):
            renew_and_rotate_session(db, raw_credential=issued2.raw_credential)
        db.close()
    finally:
        engine.dispose()


def test_api_session_endpoints_csrf_origin_isolation_and_fail_closed(tmp_path, monkeypatch):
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
        user_a = create_user(db, display_name="User A")
        user_b = create_user(db, display_name="User B")
        db.commit()
        user_a_id = user_a.id
        user_b_id = user_b.id
        sess_a = issue_authenticated_session(db, user=user_a, issuer="https://idp.example.com", subject="a", provider_name="oidc")
        sess_a2 = issue_authenticated_session(db, user=user_a, issuer="https://idp.example.com", subject="a", provider_name="oidc")
        sess_b = issue_authenticated_session(db, user=user_b, issuer="https://idp.example.com", subject="b", provider_name="oidc")
        db.close()

        client = TestClient(fastapi_app)
        cookie_name = session_cookie_name(app_settings)

        # /me & /session succeed with cookie, fail without
        assert client.get("/api/v1/auth/me").status_code == 401
        me = client.get("/api/v1/auth/me", headers={"Cookie": f"{cookie_name}={sess_a.raw_credential}"})
        assert me.status_code == 200
        assert me.json()["user_id"] == user_a_id
        assert me.headers.get("cache-control") == "no-store"

        # Untrusted Origin or forwarded host bypass rejected
        assert client.post(
            "/api/v1/auth/session/renew",
            headers={"Cookie": f"{cookie_name}={sess_a.raw_credential}", "Origin": "https://evil.example.com", "X-Forwarded-Host": "localhost:3000", "X-CSRF-Token": sess_a.csrf_token},
        ).status_code == 403

        # Missing or wrong CSRF rejected
        assert client.post(
            "/api/v1/auth/session/renew",
            headers={"Cookie": f"{cookie_name}={sess_a.raw_credential}", "Origin": "http://localhost:3000"},
        ).status_code == 403

        # Valid CSRF + Origin rotates credential and invalidates old credential
        renew_resp = client.post(
            "/api/v1/auth/session/renew",
            headers={"Cookie": f"{cookie_name}={sess_a.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": sess_a.csrf_token},
        )
        assert renew_resp.status_code == 200
        new_csrf = renew_resp.json()["csrf_token"]
        new_cookie = renew_resp.cookies.get(cookie_name)
        assert new_cookie and new_cookie != sess_a.raw_credential
        assert sess_a.raw_credential not in renew_resp.text
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{cookie_name}={sess_a.raw_credential}"}).status_code == 401

        # Cross-user revocation rejected (404)
        assert client.post(
            f"/api/v1/auth/sessions/{sess_b.session.id}/revoke",
            headers={"Cookie": f"{cookie_name}={new_cookie}", "Origin": "http://localhost:3000", "X-CSRF-Token": new_csrf},
        ).status_code == 404

        # User-wide revocation revokes sess_a + sess_a2, leaves sess_b active
        rev_all = client.post(
            "/api/v1/auth/sessions/revoke-all",
            headers={"Cookie": f"{cookie_name}={new_cookie}", "Origin": "http://localhost:3000", "X-CSRF-Token": new_csrf},
        )
        assert rev_all.status_code == 200
        assert rev_all.json()["revoked_count"] == 2
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{cookie_name}={new_cookie}"}).status_code == 401
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{cookie_name}={sess_a2.raw_credential}"}).status_code == 401
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{cookie_name}={sess_b.raw_credential}"}).status_code == 200

        # Disabled user rejected even with active session
        db2 = Session()
        u_b = db2.get(type(user_b), user_b_id)
        u_b.status = "DISABLED"
        db2.commit()
        db2.close()
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{cookie_name}={sess_b.raw_credential}"}).status_code == 403

        # Unavailable assessment capabilities remain denied
        assert execution_capabilities() == {
            "static": "UNAVAILABLE",
            "dynamic": "UNAVAILABLE",
            "runtime_database": "UNAVAILABLE",
        }

        # Database failure fails closed
        def _broken_db():
            class _Broken:
                def query(self, *a, **kw):
                    raise OperationalError("db down", {}, Exception("down"))
                def rollback(self):
                    pass
            yield _Broken()

        fastapi_app.dependency_overrides[get_db] = _broken_db
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{cookie_name}={sess_b.raw_credential}"}).status_code == 401
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_migration_011_to_012_sqlite_and_postgres(tmp_path):
    backend = Path(__file__).resolve().parents[2]
    urls = ["sqlite:///" + (tmp_path / "phase02_3_mig.db").as_posix()]
    if pg_url := os.environ.get("SECURESCAN_PHASE023_DISPOSABLE_POSTGRES"):
        urls.append(pg_url)

    for url in urls:
        config = Config(str(backend / "alembic.ini"))
        config.set_main_option("script_location", str(backend / "migrations"))
        config.set_main_option("sqlalchemy.url", url)
        engine = create_engine(url)
        try:
            command.upgrade(config, "011_oidc_auth_transactions")
            command.upgrade(config, "012_authenticated_sessions")
            inspector = inspect(engine)
            assert set(inspector.get_table_names()) - {"alembic_version"} == set(Base.metadata.tables) - {
                "authorization_audit_events",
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

            # Safe downgrade when empty
            command.downgrade(config, "011_oidc_auth_transactions")
            assert "authenticated_sessions" not in inspect(engine).get_table_names()

            # Re-upgrade and populate -> unsafe downgrade rejected atomically
            command.upgrade(config, "012_authenticated_sessions")
            with engine.begin() as conn:
                conn.execute(text(
                    "INSERT INTO users (id, status, email_verified, created_at, updated_at) "
                    "VALUES ('u-mig', 'ACTIVE', false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                ))
                conn.execute(text(
                    "INSERT INTO authenticated_sessions "
                    "(id, user_id, credential_hash, csrf_token_hash, status, auth_provider, issuer, subject, "
                    "rotation_count, created_at, last_activity_at, idle_expires_at, absolute_expires_at) "
                    "VALUES ('s-mig', 'u-mig', 'chash', 'thash', 'ACTIVE', 'oidc', 'https://idp', 'sub', "
                    "0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                ))
            with pytest.raises(RuntimeError, match="Downgrade would discard populated session security records"):
                command.downgrade(config, "011_oidc_auth_transactions")
            with engine.connect() as conn:
                assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "012_authenticated_sessions"
        finally:
            engine.dispose()
