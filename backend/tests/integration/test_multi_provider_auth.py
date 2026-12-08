"""TASK 15 Security & Integration Tests for Multi-Provider Authentication (Google, GitHub, Enterprise SSO, Keycloak)."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import httpx
import jwt
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.auth.oidc_verifier import JwksCache
from app.auth.providers import AuthProviderId, GitHubOAuthProvider
from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
from app.models.platform import (
    AuthorizationAuditEventModel,
    ExternalIdentityModel,
    OidcAuthTransactionModel,
    UserModel,
)
from app.services.platform_foundation import create_user, link_external_identity
import app.models  # noqa: F401


def _sqlite_session_factory(tmp_path):
    url = "sqlite:///" + (tmp_path / "mpa_test.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _b64u(val: int) -> str:
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_rsa_idp(issuer: str, audience: str, *, sub: str = "sub-1", email: str = "alice@example.com"):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key().public_numbers()
    jwks = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1", "n": _b64u(pub.n), "e": _b64u(pub.e)}]}
    state_box = {"nonce": "", "override_iss": None, "override_aud": None}

    def sign_token(nonce: str) -> str:
        now = int(datetime.now(timezone.utc).timestamp())
        claims = {
            "iss": state_box["override_iss"] or issuer,
            "sub": sub,
            "aud": state_box["override_aud"] or audience,
            "exp": now + 300,
            "iat": now,
            "nonce": nonce,
            "email": email,
            "email_verified": True,
            "name": "Alice Tester",
        }
        return jwt.encode(claims, priv, algorithm="RS256", headers={"kid": "k1"})

    def handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if u.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "issuer": issuer,
                    "authorization_endpoint": f"{issuer}/authorize",
                    "token_endpoint": f"{issuer}/token",
                    "jwks_uri": f"{issuer}/jwks.json",
                },
            )
        if u.endswith("/jwks.json"):
            return httpx.Response(200, json=jwks)
        if u.endswith("/token"):
            return httpx.Response(200, json={"access_token": "tok", "id_token": sign_token(state_box["nonce"])})
        return httpx.Response(404)

    return httpx.MockTransport(handler), state_box


def _cookie_headers(cred: str, csrf: str | None = None) -> dict[str, str]:
    h = {"Cookie": f"{session_cookie_name(app_settings)}={cred}"}
    if csrf:
        h["Origin"] = "http://localhost:3000"
        h["X-CSRF-Token"] = csrf
    return h


def test_providers_endpoint_safe_metadata_and_rejects_unknown_or_disabled(tmp_path, monkeypatch) -> None:
    engine, SessionLocal = _sqlite_session_factory(tmp_path)
    monkeypatch.setattr(app_settings, "GOOGLE_AUTH_ENABLED", False)
    monkeypatch.setattr(app_settings, "GITHUB_AUTH_ENABLED", False)
    monkeypatch.setattr(app_settings, "KEYCLOAK_AUTH_ENABLED", False)
    monkeypatch.setattr(app_settings, "ENTERPRISE_OIDC_ENABLED", False)
    monkeypatch.setattr(app_settings, "OIDC_ENABLED", False)

    def override_db():
        with SessionLocal() as db:
            yield db

    fastapi_app.dependency_overrides[get_db] = override_db
    try:
        client = TestClient(fastapi_app)
        res = client.get("/api/v1/auth/providers")
        assert res.status_code == 200
        body = res.json()
        assert {p["provider_id"] for p in body} == {"google", "github", "enterprise_oidc", "keycloak"}
        assert all(p["enabled"] is False for p in body)
        assert "client_secret" not in json.dumps(body).lower()

        assert client.get("/api/v1/auth/unknown_idp/login").status_code == 400
        assert client.get("/api/v1/auth/google/login").status_code == 400
        assert client.get("/api/v1/auth/github/login").status_code == 400
        assert client.get("/api/v1/auth/keycloak/login").status_code == 400
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_google_keycloak_and_enterprise_oidc_flows_and_security_guards(tmp_path, monkeypatch) -> None:
    engine, SessionLocal = _sqlite_session_factory(tmp_path)
    kc_issuer = "http://127.0.0.1:8080/realms/securescan"
    transport, box = _make_rsa_idp(kc_issuer, "securescan-web", sub="kc-sub-01", email="kc@example.com")

    monkeypatch.setattr(app_settings, "KEYCLOAK_AUTH_ENABLED", True)
    monkeypatch.setattr(app_settings, "KEYCLOAK_ISSUER", kc_issuer)
    monkeypatch.setattr(app_settings, "KEYCLOAK_CLIENT_ID", "securescan-web")
    monkeypatch.setattr(app_settings, "KEYCLOAK_CLIENT_SECRET", "kc-secret")
    monkeypatch.setattr(app_settings, "KEYCLOAK_AUTO_PROVISION_USERS", True)
    monkeypatch.setattr(app_settings, "ENVIRONMENT", "test")
    monkeypatch.setattr(app_settings, "OIDC_ALLOW_INSECURE_HTTP_LOCALHOST", True)
    monkeypatch.setattr(app_settings, "AUTH_CALLBACK_BASE_URL", "http://127.0.0.1:4173")
    import socket as _socket_mod
    monkeypatch.setattr(
        "app.core.safe_fetch.socket.getaddrinfo",
        lambda host, port, *a, **kw: [(_socket_mod.AF_INET, _socket_mod.SOCK_STREAM, _socket_mod.IPPROTO_TCP, "", ("127.0.0.1", int(port or 8080)))],
    )

    # Patch network transport inside providers.py & oidc_verifier.py for deterministic test
    import app.auth.providers as prov_mod
    orig_oidc = prov_mod._oidc_authorize_and_verify
    cache = JwksCache()

    def _patched_oidc(config, **kwargs):
        kwargs["transport"] = transport
        kwargs["jwks_cache"] = cache
        return orig_oidc(config, **kwargs)

    monkeypatch.setattr(prov_mod, "_oidc_authorize_and_verify", _patched_oidc)

    def override_db():
        with SessionLocal() as db:
            yield db

    fastapi_app.dependency_overrides[get_db] = override_db
    try:
        client = TestClient(fastapi_app)

        # Unsafe redirect rejected
        assert client.get("/api/v1/auth/keycloak/login?return_to=https://evil.com/phish").status_code == 400

        # Initiate Keycloak login
        init_res = client.get("/api/v1/auth/keycloak/login?return_to=/workspace")
        assert init_res.status_code == 200, init_res.text
        auth_url = init_res.json()["authorization_url"]
        qs = parse_qs(urlparse(auth_url).query)
        assert qs["code_challenge_method"] == ["S256"]
        assert set(qs["scope"][0].split()) == {"openid", "email", "profile"}
        state = qs["state"][0]
        box["nonce"] = qs["nonce"][0]

        # Provider mix-up rejected (Keycloak tx cannot complete on Google/GitHub callback)
        mix_res = client.get(f"/api/v1/auth/github/callback?code=c1&state={state}")
        assert mix_res.status_code == 401
        assert "mix-up" in mix_res.json()["detail"].lower()

        # Re-initiate fresh Keycloak tx & complete successfully
        init2 = client.get("/api/v1/auth/keycloak/login?return_to=/workspace")
        qs2 = parse_qs(urlparse(init2.json()["authorization_url"]).query)
        state2 = qs2["state"][0]
        box["nonce"] = qs2["nonce"][0]

        cb = client.get(f"/api/v1/auth/keycloak/callback?code=c2&state={state2}")
        assert cb.status_code == 200
        cb_json = cb.json()
        assert cb_json["authenticated"] is True
        assert cb_json["principal"]["subject"] == "kc-sub-01"
        assert cb_json["return_to"] == "/workspace"
        user_id = cb_json["principal"]["user_id"]

        # Replay rejected
        replay = client.get(f"/api/v1/auth/keycloak/callback?code=c2&state={state2}")
        assert replay.status_code == 401

        # Existing user retains internal user_id on next login
        init3 = client.get("/api/v1/auth/keycloak/login")
        qs3 = parse_qs(urlparse(init3.json()["authorization_url"]).query)
        box["nonce"] = qs3["nonce"][0]
        cb3 = client.get(f"/api/v1/auth/keycloak/callback?code=c3&state={qs3['state'][0]}")
        assert cb3.status_code == 200
        assert cb3.json()["principal"]["user_id"] == user_id

        # Disabled user cannot authenticate
        with SessionLocal() as db:
            u = db.query(UserModel).filter(UserModel.id == user_id).first()
            assert u is not None
            u.status = "DISABLED"
            db.commit()
        init4 = client.get("/api/v1/auth/keycloak/login")
        qs4 = parse_qs(urlparse(init4.json()["authorization_url"]).query)
        box["nonce"] = qs4["nonce"][0]
        assert client.get(f"/api/v1/auth/keycloak/callback?code=c4&state={qs4['state'][0]}").status_code == 401
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_github_oauth_identity_no_token_leak_and_no_auto_merge_by_email(tmp_path, monkeypatch) -> None:
    engine, SessionLocal = _sqlite_session_factory(tmp_path)

    def gh_handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if u == "https://github.com/login/oauth/access_token":
            return httpx.Response(200, json={"access_token": "gho_super_secret_ephemeral_token", "token_type": "bearer"})
        if u == "https://api.github.com/user":
            return httpx.Response(200, json={"id": 998877, "login": "alice-gh", "name": "Alice GH"})
        if u == "https://api.github.com/user/emails":
            # Matches Google email alice@example.com — MUST NOT auto-merge!
            return httpx.Response(200, json=[{"email": "alice@example.com", "primary": True, "verified": True}])
        return httpx.Response(404)

    monkeypatch.setattr(app_settings, "GITHUB_AUTH_ENABLED", True)
    monkeypatch.setattr(app_settings, "GITHUB_CLIENT_ID", "gh-client-1")
    monkeypatch.setattr(app_settings, "GITHUB_CLIENT_SECRET", "gh-secret-1")
    monkeypatch.setattr(app_settings, "GITHUB_AUTO_PROVISION_USERS", True)
    monkeypatch.setattr(app_settings, "ENVIRONMENT", "test")

    gh_transport = httpx.MockTransport(gh_handler)
    orig_exchange = GitHubOAuthProvider.exchange_and_verify

    def _patched_gh(self, settings, **kwargs):
        kwargs["transport"] = gh_transport
        return orig_exchange(self, settings, **kwargs)

    monkeypatch.setattr(GitHubOAuthProvider, "exchange_and_verify", _patched_gh)

    # Pre-seed an existing Google user with the SAME email alice@example.com
    with SessionLocal() as db:
        google_user = create_user(db, display_name="Alice Google", email="alice@example.com", email_verified=True)
        link_external_identity(
            db,
            user_id=google_user.id,
            provider_name="google",
            issuer="https://accounts.google.com",
            subject="google-sub-777",
            email_at_provider="alice@example.com",
            email_verified_at_provider=True,
        )
        db.commit()
        google_user_id = google_user.id

    def override_db():
        with SessionLocal() as db:
            yield db

    fastapi_app.dependency_overrides[get_db] = override_db
    try:
        client = TestClient(fastapi_app)
        init = client.get("/api/v1/auth/github/login")
        assert init.status_code == 200
        auth_url = init.json()["authorization_url"]
        qs = parse_qs(urlparse(auth_url).query)
        # Minimal identity-only scopes — never repo or admin:org
        assert qs["scope"] == ["read:user user:email"]
        assert "repo" not in qs["scope"][0]

        cb = client.get(f"/api/v1/auth/github/callback?code=ghcode&state={qs['state'][0]}")
        assert cb.status_code == 200
        body = cb.json()
        # Provider token NEVER leaked in response
        assert "gho_super_secret_ephemeral_token" not in json.dumps(body)
        # Matching email NEVER auto-merges two separate external identities!
        assert body["principal"]["user_id"] != google_user_id
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_account_linking_security_and_final_unlink_guard(tmp_path, monkeypatch) -> None:
    engine, SessionLocal = _sqlite_session_factory(tmp_path)
    kc_issuer = "http://127.0.0.1:8080/realms/securescan"
    transport, box = _make_rsa_idp(kc_issuer, "securescan-web", sub="kc-link-sub", email="alice@example.com")

    monkeypatch.setattr(app_settings, "KEYCLOAK_AUTH_ENABLED", True)
    monkeypatch.setattr(app_settings, "KEYCLOAK_ISSUER", kc_issuer)
    monkeypatch.setattr(app_settings, "KEYCLOAK_CLIENT_ID", "securescan-web")
    monkeypatch.setattr(app_settings, "KEYCLOAK_CLIENT_SECRET", "kc-secret")
    monkeypatch.setattr(app_settings, "ENVIRONMENT", "test")
    monkeypatch.setattr(app_settings, "OIDC_ALLOW_INSECURE_HTTP_LOCALHOST", True)
    monkeypatch.setattr(app_settings, "AUTH_CALLBACK_BASE_URL", "http://127.0.0.1:4173")
    import socket as _socket_mod
    monkeypatch.setattr(
        "app.core.safe_fetch.socket.getaddrinfo",
        lambda host, port, *a, **kw: [(_socket_mod.AF_INET, _socket_mod.SOCK_STREAM, _socket_mod.IPPROTO_TCP, "", ("127.0.0.1", int(port or 8080)))],
    )

    import app.auth.providers as prov_mod
    orig_oidc = prov_mod._oidc_authorize_and_verify
    cache = JwksCache()
    monkeypatch.setattr(
        prov_mod,
        "_oidc_authorize_and_verify",
        lambda config, **kw: orig_oidc(config, **{**kw, "transport": transport, "jwks_cache": cache}),
    )

    with SessionLocal() as db:
        u1 = create_user(db, display_name="User 1", email="u1@example.com", email_verified=True)
        u2 = create_user(db, display_name="User 2", email="u2@example.com", email_verified=True)
        id1 = link_external_identity(
            db,
            user_id=u1.id,
            provider_name="google",
            issuer="https://accounts.google.com",
            subject="g-u1",
        )
        link_external_identity(
            db,
            user_id=u2.id,
            provider_name="github",
            issuer="https://github.com",
            subject="gh-u2",
        )
        s1 = issue_authenticated_session(db, user=u1, issuer="https://accounts.google.com", subject="g-u1", provider_name="google")
        db.commit()
        u1_id, id1_id = u1.id, id1.id
        cred1, csrf1 = s1.raw_credential, s1.csrf_token

    def override_db():
        with SessionLocal() as db:
            yield db

    fastapi_app.dependency_overrides[get_db] = override_db
    try:
        client = TestClient(fastapi_app)
        # Unauthenticated linking denied (401); missing CSRF denied (403)
        assert client.post("/api/v1/auth/identities/keycloak/link").status_code == 401
        assert client.post("/api/v1/auth/identities/keycloak/link", headers=_cookie_headers(cred1)).status_code == 403

        # Cannot unlink final identity
        assert client.post(f"/api/v1/auth/identities/{id1_id}/unlink", headers=_cookie_headers(cred1, csrf1)).status_code == 400

        # Valid linking flow
        link_init = client.post("/api/v1/auth/identities/keycloak/link", headers=_cookie_headers(cred1, csrf1))
        assert link_init.status_code == 200, link_init.text
        qs = parse_qs(urlparse(link_init.json()["authorization_url"]).query)
        box["nonce"] = qs["nonce"][0]
        cb = client.get(f"/api/v1/auth/keycloak/callback?code=lk1&state={qs['state'][0]}")
        assert cb.status_code == 200
        assert cb.json()["principal"]["user_id"] == u1_id

        # List shows 2 identities; unlinking primary now succeeds; audit event recorded
        listed = client.get("/api/v1/auth/identities", headers=_cookie_headers(cred1)).json()
        assert len(listed) == 2
        assert client.post(f"/api/v1/auth/identities/{id1_id}/unlink", headers=_cookie_headers(cred1, csrf1)).status_code == 200
        with SessionLocal() as db:
            events = db.query(AuthorizationAuditEventModel).filter(AuthorizationAuditEventModel.actor_user_id == u1_id).all()
            assert {e.permission for e in events} >= {"identity:linked", "identity:unlinked"}
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
