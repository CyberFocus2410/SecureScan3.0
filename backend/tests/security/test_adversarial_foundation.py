"""WO-02.7 Adversarial verification suite for Phase 02.1–02.6 platform foundation."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import socket
import threading
import time
from urllib.parse import parse_qs, urlparse
import uuid

from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient
import httpx
import jwt
import pytest
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.auth.oidc_config import (
    OidcConfigError,
    fetch_bounded_json,
    fetch_discovery_metadata,
    load_trusted_oidc_config,
    validate_oidc_endpoint_url,
)
from app.auth.oidc_service import (
    OidcAuthenticationError,
    complete_oidc_callback,
    initiate_oidc_login,
)
from app.auth.oidc_verifier import (
    JwksCache,
    OidcTokenVerificationError,
    verify_id_token,
)
from app.auth.session_deps import session_cookie_name, set_session_cookie
from app.auth.session_service import (
    SessionSecurityError,
    issue_authenticated_session,
    renew_and_rotate_session,
    revoke_session,
    validate_authenticated_session,
)
from app.authorization.engine import AuthorizationDeniedError, authorize
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.membership_service import (
    MembershipGovernanceError,
    admin_revoke_user_sessions_in_org,
    assign_organization_role,
    bootstrap_organization_with_owner,
    revoke_organization_membership,
)
from app.authorization.permissions import Permission, PrincipalType, RoleKey
from app.authorization.resource_isolation import (
    ResourceIsolationError,
    claim_legacy_audit,
    create_tenant_project,
)
from app.core.config import Settings, settings as app_settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
import app.models  # noqa: F401
from app.models.models import (
    AuditModel,
    FindingModel,
    ReportArtifactModel,
    RepositoryAccessModel,
    RepositoryModel,
    TargetModel,
)
from app.models.platform import (
    AuthenticatedSessionModel,
    AuthorizationAuditEventModel,
    OidcAuthTransactionModel,
    UserModel,
)
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_user,
    link_external_identity,
)
from tests.integration.test_oidc_authentication import (
    _LocalOidcProviderFixture,
    _generate_rsa_jwk,
    _make_config,
    _mock_public_oidc_dns,  # noqa: F401
)

pytestmark = pytest.mark.adversarial


def _sqlite_db(tmp_path: Path, name: str = "adv_foundation.db"):
    url = "sqlite:///" + (tmp_path / name).as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _principal(user_id: str, ptype: PrincipalType = PrincipalType.HUMAN_USER) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(user_id=user_id, principal_type=ptype, is_active=True)


def _cookie_headers(cookie_name: str, cred: str, csrf: str | None = None, *, origin: str = "http://localhost:3000") -> dict[str, str]:
    headers = {"Cookie": f"{cookie_name}={cred}"}
    if csrf is not None:
        headers["Origin"] = origin
        headers["X-CSRF-Token"] = csrf
    return headers


def _set_cookie_map(response) -> dict[str, str]:
    raw_headers = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else []
    parsed: dict[str, str] = {}
    for item in raw_headers:
        first = item.split(";", 1)[0]
        if "=" in first:
            k, v = first.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


# ---------------------------------------------------------------------------
# 1. OIDC Adversarial Tests
# ---------------------------------------------------------------------------


def test_adversarial_oidc_state_nonce_pkce_binding_tamper_and_replay(tmp_path: Path) -> None:
    engine, Session = _sqlite_db(tmp_path, "oidc_tamper.db")
    provider = _LocalOidcProviderFixture()
    cfg = _make_config(auto_provision_users=False)
    cache = JwksCache()
    transport = provider.transport()

    try:
        db = Session()
        user = create_user(db, display_name="OIDC Victim", email="victim@example.com", email_verified=True)
        link_external_identity(db, user_id=user.id, provider_name="keycloak-test", issuer=cfg.issuer, subject="sub-victim")
        db.commit()

        # State tamper rejected
        init_s = initiate_oidc_login(db, config=cfg, transport=transport)
        qs_s = parse_qs(urlparse(init_s.authorization_url).query)
        provider.next_id_token = provider.sign_id_token(sub="sub-victim", nonce=qs_s["nonce"][0])
        with pytest.raises(OidcAuthenticationError):
            complete_oidc_callback(
                db,
                config=cfg,
                code="code-1",
                state=qs_s["state"][0] + "tampered",
                client_binding_token=init_s.client_binding_token,
                jwks_cache=cache,
                transport=transport,
            )

        # Binding cookie tamper consumes/invalidates transaction and prevents subsequent replay
        with pytest.raises(OidcAuthenticationError, match="binding"):
            complete_oidc_callback(
                db,
                config=cfg,
                code="code-1",
                state=qs_s["state"][0],
                client_binding_token="attacker-forged-binding-cookie",
                jwks_cache=cache,
                transport=transport,
            )
        with pytest.raises(OidcAuthenticationError, match="already consumed"):
            complete_oidc_callback(
                db,
                config=cfg,
                code="code-1",
                state=qs_s["state"][0],
                client_binding_token=init_s.client_binding_token,
                jwks_cache=cache,
                transport=transport,
            )

        # Nonce tamper (ID token nonce != transaction nonce)
        init_n = initiate_oidc_login(db, config=cfg, transport=transport)
        qs_n = parse_qs(urlparse(init_n.authorization_url).query)
        provider.next_id_token = provider.sign_id_token(sub="sub-victim", nonce=qs_n["nonce"][0] + "-tampered")
        with pytest.raises(OidcAuthenticationError, match="nonce"):
            complete_oidc_callback(
                db,
                config=cfg,
                code="code-2",
                state=qs_n["state"][0],
                client_binding_token=init_n.client_binding_token,
                jwks_cache=cache,
                transport=transport,
            )

        # PKCE verifier mismatch rejected at token endpoint
        init_p = initiate_oidc_login(db, config=cfg, transport=transport)
        qs_p = parse_qs(urlparse(init_p.authorization_url).query)
        provider.expected_challenge = qs_p["code_challenge"][0]
        db.query(OidcAuthTransactionModel).filter_by(
            state_hash=hashlib.sha256(qs_p["state"][0].encode()).hexdigest()
        ).update({"pkce_verifier": "tampered-verifier"})
        db.commit()
        provider.next_id_token = provider.sign_id_token(sub="sub-victim", nonce=qs_p["nonce"][0])
        with pytest.raises(OidcAuthenticationError, match="token exchange"):
            complete_oidc_callback(
                db,
                config=cfg,
                code="code-3",
                state=qs_p["state"][0],
                client_binding_token=init_p.client_binding_token,
                jwks_cache=cache,
                transport=transport,
            )
        provider.expected_challenge = None

        # Valid authorization code cannot be replayed once consumed
        init_ok = initiate_oidc_login(db, config=cfg, transport=transport)
        qs_ok = parse_qs(urlparse(init_ok.authorization_url).query)
        provider.next_id_token = provider.sign_id_token(sub="sub-victim", nonce=qs_ok["nonce"][0])
        res = complete_oidc_callback(
            db,
            config=cfg,
            code="code-replay",
            state=qs_ok["state"][0],
            client_binding_token=init_ok.client_binding_token,
            jwks_cache=cache,
            transport=transport,
        )
        assert res.session_issued is True
        with pytest.raises(OidcAuthenticationError, match="already consumed"):
            complete_oidc_callback(
                db,
                config=cfg,
                code="code-replay",
                state=qs_ok["state"][0],
                client_binding_token=init_ok.client_binding_token,
                jwks_cache=cache,
                transport=transport,
            )
        db.close()
    finally:
        engine.dispose()


def test_adversarial_oidc_alg_none_and_algorithm_confusion() -> None:
    provider = _LocalOidcProviderFixture()
    cfg = _make_config()
    cache = JwksCache()
    transport = provider.transport()
    jwks_uri = f"{provider.issuer}/protocol/openid-connect/certs"
    now = int(time.time())
    base_claims = {
        "iss": provider.issuer,
        "sub": "oidc-user-1",
        "aud": "securescan-web",
        "exp": now + 300,
        "iat": now,
        "nonce": "n-conf",
    }

    # 1. alg=none variants rejected (forge raw JWT header directly so case variants are exercised)
    import base64
    p_b64 = base64.urlsafe_b64encode(json.dumps(base_claims).encode("utf-8")).rstrip(b"=").decode("ascii")
    for alg_val in ("none", "NONE", "None"):
        h_b64 = base64.urlsafe_b64encode(
            json.dumps({"alg": alg_val, "typ": "JWT", "kid": "kid-1"}).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        tok = f"{h_b64}.{p_b64}."
        with pytest.raises(OidcTokenVerificationError, match="algorithm"):
            verify_id_token(tok, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-conf", jwks_cache=cache, transport=transport)

    # 2. Config rejects HS256 / none
    for unsafe_alg in ("HS256", "HS512", "none"):
        with pytest.raises(OidcConfigError, match="algorithm"):
            load_trusted_oidc_config(Settings(
                ENVIRONMENT="test",
                OIDC_ENABLED=True,
                OIDC_ISSUER=provider.issuer,
                OIDC_CLIENT_ID="securescan-web",
                OIDC_REDIRECT_URI="https://app.example.com/cb",
                OIDC_ALLOWED_ALGORITHMS=[unsafe_alg],
            ))

    # 3. Algorithm confusion: HS256 JWT signed with RSA public key PEM or raw JWK JSON
    pub_pem = provider.priv_1.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_jwk_bytes = json.dumps(provider.pub_1).encode("utf-8")
    for secret_material in (pub_pem, pub_jwk_bytes):
        # PyJWT >=2.10 may refuse asymmetric PEM in HS256 encode unless forged manually; craft raw HS256 token if needed
        try:
            confused_tok = jwt.encode(base_claims, secret_material, algorithm="HS256", headers={"kid": "kid-1"})
        except Exception:
            import base64
            import hmac as _hmac
            h_b64 = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "kid-1"}).encode()).rstrip(b"=")
            p_b64 = base64.urlsafe_b64encode(json.dumps(base_claims).encode()).rstrip(b"=")
            signing_input = h_b64 + b"." + p_b64
            sig_b64 = base64.urlsafe_b64encode(_hmac.new(secret_material, signing_input, hashlib.sha256).digest()).rstrip(b"=")
            confused_tok = (signing_input + b"." + sig_b64).decode("ascii")
        with pytest.raises(OidcTokenVerificationError):
            verify_id_token(confused_tok, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-conf", jwks_cache=cache, transport=transport)


def test_adversarial_oidc_jwks_poisoning_issuer_and_audience_mismatch() -> None:
    provider = _LocalOidcProviderFixture()
    cfg = _make_config(unknown_kid_min_refresh_interval_seconds=60)
    jwks_uri = f"{provider.issuer}/protocol/openid-connect/certs"

    # Wrong kid rejected
    cache = JwksCache()
    bad_kid_tok = provider.sign_id_token(nonce="n-1", headers={"kid": "attacker-kid"})
    with pytest.raises(OidcTokenVerificationError):
        verify_id_token(bad_kid_tok, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-1", jwks_cache=cache, transport=provider.transport())

    # Poisoned JWKS: corrupt key material / empty keys / symmetric oct key
    for poisoned_keys in (
        [],
        [{"kty": "RSA", "kid": "kid-1", "n": "", "e": ""}],
        [{"kty": "oct", "kid": "kid-1", "k": "c2VjcmV0"}],
    ):
        poison_cache = JwksCache()
        poison_transport = httpx.MockTransport(
            lambda req, _keys=poisoned_keys: httpx.Response(200, json={"keys": _keys})
        )
        tok = provider.sign_id_token(nonce="n-1")
        with pytest.raises(OidcTokenVerificationError):
            verify_id_token(tok, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-1", jwks_cache=poison_cache, transport=poison_transport)

    # Attacker signs with different RSA key claiming trusted kid-1
    attacker_priv, _ = _generate_rsa_jwk("kid-1")
    forged_sig = provider.sign_id_token(nonce="n-1", private_key=attacker_priv)
    with pytest.raises(OidcTokenVerificationError):
        verify_id_token(forged_sig, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-1", jwks_cache=JwksCache(), transport=provider.transport())

    # Issuer mismatch in token and in discovery metadata
    with pytest.raises(OidcTokenVerificationError):
        verify_id_token(provider.sign_id_token(nonce="n-1", iss="https://evil-idp.example.com"), config=cfg, jwks_uri=jwks_uri, expected_nonce="n-1", jwks_cache=JwksCache(), transport=provider.transport())

    bad_disc_transport = httpx.MockTransport(
        lambda req: httpx.Response(200, json={
            "issuer": "https://evil-idp.example.com",
            "authorization_endpoint": "https://idp.example.com/auth",
            "token_endpoint": "https://idp.example.com/token",
            "jwks_uri": "https://idp.example.com/certs",
        })
    )
    with pytest.raises(OidcConfigError, match="issuer"):
        fetch_discovery_metadata(cfg, transport=bad_disc_transport)

    # Audience mismatch (wrong single aud, list aud without client_id, multi-aud without matching azp)
    for bad_tok in (
        provider.sign_id_token(nonce="n-1", aud="wrong-client"),
        provider.sign_id_token(nonce="n-1", aud=["other-1", "other-2"]),
        provider.sign_id_token(nonce="n-1", aud=["securescan-web", "extra"], azp="other-azp"),
        provider.sign_id_token(nonce="n-1", aud=["securescan-web", "extra"]),
    ):
        with pytest.raises(OidcTokenVerificationError):
            verify_id_token(bad_tok, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-1", jwks_cache=JwksCache(), transport=provider.transport())


def test_adversarial_oidc_ssrf_discovery_and_jwks(monkeypatch) -> None:
    cfg = _make_config()

    # 1. Direct internal/metadata/RFC1918 URLs rejected
    for unsafe_url in (
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/jwks.json",
        "https://172.16.0.1/jwks.json",
        "https://192.168.1.10/jwks.json",
    ):
        with pytest.raises(OidcConfigError):
            validate_oidc_endpoint_url(unsafe_url, environment="test", allow_insecure_http_localhost=True)

    # 2. 127.0.0.1 rejected in production even with allow_insecure_http_localhost=True
    for prod_localhost in ("https://127.0.0.1/jwks.json", "http://127.0.0.1:8080/realms/prod", "http://localhost:8080/realms/prod"):
        with pytest.raises(OidcConfigError):
            validate_oidc_endpoint_url(prod_localhost, environment="production", allow_insecure_http_localhost=True)

    # 3. Discovery document pointing jwks_uri or token_endpoint to internal/metadata IPs rejected
    for evil_ep in ("https://169.254.169.254/latest", "https://10.0.0.5/certs", "https://192.168.1.1/token"):
        evil_disc_transport = httpx.MockTransport(
            lambda req, _ep=evil_ep: httpx.Response(200, json={
                "issuer": cfg.issuer,
                "authorization_endpoint": f"{cfg.issuer}/auth",
                "token_endpoint": _ep,
                "jwks_uri": _ep,
            })
        )
        with pytest.raises(OidcConfigError):
            fetch_discovery_metadata(cfg, transport=evil_disc_transport)

    # 4. Redirect to internal IP blocked on BOTH discovery and JWKS fetch
    for redir_target in ("http://169.254.169.254/latest/meta-data/", "https://127.0.0.1/jwks", "https://10.0.0.1/secret"):
        redir_transport = httpx.MockTransport(
            lambda req, _loc=redir_target: httpx.Response(302, headers={"Location": _loc})
        )
        with pytest.raises(OidcConfigError, match="Redirect blocked"):
            fetch_discovery_metadata(cfg, transport=redir_transport)
        with pytest.raises(OidcConfigError, match="Redirect blocked"):
            fetch_bounded_json(f"{cfg.issuer}/protocol/openid-connect/certs", config=cfg, transport=redir_transport)

    # 5. DNS resolution to RFC1918 / metadata IP / DNS rebinding blocked
    for ips in (["169.254.169.254"], ["10.0.0.5"], ["172.16.10.2"], ["192.168.0.10"]):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda h, p, *a, _ips=ips, **kw: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, p or 443)) for ip in _ips],
        )
        with pytest.raises(OidcConfigError, match="blocked"):
            fetch_bounded_json(f"{cfg.issuer}/protocol/openid-connect/certs", config=cfg)

    lookup_count = {"n": 0}

    def _rebind_dns(h, p, *a, **kw):
        lookup_count["n"] += 1
        ip = "93.184.216.34" if lookup_count["n"] == 1 else "169.254.169.254"
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, p or 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _rebind_dns)
    assert fetch_bounded_json(
        f"{cfg.issuer}/protocol/openid-connect/certs",
        config=cfg,
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"keys": []})),
    ) == {"keys": []}
    with pytest.raises(OidcConfigError, match="blocked"):
        fetch_bounded_json(
            f"{cfg.issuer}/protocol/openid-connect/certs",
            config=cfg,
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"keys": []})),
        )


# ---------------------------------------------------------------------------
# 2. Session Lifecycle Adversarial Tests
# ---------------------------------------------------------------------------


def test_adversarial_session_fixation_rejected_and_rotated(tmp_path: Path, monkeypatch) -> None:
    engine, Session = _sqlite_db(tmp_path, "sess_fixation.db")
    provider = _LocalOidcProviderFixture()
    cfg = _make_config(auto_provision_users=False)

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    monkeypatch.setattr("app.api.v1.auth.load_trusted_oidc_config", lambda *_a, **_kw: cfg)
    monkeypatch.setattr("app.auth.oidc_service.fetch_discovery_metadata", lambda *_a, **_kw: httpx.Response(200) and __import__("app.auth.oidc_config", fromlist=["OidcDiscoveryMetadata"]).OidcDiscoveryMetadata(
        issuer=cfg.issuer,
        authorization_endpoint=f"{cfg.issuer}/protocol/openid-connect/auth",
        token_endpoint=f"{cfg.issuer}/protocol/openid-connect/token",
        jwks_uri=f"{cfg.issuer}/protocol/openid-connect/certs",
    ))
    monkeypatch.setattr(
        "app.auth.oidc_service.fetch_bounded_json",
        lambda *_a, **_kw: {"token_type": "Bearer", "access_token": "tok", "id_token": provider.next_id_token},
    )
    monkeypatch.setattr(
        "app.auth.oidc_verifier.JwksCache.get_signing_key",
        lambda self, *a, **kw: jwt.PyJWK.from_dict(provider.pub_1),
    )

    try:
        db = Session()
        user = create_user(db, display_name="Fixation User", email="fix@example.com", email_verified=True)
        link_external_identity(db, user_id=user.id, provider_name="keycloak-test", issuer=cfg.issuer, subject="sub-fix")
        db.commit()
        user_id = user.id
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        attacker_fixed_cred = "attacker-fixed-session-credential-0123456789abcdef"

        # Pre-set cookie rejected before login
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{ck}={attacker_fixed_cred}"}).status_code == 401

        # Send pre-set cookie during OIDC login + callback
        login_res = client.get("/api/v1/auth/oidc/login", headers={"Cookie": f"{ck}={attacker_fixed_cred}"})
        assert login_res.status_code == 200
        login_cookies = _set_cookie_map(login_res)
        bind_tok = login_cookies["securescan_oidc_bind"]
        qs = parse_qs(urlparse(login_res.json()["authorization_url"]).query)

        provider.next_id_token = provider.sign_id_token(sub="sub-fix", nonce=qs["nonce"][0])
        cb_res = client.get(
            f"/api/v1/auth/oidc/callback?code=auth-code-fix&state={qs['state'][0]}",
            headers={"Cookie": f"{ck}={attacker_fixed_cred}; securescan_oidc_bind={bind_tok}"},
        )
        assert cb_res.status_code == 200
        issued_cookies = _set_cookie_map(cb_res)
        fresh_cred = issued_cookies.get(ck)
        assert fresh_cred and fresh_cred != attacker_fixed_cred

        # Attacker's pre-set fixed cookie remains rejected; only newly issued credential succeeds
        assert client.get("/api/v1/auth/me", headers={"Cookie": f"{ck}={attacker_fixed_cred}"}).status_code == 401
        me = client.get("/api/v1/auth/me", headers={"Cookie": f"{ck}={fresh_cred}"})
        assert me.status_code == 200
        assert me.json()["user_id"] == user_id
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_adversarial_session_concurrent_renew_logout_race(tmp_path: Path) -> None:
    engine, Session = _sqlite_db(tmp_path, "sess_race.db")
    try:
        db = Session()
        user = create_user(db, display_name="Race User")
        db.commit()
        issued = issue_authenticated_session(db, user=user, issuer="https://idp.example.com", subject="s-race", provider_name="oidc")
        user_id = user.id
        sess_id = issued.session.id
        raw_cred = issued.raw_credential
        db.close()

        barrier = threading.Barrier(2)
        rotated_cred_holder: list[str] = []

        def _do_renew():
            ldb = Session()
            try:
                barrier.wait()
                res = renew_and_rotate_session(ldb, raw_credential=raw_cred)
                rotated_cred_holder.append(res.raw_credential)
                return "RENEWED"
            except SessionSecurityError:
                return "RENEW_REJECTED"
            finally:
                ldb.close()

        def _do_logout():
            ldb = Session()
            try:
                barrier.wait()
                ok = revoke_session(ldb, session_id=sess_id, actor_user_id=user_id, reason="user_logout", event_type="LOGOUT")
                return "LOGGED_OUT" if ok else "LOGOUT_NOOP"
            except SessionSecurityError:
                return "LOGOUT_ERR"
            finally:
                ldb.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_renew = pool.submit(_do_renew)
            f_logout = pool.submit(_do_logout)
            renew_outcome = f_renew.result()
            logout_outcome = f_logout.result()

        # Regardless of thread interleaving, if logout won or ran after renew, old cred is dead and a revoked session cannot stay active
        db = Session()
        row = db.get(AuthenticatedSessionModel, sess_id)
        with pytest.raises(SessionSecurityError):
            validate_authenticated_session(db, raw_credential=raw_cred)
        if logout_outcome == "LOGGED_OUT":
            assert row.status == "REVOKED"
            for cred in [raw_cred, *rotated_cred_holder]:
                with pytest.raises(SessionSecurityError):
                    validate_authenticated_session(db, raw_credential=cred)
        else:
            # Renew committed first and already invalidated raw_cred while logout saw ACTIVE=0? Actually logout filters by id+status='ACTIVE', so it succeeded unless SQLite busy or renew committed in between.
            assert renew_outcome == "RENEWED"
        db.close()
    finally:
        engine.dispose()


def test_adversarial_session_csrf_and_origin_bypass(tmp_path: Path) -> None:
    engine, Session = _sqlite_db(tmp_path, "sess_csrf.db")

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        user = create_user(db, display_name="CSRF User")
        sess = issue_authenticated_session(db, user=user, issuer="https://idp.example.com", subject="s-csrf", provider_name="oidc")
        db.commit()
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)

        attack_headers_list = [
            # Missing X-CSRF-Token
            {"Cookie": f"{ck}={sess.raw_credential}", "Origin": "http://localhost:3000"},
            # Wrong X-CSRF-Token
            {"Cookie": f"{ck}={sess.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": "wrong-token"},
            # Empty X-CSRF-Token
            {"Cookie": f"{ck}={sess.raw_credential}", "Origin": "http://localhost:3000", "X-CSRF-Token": "   "},
            # Missing both Origin and Referer
            {"Cookie": f"{ck}={sess.raw_credential}", "X-CSRF-Token": sess.csrf_token},
            # Untrusted Origin
            {"Cookie": f"{ck}={sess.raw_credential}", "Origin": "https://evil.example.com", "X-CSRF-Token": sess.csrf_token},
            # Untrusted Referer without Origin
            {"Cookie": f"{ck}={sess.raw_credential}", "Referer": "https://evil.example.com/attack.html", "X-CSRF-Token": sess.csrf_token},
            # X-Forwarded-Host spoofing with untrusted Origin
            {"Cookie": f"{ck}={sess.raw_credential}", "Origin": "https://evil.example.com", "X-Forwarded-Host": "localhost:3000", "X-CSRF-Token": sess.csrf_token},
        ]

        for hdrs in attack_headers_list:
            assert client.post("/api/v1/auth/session/renew", headers=hdrs).status_code == 403
            assert client.post("/api/v1/auth/logout", headers=hdrs).status_code == 403
            assert client.post("/api/v1/organizations", json={"name": "EvilOrg", "slug": "evil-org"}, headers=hdrs).status_code == 403
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_adversarial_session_cookie_flags_in_production() -> None:
    from fastapi import Response

    prod_cfg = Settings(ENVIRONMENT="production")
    assert session_cookie_name(prod_cfg) == "__Host-securescan_session"
    resp = Response()
    set_session_cookie(resp, "opaque-prod-session-value-0123456789abcdef", cfg=prod_cfg)
    raw = resp.headers["set-cookie"].lower()
    assert "__host-securescan_session=" in raw
    assert "httponly" in raw
    assert "secure" in raw
    assert "samesite=lax" in raw
    assert "path=/" in raw
    assert "domain=" not in raw


def test_adversarial_session_idle_absolute_expiry_and_revoke_all(tmp_path: Path) -> None:
    engine, Session = _sqlite_db(tmp_path, "sess_expiry.db")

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

        # Idle expiry enforced both in service and API
        cfg = Settings(SESSION_IDLE_TTL_SECONDS=60, SESSION_ABSOLUTE_TTL_SECONDS=120)
        t_past_idle = datetime.utcnow() - timedelta(seconds=120)
        s_idle = issue_authenticated_session(db, user=user_a, issuer="https://idp", subject="a", provider_name="oidc", cfg=cfg, now=t_past_idle)
        with pytest.raises(SessionSecurityError, match="expired"):
            validate_authenticated_session(db, raw_credential=s_idle.raw_credential, cfg=cfg)

        # Absolute expiry enforced even if idle_expires_at were pushed forward
        s_abs = issue_authenticated_session(db, user=user_a, issuer="https://idp", subject="a", provider_name="oidc")
        db.query(AuthenticatedSessionModel).filter_by(id=s_abs.session.id).update({
            "idle_expires_at": datetime.utcnow() + timedelta(minutes=30),
            "absolute_expires_at": datetime.utcnow() - timedelta(seconds=5),
        })
        db.commit()

        # Active sessions for revoke-all test
        s_a1 = issue_authenticated_session(db, user=user_a, issuer="https://idp", subject="a", provider_name="oidc")
        s_a2 = issue_authenticated_session(db, user=user_a, issuer="https://idp", subject="a", provider_name="oidc")
        s_b1 = issue_authenticated_session(db, user=user_b, issuer="https://idp", subject="b", provider_name="oidc")
        db.commit()
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)

        # Expired session rejected on /me and /session/renew
        assert client.get("/api/v1/auth/me", headers=_cookie_headers(ck, s_idle.raw_credential)).status_code == 401
        assert client.get("/api/v1/auth/me", headers=_cookie_headers(ck, s_abs.raw_credential)).status_code == 401
        assert client.post("/api/v1/auth/session/renew", headers=_cookie_headers(ck, s_abs.raw_credential, s_abs.csrf_token)).status_code == 401

        # revoke-all invalidates both s_a1 and s_a2 immediately, leaves s_b1 active
        rev = client.post("/api/v1/auth/sessions/revoke-all", headers=_cookie_headers(ck, s_a1.raw_credential, s_a1.csrf_token))
        assert rev.status_code == 200
        assert rev.json()["revoked_count"] == 2
        assert client.get("/api/v1/auth/me", headers=_cookie_headers(ck, s_a1.raw_credential)).status_code == 401
        assert client.get("/api/v1/auth/me", headers=_cookie_headers(ck, s_a2.raw_credential)).status_code == 401
        assert client.get("/api/v1/organizations", headers=_cookie_headers(ck, s_a2.raw_credential)).status_code == 401
        assert client.get("/api/v1/auth/me", headers=_cookie_headers(ck, s_b1.raw_credential)).status_code == 200
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


# ---------------------------------------------------------------------------
# 3. RBAC & Tenant Isolation Adversarial Tests
# ---------------------------------------------------------------------------


def test_adversarial_rbac_privilege_escalation_and_last_owner(tmp_path: Path) -> None:
    engine, Session = _sqlite_db(tmp_path, "rbac_esc.db")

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
        admin = create_user(db, display_name="Admin")
        dev = create_user(db, display_name="Developer")
        viewer = create_user(db, display_name="Viewer")
        disabled_owner = create_user(db, display_name="Disabled Owner")
        db.commit()

        org, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(owner.id), name="EscOrg", slug="esc-org")
        proj = create_tenant_project(db, actor_principal=_principal(owner.id), organization_id=org.id, name="EscProj", slug="esc-proj")
        assign_organization_role(db, actor_principal=_principal(owner.id), organization_id=org.id, target_user_id=admin.id, target_role_key="org_admin")
        assign_organization_role(db, actor_principal=_principal(owner.id), organization_id=org.id, target_user_id=dev.id, target_role_key="developer")
        assign_organization_role(db, actor_principal=_principal(owner.id), organization_id=org.id, target_user_id=viewer.id, target_role_key="viewer")
        assign_organization_role(db, actor_principal=_principal(owner.id), organization_id=org.id, target_user_id=disabled_owner.id, target_role_key="org_owner")
        db.get(UserModel, disabled_owner.id).status = "DISABLED"
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=dev.id, role_key="developer")
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=viewer.id, role_key="viewer")
        db.commit()

        s_owner = issue_authenticated_session(db, user=owner, issuer="https://idp", subject="o", provider_name="oidc")
        s_admin = issue_authenticated_session(db, user=admin, issuer="https://idp", subject="a", provider_name="oidc")
        s_dev = issue_authenticated_session(db, user=dev, issuer="https://idp", subject="d", provider_name="oidc")
        s_viewer = issue_authenticated_session(db, user=viewer, issuer="https://idp", subject="v", provider_name="oidc")
        owner_id, admin_id, dev_id, viewer_id, org_id, proj_id = owner.id, admin.id, dev.id, viewer.id, org.id, proj.id
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        h_owner = _cookie_headers(ck, s_owner.raw_credential, s_owner.csrf_token)
        h_admin = _cookie_headers(ck, s_admin.raw_credential, s_admin.csrf_token)
        h_dev = _cookie_headers(ck, s_dev.raw_credential, s_dev.csrf_token)
        h_viewer = _cookie_headers(ck, s_viewer.raw_credential, s_viewer.csrf_token)

        # Viewer & Developer cannot escalate roles or create projects or revoke sessions
        for low_hdr in (h_viewer, h_dev):
            assert client.post(f"/api/v1/organizations/{org_id}/members/{viewer_id}/role", json={"role_key": "org_owner"}, headers=low_hdr).status_code == 404
            assert client.post(f"/api/v1/organizations/{org_id}/members/{dev_id}/role", json={"role_key": "org_admin"}, headers=low_hdr).status_code == 404
            assert client.post(f"/api/v1/organizations/{org_id}/projects/{proj_id}/members/{viewer_id}/role", json={"role_key": "security_engineer"}, headers=low_hdr).status_code == 404
            assert client.post(f"/api/v1/organizations/{org_id}/projects", json={"name": "Rogue", "slug": "rogue"}, headers=low_hdr).status_code == 404
            assert client.post(f"/api/v1/organizations/{org_id}/users/{owner_id}/sessions/revoke", headers=low_hdr).status_code == 404

        # org_admin cannot grant org_owner or self-promote
        assert client.post(f"/api/v1/organizations/{org_id}/members/{dev_id}/role", json={"role_key": "org_owner"}, headers=h_admin).status_code == 403
        assert client.post(f"/api/v1/organizations/{org_id}/members/{admin_id}/role", json={"role_key": "org_owner"}, headers=h_admin).status_code == 403

        # Last usable active org_owner cannot be demoted or revoked (disabled second owner does not count)
        assert client.post(f"/api/v1/organizations/{org_id}/members/{owner_id}/role", json={"role_key": "org_admin"}, headers=h_admin).status_code == 409
        assert client.post(f"/api/v1/organizations/{org_id}/members/{owner_id}/revoke", headers=h_owner).status_code == 409
        assert client.post(f"/api/v1/organizations/{org_id}/members/{owner_id}/revoke", headers=h_admin).status_code == 409
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_adversarial_rbac_role_confusion_and_nonhuman_principals(tmp_path: Path) -> None:
    engine, Session = _sqlite_db(tmp_path, "rbac_role_conf.db")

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
        sec_eng = create_user(db, display_name="SecEng")
        target = create_user(db, display_name="Target")
        db.commit()
        org, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(owner.id), name="RoleConf", slug="role-conf")
        proj = create_tenant_project(db, actor_principal=_principal(owner.id), organization_id=org.id, name="RCProj", slug="rc-proj")
        add_organization_membership(db, organization_id=org.id, user_id=sec_eng.id, role_key="viewer")
        add_organization_membership(db, organization_id=org.id, user_id=target.id, role_key="viewer")
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=sec_eng.id, role_key="security_engineer")
        db.commit()

        s_owner = issue_authenticated_session(db, user=owner, issuer="https://idp", subject="o", provider_name="oidc")
        sec_eng_id, target_id, org_id, proj_id = sec_eng.id, target.id, org.id, proj.id

        # Non-human principals cannot hold or exercise human admin / approval / execution permissions
        svc = _principal("svc-worker-1", PrincipalType.SERVICE_PRINCIPAL)
        agent = _principal("agent-a24", PrincipalType.AGENT_PRINCIPAL)
        for p in (svc, agent):
            for forbidden in (
                Permission.ORG_ADMIN,
                Permission.MEMBERSHIP_MANAGE,
                Permission.CREDENTIAL_ADMIN,
                Permission.INTEGRATION_ADMIN,
                Permission.REMEDIATION_APPROVE,
                Permission.ASSESSMENT_EXECUTE,
            ):
                dec = authorize(db, AuthorizationRequest(
                    principal=p,
                    permission=forbidden,
                    organization_id=org_id,
                    project_id=proj_id,
                    delegated_permissions=frozenset({forbidden}),
                    delegator_user_id=sec_eng_id,
                ))
                assert dec.allowed is False

        # Agent without delegator or exceeding delegator (viewer) denied
        assert authorize(db, AuthorizationRequest(
            principal=agent,
            permission=Permission.REMEDIATION_PROPOSE,
            organization_id=org_id,
            project_id=proj_id,
            delegated_permissions=frozenset({Permission.REMEDIATION_PROPOSE}),
            delegator_user_id=None,
        )).allowed is False
        assert authorize(db, AuthorizationRequest(
            principal=agent,
            permission=Permission.REMEDIATION_PROPOSE,
            organization_id=org_id,
            project_id=proj_id,
            delegated_permissions=frozenset({Permission.REMEDIATION_PROPOSE}),
            delegator_user_id=target_id,
        )).allowed is False
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        h_owner = _cookie_headers(ck, s_owner.raw_credential, s_owner.csrf_token)

        # Unknown role keys and non-human role keys rejected on org & project role endpoints
        for bad_role in ("superadmin", "root", "agent_restricted", "service_worker"):
            r_org = client.post(f"/api/v1/organizations/{org_id}/members/{target_id}/role", json={"role_key": bad_role}, headers=h_owner)
            assert r_org.status_code == 400
            r_proj = client.post(f"/api/v1/organizations/{org_id}/projects/{proj_id}/members/{target_id}/role", json={"role_key": bad_role}, headers=h_owner)
            assert r_proj.status_code == 400
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_adversarial_mass_assignment_extra_fields_forbidden(tmp_path: Path) -> None:
    engine, Session = _sqlite_db(tmp_path, "mass_assign.db")

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        owner = create_user(db, display_name="Mass Owner")
        target_u = create_user(db, display_name="Mass Member")
        db.commit()

        org, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(owner.id), name="MassOrg", slug="mass-org")
        proj = create_tenant_project(db, actor_principal=_principal(owner.id), organization_id=org.id, name="MassProj", slug="mass-proj")
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=owner.id, role_key="security_engineer")
        add_organization_membership(db, organization_id=org.id, user_id=target_u.id, role_key="viewer")

        repo = RepositoryModel(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            project_id=proj.id,
            github_owner="ex",
            github_repo="mass",
            canonical_url="https://github.com/ex/mass",
        )
        db.add(repo)
        db.flush()
        audit = AuditModel(
            id=str(uuid.uuid4()),
            organization_id=org.id,
            project_id=proj.id,
            repository_id=repo.id,
            session_id="t",
            scopes=["SECURITY"],
            status="COMPLETED",
            current_stage="COMPLETED",
        )
        db.add(audit)
        db.flush()
        finding = FindingModel(
            id=str(uuid.uuid4()),
            audit_id=audit.id,
            fingerprint="fp-mass",
            scanner_name="bandit",
            scanner_version="1.0",
            rule_id="B101",
            category="SAST",
            severity="HIGH",
            confidence="HIGH",
            title="Mass Finding",
            description="desc",
            file_path="a.py",
            start_line=1,
            end_line=1,
        )
        db.add(finding)
        db.commit()

        sess = issue_authenticated_session(db, user=owner, issuer="https://idp", subject="mass", provider_name="oidc")
        org_id, proj_id, target_u_id = org.id, proj.id, target_u.id
        repo_id, audit_id, finding_id = repo.id, audit.id, finding.id
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        h_owner = _cookie_headers(ck, sess.raw_credential, sess.csrf_token)

        mass_assign_cases = [
            ("POST", "/api/v1/repositories", {"github_url": "https://github.com/ex/new-repo", "organization_id": org_id, "project_id": proj_id, "is_admin": True}),
            ("POST", "/api/v1/audits", {"repository_id": repo_id, "scopes": ["SECURITY"], "status": "COMPLETED"}),
            ("POST", f"/api/v1/audits/{audit_id}/reports", {"format": "json", "safe_storage_key": "/etc/passwd"}),
            ("POST", "/api/v1/organizations", {"name": "ExtraOrg", "slug": "extra-org-ma", "status": "SUSPENDED", "id": "forged-id"}),
            ("POST", f"/api/v1/organizations/{org_id}/members/{target_u_id}/role", {"role_key": "developer", "organization_id": "other-org", "status": "ACTIVE"}),
            ("POST", f"/api/v1/organizations/{org_id}/projects", {"name": "ExtraProj", "slug": "extra-proj-ma", "organization_id": "other-org"}),
            ("POST", f"/api/v1/organizations/{org_id}/projects/{proj_id}/legacy/claim", {"resource_type": "audit", "resource_id": str(uuid.uuid4()), "legacy_session_id": str(uuid.uuid4()), "organization_id": "other-org"}),
            ("POST", "/api/v1/targets", {"url": "https://example.com", "organization_id": org_id, "project_id": proj_id, "verified": True}),
            ("PATCH", f"/api/v1/findings/{finding_id}/status", {"status": "fixed", "severity": "LOW"}),
        ]

        failures: list[str] = []
        for method, path, payload in mass_assign_cases:
            res = client.request(method, path, json=payload, headers=h_owner)
            if res.status_code != 422:
                failures.append(f"{method} {path} accepted extra fields -> HTTP {res.status_code} (expected 422)")
        assert not failures, "Mass-assignment extra fields accepted without extra='forbid':\n" + "\n".join(failures)
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_adversarial_idor_across_orgs_projects_and_existence_leak(tmp_path: Path, monkeypatch) -> None:
    engine, Session = _sqlite_db(tmp_path, "idor_matrix.db")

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
        proj_a2_user = create_user(db, display_name="Proj A2 Only")
        owner_b = create_user(db, display_name="Owner B")
        db.commit()

        org_a, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(owner_a.id), name="IDOR A", slug="idor-a")
        org_b, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(owner_b.id), name="IDOR B", slug="idor-b")
        proj_a1 = create_tenant_project(db, actor_principal=_principal(owner_a.id), organization_id=org_a.id, name="PA1", slug="pa1")
        proj_a2 = create_tenant_project(db, actor_principal=_principal(owner_a.id), organization_id=org_a.id, name="PA2", slug="pa2")
        assign_organization_role(db, actor_principal=_principal(owner_a.id), organization_id=org_a.id, target_user_id=proj_a2_user.id, target_role_key="viewer")
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a2.id, user_id=proj_a2_user.id, role_key="security_engineer")
        add_project_membership(db, organization_id=org_a.id, project_id=proj_a1.id, user_id=owner_a.id, role_key="security_engineer")

        art_dir = tmp_path / "idor_reports"
        art_dir.mkdir()
        rep_file = art_dir / "rep_a1.json"
        rep_file.write_text('{"ok": true}', encoding="utf-8")
        monkeypatch.setattr("app.services.reports.REPORTS_STORAGE_DIR", str(art_dir))

        repo_a1 = RepositoryModel(id=str(uuid.uuid4()), organization_id=org_a.id, project_id=proj_a1.id, github_owner="ex", github_repo="a1", canonical_url="https://github.com/ex/a1")
        target_a1 = TargetModel(id=str(uuid.uuid4()), organization_id=org_a.id, project_id=proj_a1.id, session_id=f"tenant:{proj_a1.id}", url="https://app.example.com", target_type="WEBSITE", name="T1")
        db.add_all([repo_a1, target_a1])
        db.flush()

        audit_a1 = AuditModel(id=str(uuid.uuid4()), organization_id=org_a.id, project_id=proj_a1.id, repository_id=repo_a1.id, target_id=target_a1.id, session_id="t", scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED")
        db.add(audit_a1)
        db.flush()

        finding_a1 = FindingModel(id=str(uuid.uuid4()), audit_id=audit_a1.id, fingerprint="fp-idor", scanner_name="bandit", scanner_version="1.0", rule_id="B101", category="SAST", severity="HIGH", confidence="HIGH", title="IDOR Finding", description="d", file_path="a.py", start_line=1, end_line=1)
        rep_a1 = ReportArtifactModel(id=str(uuid.uuid4()), audit_id=audit_a1.id, format="json", status="COMPLETED", safe_storage_key=str(rep_file), expires_at=datetime.utcnow() + timedelta(days=1))
        db.add_all([finding_a1, rep_a1])
        db.commit()

        s_ob = issue_authenticated_session(db, user=owner_b, issuer="https://idp", subject="ob", provider_name="oidc")
        s_a2 = issue_authenticated_session(db, user=proj_a2_user, issuer="https://idp", subject="a2", provider_name="oidc")
        ids = {
            "org_a": org_a.id,
            "proj_a1": proj_a1.id,
            "repo_a1": repo_a1.id,
            "target_a1": target_a1.id,
            "audit_a1": audit_a1.id,
            "finding_a1": finding_a1.id,
            "rep_a1": rep_a1.id,
        }
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        h_ob = _cookie_headers(ck, s_ob.raw_credential, s_ob.csrf_token)
        h_a2 = _cookie_headers(ck, s_a2.raw_credential, s_a2.csrf_token)
        missing_uuid = str(uuid.uuid4())

        # Cross-org IDOR matrix (Owner B -> Org A / Proj A1 resources)
        cross_org_checks = [
            ("GET", f"/api/v1/organizations/{ids['org_a']}", f"/api/v1/organizations/{missing_uuid}", None),
            ("GET", f"/api/v1/organizations/{ids['org_a']}/members", f"/api/v1/organizations/{missing_uuid}/members", None),
            ("GET", f"/api/v1/organizations/{ids['org_a']}/dashboard", f"/api/v1/organizations/{missing_uuid}/dashboard", None),
            ("GET", f"/api/v1/organizations/{ids['org_a']}/audit-logs", f"/api/v1/organizations/{missing_uuid}/audit-logs", None),
            ("GET", f"/api/v1/organizations/{ids['org_a']}/projects", f"/api/v1/organizations/{missing_uuid}/projects", None),
            ("GET", f"/api/v1/organizations/{ids['org_a']}/projects/{ids['proj_a1']}", f"/api/v1/organizations/{missing_uuid}/projects/{missing_uuid}", None),
            ("GET", f"/api/v1/organizations/{ids['org_a']}/projects/{ids['proj_a1']}/members", f"/api/v1/organizations/{missing_uuid}/projects/{missing_uuid}/members", None),
            ("GET", f"/api/v1/repositories/{ids['repo_a1']}", f"/api/v1/repositories/{missing_uuid}", None),
            ("GET", f"/api/v1/targets/{ids['target_a1']}", f"/api/v1/targets/{missing_uuid}", None),
            ("GET", f"/api/v1/targets/{ids['target_a1']}/scope", f"/api/v1/targets/{missing_uuid}/scope", None),
            ("GET", f"/api/v1/targets/{ids['target_a1']}/consent", f"/api/v1/targets/{missing_uuid}/consent", None),
            ("POST", f"/api/v1/targets/{ids['target_a1']}/challenges", f"/api/v1/targets/{missing_uuid}/challenges", {"method": "DNS_TXT"}),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}", f"/api/v1/audits/{missing_uuid}", None),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}/events", f"/api/v1/audits/{missing_uuid}/events", None),
            ("POST", f"/api/v1/audits/{ids['audit_a1']}/cancel", f"/api/v1/audits/{missing_uuid}/cancel", {}),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}/risk-intelligence", f"/api/v1/audits/{missing_uuid}/risk-intelligence", None),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}/attack-surface", f"/api/v1/audits/{missing_uuid}/attack-surface", None),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}/scanner-runs", f"/api/v1/audits/{missing_uuid}/scanner-runs", None),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}/security/findings", f"/api/v1/audits/{missing_uuid}/security/findings", None),
            ("GET", f"/api/v1/findings/{ids['finding_a1']}", f"/api/v1/findings/{missing_uuid}", None),
            ("PATCH", f"/api/v1/findings/{ids['finding_a1']}/status", f"/api/v1/findings/{missing_uuid}/status", {"status": "fixed"}),
            ("POST", f"/api/v1/audits/{ids['audit_a1']}/reports", f"/api/v1/audits/{missing_uuid}/reports", {"format": "json"}),
            ("GET", f"/api/v1/reports/{ids['rep_a1']}", f"/api/v1/reports/{missing_uuid}", None),
            ("GET", f"/api/v1/reports/{ids['rep_a1']}/download", f"/api/v1/reports/{missing_uuid}/download", None),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}/sbom/cyclonedx", f"/api/v1/audits/{missing_uuid}/sbom/cyclonedx", None),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}/sbom/spdx", f"/api/v1/audits/{missing_uuid}/sbom/spdx", None),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}/sarif", f"/api/v1/audits/{missing_uuid}/sarif", None),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}/markdown", f"/api/v1/audits/{missing_uuid}/markdown", None),
            ("GET", f"/api/v1/audits/{ids['audit_a1']}/fix-pack", f"/api/v1/audits/{missing_uuid}/fix-pack", None),
        ]

        existence_leaks: list[str] = []
        for method, real_path, fake_path, body in cross_org_checks:
            r_real = client.request(method, real_path, json=body, headers=h_ob)
            r_fake = client.request(method, fake_path, json=body, headers=h_ob)
            assert r_real.status_code in (403, 404), f"IDOR succeeded on {method} {real_path}: {r_real.status_code}"
            assert r_real.status_code == r_fake.status_code, f"Status existence leak on {method} {real_path}: {r_real.status_code} vs {r_fake.status_code}"
            if r_real.json() != r_fake.json():
                existence_leaks.append(f"{method} {real_path}: cross-tenant={r_real.json()} vs nonexistent={r_fake.json()}")

        # Cross-project IDOR inside the SAME org (Proj A2 user -> Proj A1 resources)
        for path in (
            f"/api/v1/organizations/{ids['org_a']}/projects/{ids['proj_a1']}",
            f"/api/v1/repositories/{ids['repo_a1']}",
            f"/api/v1/targets/{ids['target_a1']}",
            f"/api/v1/audits/{ids['audit_a1']}",
            f"/api/v1/findings/{ids['finding_a1']}",
            f"/api/v1/reports/{ids['rep_a1']}",
            f"/api/v1/reports/{ids['rep_a1']}/download",
        ):
            assert client.get(path, headers=h_a2).status_code == 404

        assert not existence_leaks, "IDOR existence oracle via differing error responses:\n" + "\n".join(existence_leaks)
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_adversarial_concurrent_legacy_claiming_and_double_claim(tmp_path: Path) -> None:
    engine, Session = _sqlite_db(tmp_path, "claim_race.db")

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        owner1 = create_user(db, display_name="Claimer 1")
        owner2 = create_user(db, display_name="Claimer 2")
        db.commit()

        org1, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(owner1.id), name="C1", slug="c1")
        org2, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(owner2.id), name="C2", slug="c2")
        proj1 = create_tenant_project(db, actor_principal=_principal(owner1.id), organization_id=org1.id, name="P1", slug="p1")
        proj2 = create_tenant_project(db, actor_principal=_principal(owner2.id), organization_id=org2.id, name="P2", slug="p2")
        add_project_membership(db, organization_id=org1.id, project_id=proj1.id, user_id=owner1.id, role_key="org_owner")
        add_project_membership(db, organization_id=org2.id, project_id=proj2.id, user_id=owner2.id, role_key="org_owner")

        leg_sess = "88888888-8888-4888-8888-888888888888"
        repo_svc = RepositoryModel(id=str(uuid.uuid4()), github_owner="ex", github_repo="svc-claim", canonical_url="https://github.com/ex/svc-claim")
        repo_api = RepositoryModel(id=str(uuid.uuid4()), github_owner="ex", github_repo="api-claim", canonical_url="https://github.com/ex/api-claim")
        db.add_all([repo_svc, repo_api])
        db.flush()
        db.add_all([
            RepositoryAccessModel(repository_id=repo_svc.id, session_id=leg_sess),
            RepositoryAccessModel(repository_id=repo_api.id, session_id=leg_sess),
        ])
        audit_svc = AuditModel(id=str(uuid.uuid4()), repository_id=repo_svc.id, session_id=leg_sess, scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED")
        audit_api = AuditModel(id=str(uuid.uuid4()), repository_id=repo_api.id, session_id=leg_sess, scopes=["SECURITY"], status="COMPLETED", current_stage="COMPLETED")
        db.add_all([audit_svc, audit_api])
        db.commit()

        s_o1 = issue_authenticated_session(db, user=owner1, issuer="https://idp", subject="o1", provider_name="oidc")
        o1_id, o2_id = owner1.id, owner2.id
        org1_id, org2_id, p1_id, p2_id = org1.id, org2.id, proj1.id, proj2.id
        a_svc_id, a_api_id = audit_svc.id, audit_api.id
        db.close()

        # 1. Service-level concurrent claim_legacy_audit race
        barrier = threading.Barrier(2)

        def _claim_svc(actor_id: str, oid: str, pid: str):
            ldb = Session()
            try:
                barrier.wait()
                claim_legacy_audit(
                    ldb,
                    actor_principal=_principal(actor_id),
                    audit_id=a_svc_id,
                    legacy_session_id=leg_sess,
                    organization_id=oid,
                    project_id=pid,
                )
                return "CLAIMED"
            except ResourceIsolationError:
                return "REJECTED"
            finally:
                ldb.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_claim_svc, o1_id, org1_id, p1_id)
            f2 = pool.submit(_claim_svc, o2_id, org2_id, p2_id)
            assert sorted([f1.result(), f2.result()]) == ["CLAIMED", "REJECTED"]

        # 2. API-level double-claim rejected with 409 and legacy X-Session-ID locked out
        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        h_o1 = _cookie_headers(ck, s_o1.raw_credential, s_o1.csrf_token)

        first = client.post(
            f"/api/v1/organizations/{org1_id}/projects/{p1_id}/legacy/claim",
            json={"resource_type": "audit", "resource_id": a_api_id, "legacy_session_id": leg_sess},
            headers=h_o1,
        )
        assert first.status_code == 200
        second = client.post(
            f"/api/v1/organizations/{org1_id}/projects/{p1_id}/legacy/claim",
            json={"resource_type": "audit", "resource_id": a_api_id, "legacy_session_id": leg_sess},
            headers=h_o1,
        )
        assert second.status_code == 409
        assert client.get(f"/api/v1/audits/{a_api_id}", headers={"X-Session-ID": leg_sess}).status_code == 404
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


# ---------------------------------------------------------------------------
# 4. Migrations (014 upgrade, 014 -> 010 -> 014 downgrade/re-upgrade)
# ---------------------------------------------------------------------------


def test_adversarial_migrations_014_upgrade_downgrade_010_reupgrade_sqlite(tmp_path: Path) -> None:
    backend = Path(__file__).resolve().parents[2]
    config = Config(str(backend / "alembic.ini"))
    config.set_main_option("script_location", str(backend / "migrations"))
    url = "sqlite:///" + (tmp_path / "adv_mig_014.db").as_posix()
    config.set_main_option("sqlalchemy.url", url)

    engine = create_engine(url)

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    try:
        # Full upgrade to 014_resource_tenant_isolation
        command.upgrade(config, "014_resource_tenant_isolation")
        inspector = inspect(engine)
        tables_015 = {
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
        assert set(inspector.get_table_names()) - {"alembic_version"} == set(Base.metadata.tables) - tables_015
        for name, table in Base.metadata.tables.items():
            if name in tables_015:
                continue
            cols_018 = {"intent", "code_challenge_method", "linking_user_id"} if name == "oidc_auth_transactions" else set()
            assert {c["name"] for c in inspector.get_columns(name)} == set(table.columns.keys()) - cols_018

        with engine.connect() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "014_resource_tenant_isolation"
            assert conn.execute(text("PRAGMA foreign_key_check")).all() == []

        # Verify FK constraints are enforced on SQLite with PRAGMA foreign_keys=ON
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(text(
                    "INSERT INTO repositories (id, organization_id, project_id, github_owner, github_repo, canonical_url, default_branch, created_at) "
                    "VALUES ('r-bad', 'nonexistent-org', 'nonexistent-proj', 'ex', 'bad', 'https://github.com/ex/bad', 'main', CURRENT_TIMESTAMP)"
                ))

        # Downgrade 014 -> 010 cleanly
        command.downgrade(config, "010_platform_foundation")
        insp_010 = inspect(engine)
        tables_010 = set(insp_010.get_table_names())
        for removed in ("oidc_auth_transactions", "authenticated_sessions", "session_audit_events", "authorization_audit_events"):
            assert removed not in tables_010
        assert "organization_id" not in {c["name"] for c in insp_010.get_columns("repositories")}
        assert "organization_id" not in {c["name"] for c in insp_010.get_columns("targets")}
        assert "organization_id" not in {c["name"] for c in insp_010.get_columns("audits")}
        with engine.connect() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "010_platform_foundation"
            assert conn.execute(text("PRAGMA foreign_key_check")).all() == []

        # Re-upgrade 010 -> 014 cleanly
        command.upgrade(config, "014_resource_tenant_isolation")
        insp_re = inspect(engine)
        assert set(insp_re.get_table_names()) - {"alembic_version"} == set(Base.metadata.tables) - tables_015
        with engine.connect() as conn:
            assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "014_resource_tenant_isolation"
            assert conn.execute(text("PRAGMA foreign_key_check")).all() == []
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 5. Audit Log Integrity & Error Leakage
# ---------------------------------------------------------------------------


def test_adversarial_audit_log_records_allow_deny_role_change_and_revocation(tmp_path: Path) -> None:
    engine, Session = _sqlite_db(tmp_path, "audit_log.db")

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        owner = create_user(db, display_name="Audit Owner")
        viewer = create_user(db, display_name="Audit Viewer")
        db.commit()

        org, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(owner.id), name="AuditOrg", slug="audit-org")
        proj = create_tenant_project(db, actor_principal=_principal(owner.id), organization_id=org.id, name="AuditProj", slug="audit-proj")
        assign_organization_role(db, actor_principal=_principal(owner.id), organization_id=org.id, target_user_id=viewer.id, target_role_key="viewer")

        # ALLOW and DENY recorded when record_audit=True
        allow_dec = authorize(
            db,
            AuthorizationRequest(principal=_principal(owner.id), permission=Permission.ORG_READ, organization_id=org.id, resource_type="organization", resource_id=org.id),
            record_audit=True,
        )
        assert allow_dec.allowed is True
        deny_dec = authorize(
            db,
            AuthorizationRequest(principal=_principal(viewer.id), permission=Permission.ORG_ADMIN, organization_id=org.id, resource_type="organization", resource_id=org.id),
            record_audit=True,
        )
        assert deny_dec.allowed is False
        deny_svc = authorize(
            db,
            AuthorizationRequest(principal=_principal("svc-1", PrincipalType.SERVICE_PRINCIPAL), permission=Permission.ORG_ADMIN, organization_id=org.id),
            record_audit=True,
        )
        assert deny_svc.allowed is False
        db.commit()

        # REVOCATION recorded via membership revocation and session revocation
        revoke_organization_membership(db, actor_principal=_principal(owner.id), organization_id=org.id, target_user_id=viewer.id)
        issue_authenticated_session(db, user=owner, issuer="https://idp", subject="ao", provider_name="oidc")
        admin_revoke_user_sessions_in_org(db, actor_principal=_principal(owner.id), organization_id=org.id, target_user_id=owner.id)

        decisions = {
            row.decision
            for row in db.query(AuthorizationAuditEventModel).filter_by(organization_id=org.id).all()
        }
        assert {"ALLOW", "DENY", "ROLE_CHANGE", "REVOCATION"}.issubset(decisions)

        # Service principal denial must also be audited when record_audit=True
        svc_denials = db.query(AuthorizationAuditEventModel).filter_by(
            organization_id=org.id,
            principal_type=PrincipalType.SERVICE_PRINCIPAL.value,
            decision="DENY",
        ).count()
        assert svc_denials >= 1, "Non-human principal DENY with record_audit=True was not recorded in authorization_audit_events"

        s_owner = issue_authenticated_session(db, user=owner, issuer="https://idp", subject="ao2", provider_name="oidc")
        org_id = org.id
        db.close()

        client = TestClient(fastapi_app)
        ck = session_cookie_name(app_settings)
        res = client.get(f"/api/v1/organizations/{org_id}/audit-logs", headers=_cookie_headers(ck, s_owner.raw_credential))
        assert res.status_code == 200
        api_decisions = {ev["decision"] for ev in res.json()}
        assert {"ALLOW", "DENY", "ROLE_CHANGE", "REVOCATION"}.issubset(api_decisions)
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_adversarial_unhandled_exceptions_masked_no_leakage(tmp_path: Path, monkeypatch) -> None:
    engine, Session = _sqlite_db(tmp_path, "err_mask.db")

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        user = create_user(db, display_name="Err User")
        sess = issue_authenticated_session(db, user=user, issuer="https://idp", subject="err", provider_name="oidc")
        db.commit()
        db.close()

        secret_marker = "SECRET_DB_PASSWORD_XYZ_9988"
        file_path_marker = r"C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\backend\app\secret.py"

        def _boom(*_a, **_kw):
            raise RuntimeError(f"Crash at {file_path_marker} with {secret_marker}")

        monkeypatch.setattr("app.api.v1.authz.bootstrap_organization_with_owner", _boom)

        import asyncio
        async def _call():
            transport = httpx.ASGITransport(app=fastapi_app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as aclient:
                return await aclient.post(
                    "/api/v1/organizations",
                    json={"name": "Boom", "slug": "boom"},
                    headers=_cookie_headers(ck, sess.raw_credential, sess.csrf_token),
                )

        ck = session_cookie_name(app_settings)
        res = asyncio.run(_call())
        assert res.status_code == 500
        body = res.json()
        assert body == {
            "error": {
                "code": "ERR_INTERNAL_SERVER_ERROR",
                "message": "An internal server error occurred.",
                "details": None,
            }
        }
        assert secret_marker not in res.text
        assert "Traceback" not in res.text
        assert "RuntimeError" not in res.text
        assert "secret.py" not in res.text
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_adversarial_oidc_jwks_rotation_and_unknown_kid_throttling(tmp_path: Path, monkeypatch) -> None:
    """JWKS rotation (kid-1 -> kid-2) succeeds on refresh; repeated unknown-kid requests are throttled."""
    import jwt as pyjwt
    from app.auth.oidc_verifier import JwksCache, OidcTokenVerificationError, verify_id_token

    priv1, jwk1 = _generate_rsa_jwk("kid-rot-1")
    priv2, jwk2 = _generate_rsa_jwk("kid-rot-2")

    cfg = _make_config(unknown_kid_min_refresh_interval_seconds=300)
    jwks_calls = 0
    current_keys = [jwk1]

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal jwks_calls
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={
                "issuer": cfg.issuer,
                "authorization_endpoint": f"{cfg.issuer}/auth",
                "token_endpoint": f"{cfg.issuer}/token",
                "jwks_uri": f"{cfg.issuer}/jwks.json",
            })
        if request.url.path.endswith("/jwks.json"):
            jwks_calls += 1
            return httpx.Response(200, json={"keys": current_keys})
        return httpx.Response(404)

    transport = httpx.MockTransport(_handler)
    meta = fetch_discovery_metadata(cfg, transport=transport)
    cache = JwksCache()
    now = int(time.time())

    tok1 = pyjwt.encode(
        {"iss": cfg.issuer, "sub": "u1", "aud": cfg.client_id, "exp": now + 300, "iat": now, "nonce": "n1"},
        priv1, algorithm="RS256", headers={"kid": "kid-rot-1"},
    )
    claims1 = verify_id_token(tok1, config=cfg, jwks_uri=meta.jwks_uri, expected_nonce="n1", jwks_cache=cache, transport=transport)
    assert claims1.sub == "u1"
    assert jwks_calls == 1

    # Rotate to kid-rot-2; cache refreshes once because unknown-kid cooldown has elapsed
    cache._last_forced_refresh[meta.jwks_uri] = time.monotonic() - 1000.0
    current_keys = [jwk2]
    tok2 = pyjwt.encode(
        {"iss": cfg.issuer, "sub": "u1", "aud": cfg.client_id, "exp": now + 300, "iat": now, "nonce": "n2"},
        priv2, algorithm="RS256", headers={"kid": "kid-rot-2"},
    )
    claims2 = verify_id_token(tok2, config=cfg, jwks_uri=meta.jwks_uri, expected_nonce="n2", jwks_cache=cache, transport=transport)
    assert claims2.sub == "u1"
    assert jwks_calls == 2

    # Repeated unknown-kid attacks within cooldown do NOT hammer the JWKS endpoint
    tok_bad = pyjwt.encode(
        {"iss": cfg.issuer, "sub": "u1", "aud": cfg.client_id, "exp": now + 300, "iat": now, "nonce": "n3"},
        priv2, algorithm="RS256", headers={"kid": "unknown-attacker-kid"},
    )
    for _ in range(3):
        with pytest.raises(OidcTokenVerificationError):
            verify_id_token(tok_bad, config=cfg, jwks_uri=meta.jwks_uri, expected_nonce="n3", jwks_cache=cache, transport=transport)
    assert jwks_calls == 2


def test_adversarial_constant_time_token_and_csrf_verification() -> None:
    """CSRF, admin bearer, and webhook signature checks use constant-time comparison."""
    import inspect
    from app.auth import session_deps
    from app.api.v1 import admin
    from app.core import security

    assert "compare_digest" in inspect.getsource(session_deps)
    assert "compare_digest" in inspect.getsource(admin)
    assert "compare_digest" in inspect.getsource(security)


def test_adversarial_bulk_list_and_remaining_scoped_endpoints_isolated(tmp_path: Path) -> None:
    """List endpoints, DPDP/security/report/legacy-claim routes, and DpdpQuestionnaire extra=forbid."""
    from app.services.platform_foundation import create_project

    engine, Session = _sqlite_db(tmp_path, "bulk_scoped.db")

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
        owner_b = create_user(db, display_name="Owner B")
        s_a = issue_authenticated_session(db, user=owner_a, issuer="https://idp", subject="bulk-a", provider_name="oidc")
        s_b = issue_authenticated_session(db, user=owner_b, issuer="https://idp", subject="bulk-b", provider_name="oidc")
        org_a, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(owner_a.id), name="Bulk A", slug="bulk-a")
        org_b, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(owner_b.id), name="Bulk B", slug="bulk-b")
        proj_a = create_project(db, organization_id=org_a.id, name="Proj A", slug="proj-a")
        proj_b = create_project(db, organization_id=org_b.id, name="Proj B", slug="proj-b")

        repo_id = str(uuid.uuid4())
        repo_b_id = str(uuid.uuid4())
        target_id = str(uuid.uuid4())
        audit_id = str(uuid.uuid4())
        audit_b_id = str(uuid.uuid4())
        finding_id = str(uuid.uuid4())
        report_id = str(uuid.uuid4())

        db.add(RepositoryModel(
            id=repo_id, organization_id=org_a.id, project_id=proj_a.id,
            github_owner="acme", github_repo="app", canonical_url="https://github.com/acme/app",
            default_branch="main", detected_languages=[], detected_frameworks=[],
        ))
        db.add(RepositoryModel(
            id=repo_b_id, organization_id=org_b.id, project_id=proj_b.id,
            github_owner="acme", github_repo="app-b", canonical_url="https://github.com/acme/app-b",
            default_branch="main", detected_languages=[], detected_frameworks=[],
        ))
        db.add(TargetModel(
            id=target_id, organization_id=org_a.id, project_id=proj_a.id,
            session_id="legacy-s", name="T", target_type="WEBSITE", url="https://app.example.com",
        ))
        db.add(AuditModel(
            id=audit_id, organization_id=org_a.id, project_id=proj_a.id,
            repository_id=repo_id, session_id="legacy-s", scopes=["SECURITY", "DPDP"], status="COMPLETED",
        ))
        db.add(AuditModel(
            id=audit_b_id, organization_id=org_b.id, project_id=proj_b.id,
            repository_id=repo_b_id, session_id="legacy-b", scopes=["SECURITY"], status="COMPLETED",
        ))
        db.add(FindingModel(
            id=finding_id, audit_id=audit_id, fingerprint="fp-bulk", scanner_name="custom",
            scanner_version="1.0", confidence="HIGH",
            rule_id="R1", title="Test", description="Desc", category="INJECTION", severity="HIGH",
            file_path="app.py", start_line=1, end_line=1,
        ))
        db.add(ReportArtifactModel(
            id=report_id, audit_id=audit_id, format="JSON",
            safe_storage_key="../../etc/passwd",
            expires_at=datetime.utcnow() + timedelta(days=7),
        ))
        org_a_id, org_b_id = org_a.id, org_b.id
        proj_a_id, proj_b_id = proj_a.id, proj_b.id
        db.commit()
        db.close()

        import asyncio

        async def _run_checks() -> None:
            transport = httpx.ASGITransport(app=fastapi_app, raise_app_exceptions=False)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                ck = session_cookie_name(app_settings)
                h_a = _cookie_headers(ck, s_a.raw_credential, s_a.csrf_token)
                h_b = _cookie_headers(ck, s_b.raw_credential, s_b.csrf_token)

                # List endpoints never leak other tenant's resources
                assert all(o["id"] != org_a_id for o in (await client.get("/api/v1/organizations", headers=h_b)).json())
                assert all(a["id"] != audit_id for a in (await client.get("/api/v1/audits", headers=h_b)).json())
                assert all(t["id"] != target_id for t in (await client.get("/api/v1/targets", headers=h_b)).json())
                assert (await client.get(f"/api/v1/repositories?organization_id={org_a_id}&project_id={proj_a_id}", headers=h_b)).status_code == 404

                # Remaining scoped endpoints reject cross-tenant B
                for method, path, body in [
                    ("GET", f"/api/v1/audits/{audit_id}/compare?base_audit_id={audit_b_id}", None),
                    ("GET", f"/api/v1/audits/{audit_id}/security/controls", None),
                    ("GET", f"/api/v1/audits/{audit_id}/security/coverage", None),
                    ("GET", f"/api/v1/audits/{audit_id}/remediations", None),
                    ("GET", f"/api/v1/audits/{audit_id}/dpdp/controls", None),
                    ("GET", f"/api/v1/audits/{audit_id}/dpdp/data-flows", None),
                    ("GET", f"/api/v1/audits/{audit_id}/dpdp/readiness", None),
                    ("GET", f"/api/v1/audits/{audit_id}/legal-exposure", None),
                    ("POST", f"/api/v1/audits/{audit_id}/dpdp/profile", {"processes_personal_data": True}),
                    ("POST", f"/api/v1/findings/{finding_id}/explain", {}),
                    ("POST", f"/api/v1/findings/{finding_id}/create-pr", {}),
                ]:
                    r = await client.request(method, path, json=body, headers=h_b)
                    assert r.status_code in (403, 404), f"Cross-tenant {method} {path} returned {r.status_code}"

                # DpdpQuestionnaire extra="forbid"
                r_extra = await client.post(
                    f"/api/v1/audits/{audit_id}/dpdp/profile",
                    json={"processes_personal_data": True, "injected_admin": True},
                    headers=h_a,
                )
                assert r_extra.status_code == 422

                # Report path traversal blocked even for owner
                r_trav = await client.get(f"/api/v1/reports/{report_id}/download", headers=h_a)
                assert r_trav.status_code in (403, 404)

                # Legacy claim existence oracle eliminated: claimed-by-other-tenant == nonexistent UUID (both 404)
                r_claimed = await client.post(
                    f"/api/v1/organizations/{org_b_id}/projects/{proj_b_id}/legacy/claim",
                    json={"resource_type": "audit", "resource_id": audit_id, "legacy_session_id": "legacy-s"},
                    headers=h_b,
                )
                r_missing = await client.post(
                    f"/api/v1/organizations/{org_b_id}/projects/{proj_b_id}/legacy/claim",
                    json={"resource_type": "audit", "resource_id": str(uuid.uuid4()), "legacy_session_id": "legacy-s"},
                    headers=h_b,
                )
                assert r_claimed.status_code == 404
                assert r_missing.status_code == 404
                assert r_claimed.json() == r_missing.json()

        asyncio.run(_run_checks())
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_adversarial_worker_ownership_context_and_partial_migration_fk(tmp_path: Path, monkeypatch) -> None:
    """Worker refuses cross-tenant/unverified execution; migration 014 composite FKs reject mismatched org/project."""
    from sqlalchemy.exc import IntegrityError
    from app.services.platform_foundation import create_project
    from app.workers.audit_worker import execute_scan_pipeline

    engine, Session = _sqlite_db(tmp_path, "partial_fk.db")
    monkeypatch.setattr("app.workers.audit_worker.SessionLocal", Session)

    try:
        db = Session()
        u = create_user(db, display_name="FK User")
        org1, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(u.id), name="FK1", slug="fk-1")
        org2, _ = bootstrap_organization_with_owner(db, creator_principal=_principal(u.id), name="FK2", slug="fk-2")
        proj1 = create_project(db, organization_id=org1.id, name="P1", slug="p1")
        proj2 = create_project(db, organization_id=org2.id, name="P2", slug="p2")

        repo2_id = str(uuid.uuid4())
        audit1_id = str(uuid.uuid4())
        db.add(RepositoryModel(
            id=repo2_id, organization_id=org2.id, project_id=proj2.id,
            github_owner="acme", github_repo="r2", canonical_url="https://github.com/acme/r2",
            default_branch="main", detected_languages=[], detected_frameworks=[],
        ))
        db.add(AuditModel(
            id=audit1_id, organization_id=org1.id, project_id=proj1.id,
            repository_id=repo2_id, session_id="s-fk", scopes=["SECURITY"], status="QUEUED",
        ))
        db.commit()

        execute_scan_pipeline(audit1_id)
        db.expire_all()
        assert db.get(AuditModel, audit1_id).status == "FAILED"

        # Attempt to attach org1 with org2's project -> composite FK must reject
        db.add(RepositoryModel(
            id=str(uuid.uuid4()),
            organization_id=org1.id,
            project_id=proj2.id,
            github_owner="acme",
            github_repo="mismatch",
            canonical_url="https://github.com/acme/mismatch",
            default_branch="main",
            detected_languages=[],
            detected_frameworks=[],
        ))
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()
        db.close()
    finally:
        engine.dispose()
