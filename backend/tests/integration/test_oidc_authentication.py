"""Comprehensive OIDC authentication tests using real signed JWTs and DB persistence (Phase 02.2)."""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import hashlib
import json
import socket
import threading
import time
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import httpx
import jwt
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.auth.oidc_config import (
    OidcConfigError,
    OidcProviderConfig,
    fetch_bounded_json,
    load_trusted_oidc_config,
    validate_oidc_endpoint_url,
)
from app.auth.oidc_service import (
    OidcAuthenticationError,
    complete_oidc_callback,
    initiate_oidc_login,
)
from app.auth.oidc_verifier import JwksCache, OidcTokenVerificationError, verify_id_token
from app.core.config import Settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
import app.models  # noqa: F401
from app.models.platform import OidcAuthTransactionModel, OrganizationMembershipModel
from app.services.platform_foundation import create_user, link_external_identity


def _generate_rsa_jwk(kid: str):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = kid
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    return private_key, public_jwk


def _make_config(
    *,
    issuer: str = "https://idp.example.com/realms/securescan",
    auto_provision_users: bool = False,
    jwks_cache_ttl_seconds: int = 300,
    unknown_kid_min_refresh_interval_seconds: int = 30,
) -> OidcProviderConfig:
    return OidcProviderConfig(
        provider_name="keycloak-test",
        issuer=issuer,
        client_id="securescan-web",
        client_secret="test-client-secret",
        redirect_uri="https://app.example.com/api/v1/auth/oidc/callback",
        allowed_algorithms=("RS256", "ES256", "PS256"),
        http_timeout_seconds=5.0,
        max_response_bytes=262144,
        clock_skew_seconds=30,
        jwks_cache_ttl_seconds=jwks_cache_ttl_seconds,
        unknown_kid_min_refresh_interval_seconds=unknown_kid_min_refresh_interval_seconds,
        auth_transaction_ttl_seconds=300,
        auto_provision_users=auto_provision_users,
        environment="test",
        allow_insecure_http_localhost=True,
    )


class _LocalOidcProviderFixture:
    """In-memory standards-compliant OIDC provider fixture with PKCE S256 & JWKS."""

    def __init__(self, issuer: str = "https://idp.example.com/realms/securescan"):
        self.issuer = issuer
        self.priv_1, self.pub_1 = _generate_rsa_jwk("kid-1")
        self.priv_2, self.pub_2 = _generate_rsa_jwk("kid-2")
        self.active_kid = "kid-1"
        self.active_priv = self.priv_1
        self.jwks_keys = [self.pub_1]
        self.jwks_fetch_count = 0
        self.unavailable = False
        self.redirect_discovery = False
        self.expected_challenge: str | None = None
        self.next_id_token: str | None = None

    def sign_id_token(
        self,
        *,
        sub: str = "oidc-user-1",
        nonce: str = "nonce-1",
        iss: str | None = None,
        aud: str | list[str] = "securescan-web",
        azp: str | None = None,
        exp_delta: int = 300,
        iat_delta: int = 0,
        email: str | None = "alice@example.com",
        email_verified: bool = True,
        headers: dict | None = None,
        omit_claims: tuple[str, ...] = (),
        private_key=None,
    ) -> str:
        now = int(time.time())
        payload: dict = {
            "iss": iss or self.issuer,
            "sub": sub,
            "aud": aud,
            "exp": now + exp_delta,
            "iat": now + iat_delta,
            "nonce": nonce,
            "name": "Alice OIDC",
        }
        if email is not None:
            payload["email"] = email
            payload["email_verified"] = email_verified
        if azp is not None:
            payload["azp"] = azp
        for claim in omit_claims:
            payload.pop(claim, None)
        hdr = {"kid": self.active_kid, **(headers or {})}
        return jwt.encode(payload, private_key or self.active_priv, algorithm="RS256", headers=hdr)

    def transport(self) -> httpx.MockTransport:
        issuer_parsed = urlparse(self.issuer)
        issuer_host = issuer_parsed.hostname
        issuer_prefix = issuer_parsed.path.rstrip("/")

        def handler(request: httpx.Request) -> httpx.Response:
            if self.unavailable:
                return httpx.Response(503, json={"error": "temporarily_unavailable"})
            req_host = (request.headers.get("host") or "").split(":")[0].lower()
            if req_host != (issuer_host or "").lower():
                return httpx.Response(404)
            path = request.url.path
            if path == f"{issuer_prefix}/.well-known/openid-configuration":
                if self.redirect_discovery:
                    return httpx.Response(302, headers={"Location": "https://evil.example.com/oidc"})
                return httpx.Response(200, json={
                    "issuer": self.issuer,
                    "authorization_endpoint": f"{self.issuer}/protocol/openid-connect/auth",
                    "token_endpoint": f"{self.issuer}/protocol/openid-connect/token",
                    "jwks_uri": f"{self.issuer}/protocol/openid-connect/certs",
                })
            if path == f"{issuer_prefix}/protocol/openid-connect/certs":
                self.jwks_fetch_count += 1
                return httpx.Response(200, json={"keys": self.jwks_keys})
            if path == f"{issuer_prefix}/protocol/openid-connect/token":
                form = parse_qs(request.content.decode("utf-8"))
                verifier = form.get("code_verifier", [""])[0]
                if self.expected_challenge is not None:
                    actual_challenge = (
                        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
                        .rstrip(b"=")
                        .decode("ascii")
                    )
                    if actual_challenge != self.expected_challenge:
                        return httpx.Response(400, json={"error": "invalid_grant"})
                return httpx.Response(200, json={
                    "token_type": "Bearer",
                    "access_token": "opaque-access-token",
                    "id_token": self.next_id_token,
                })
            return httpx.Response(404)

        return httpx.MockTransport(handler)


@pytest.fixture(autouse=True)
def _mock_public_oidc_dns(monkeypatch):
    """Resolve synthetic *.example.com OIDC test hosts to a canonical public IP."""
    real_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        if isinstance(host, str):
            host_norm = host.rstrip(".").lower()
            if host_norm == "example.com" or host_norm.endswith(".example.com"):
                return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port or 443))]
        return real_getaddrinfo(host, port, family, type, proto, flags)

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)


def _sqlite_db(tmp_path):
    url = "sqlite:///" + (tmp_path / "oidc_test.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, Session


def test_trusted_config_rejects_unsafe_urls_and_algorithms():
    # Production requires HTTPS
    with pytest.raises(OidcConfigError, match="HTTPS"):
        load_trusted_oidc_config(Settings(
            ENVIRONMENT="production",
            OIDC_ENABLED=True,
            OIDC_ISSUER="http://localhost:8080/realms/dev",
            OIDC_CLIENT_ID="c1",
            OIDC_REDIRECT_URI="https://app.example.com/cb",
            OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=True,
        ))
    # Private/metadata IP rejected
    with pytest.raises(OidcConfigError):
        load_trusted_oidc_config(Settings(
            ENVIRONMENT="test",
            OIDC_ENABLED=True,
            OIDC_ISSUER="https://169.254.169.254/latest",
            OIDC_CLIENT_ID="c1",
            OIDC_REDIRECT_URI="https://app.example.com/cb",
        ))
    # Disallowed symmetric/none algorithm rejected
    with pytest.raises(OidcConfigError, match="algorithm"):
        load_trusted_oidc_config(Settings(
            ENVIRONMENT="test",
            OIDC_ENABLED=True,
            OIDC_ISSUER="https://idp.example.com",
            OIDC_CLIENT_ID="c1",
            OIDC_REDIRECT_URI="https://app.example.com/cb",
            OIDC_ALLOWED_ALGORITHMS=["HS256"],
        ))
    # Disabled OIDC fails closed
    with pytest.raises(OidcConfigError, match="disabled"):
        load_trusted_oidc_config(Settings(OIDC_ENABLED=False))


def test_oidc_token_verification_matrix():
    provider = _LocalOidcProviderFixture()
    cfg = _make_config(unknown_kid_min_refresh_interval_seconds=60)
    cache = JwksCache()
    transport = provider.transport()
    jwks_uri = f"{provider.issuer}/protocol/openid-connect/certs"

    # Valid token
    valid = provider.sign_id_token(nonce="n-ok")
    claims = verify_id_token(
        valid, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport
    )
    assert claims.sub == "oidc-user-1"

    # Invalid signature (signed with different key)
    other_priv, _ = _generate_rsa_jwk("kid-1")
    bad_sig = provider.sign_id_token(nonce="n-ok", private_key=other_priv)
    with pytest.raises(OidcTokenVerificationError):
        verify_id_token(bad_sig, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)

    # alg=none
    alg_none = jwt.encode({"iss": provider.issuer, "sub": "u", "aud": "securescan-web", "exp": int(time.time()) + 60, "iat": int(time.time()), "nonce": "n-ok"}, None, algorithm="none")
    with pytest.raises(OidcTokenVerificationError, match="algorithm"):
        verify_id_token(alg_none, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)

    # jku/x5u header injection
    jku_tok = provider.sign_id_token(nonce="n-ok", headers={"jku": "https://evil.example.com/jwks.json"})
    with pytest.raises(OidcTokenVerificationError, match="Forbidden JWT header"):
        verify_id_token(jku_tok, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)

    # Access token presented as ID token (typ=at+jwt)
    at_tok = provider.sign_id_token(nonce="n-ok", headers={"typ": "at+jwt"})
    with pytest.raises(OidcTokenVerificationError, match="Access token"):
        verify_id_token(at_tok, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)

    # Wrong issuer
    with pytest.raises(OidcTokenVerificationError):
        verify_id_token(provider.sign_id_token(nonce="n-ok", iss="https://wrong.example.com"), config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)

    # Wrong audience & azp mismatch
    with pytest.raises(OidcTokenVerificationError):
        verify_id_token(provider.sign_id_token(nonce="n-ok", aud="other-client"), config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)
    with pytest.raises(OidcTokenVerificationError, match="azp"):
        verify_id_token(provider.sign_id_token(nonce="n-ok", aud=["securescan-web", "extra"], azp="wrong-azp"), config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)

    # Expired token
    with pytest.raises(OidcTokenVerificationError):
        verify_id_token(provider.sign_id_token(nonce="n-ok", exp_delta=-120), config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)

    # Missing mandatory claims
    with pytest.raises(OidcTokenVerificationError):
        verify_id_token(provider.sign_id_token(nonce="n-ok", omit_claims=("sub",)), config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)

    # Nonce mismatch
    with pytest.raises(OidcTokenVerificationError, match="nonce"):
        verify_id_token(provider.sign_id_token(nonce="n-wrong"), config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)

    # Unknown kid throttled (does not trigger unlimited JWKS fetches)
    before_fetches = provider.jwks_fetch_count
    unknown_kid_tok = provider.sign_id_token(nonce="n-ok", headers={"kid": "unknown-kid-99"})
    for _ in range(3):
        with pytest.raises(OidcTokenVerificationError):
            verify_id_token(unknown_kid_tok, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-ok", jwks_cache=cache, transport=transport)
    assert provider.jwks_fetch_count == before_fetches

    # Trusted key rotation after cache clear/expiry
    provider.jwks_keys = [provider.pub_1, provider.pub_2]
    provider.active_kid = "kid-2"
    provider.active_priv = provider.priv_2
    cache.clear()
    rotated = provider.sign_id_token(nonce="n-rot")
    assert verify_id_token(rotated, config=cfg, jwks_uri=jwks_uri, expected_nonce="n-rot", jwks_cache=cache, transport=transport).sub == "oidc-user-1"


def test_oidc_pkce_flow_replay_concurrency_and_identity_resolution(tmp_path):
    engine, Session = _sqlite_db(tmp_path)
    provider = _LocalOidcProviderFixture()
    cfg = _make_config(auto_provision_users=False)
    cache = JwksCache()
    transport = provider.transport()

    try:
        db = Session()
        # Seed one active user linked strictly by (issuer, subject), and one disabled user + one email-collision user
        active_user = create_user(db, display_name="Alice", email="alice@example.com", email_verified=False)
        link_external_identity(db, user_id=active_user.id, provider_name="keycloak-test", issuer=cfg.issuer, subject="sub-active")
        disabled_user = create_user(db, display_name="Disabled", status="DISABLED", disabled_reason="Locked")
        link_external_identity(db, user_id=disabled_user.id, provider_name="keycloak-test", issuer=cfg.issuer, subject="sub-disabled")
        suspended_user = create_user(db, display_name="Suspended", status="SUSPENDED")
        link_external_identity(db, user_id=suspended_user.id, provider_name="keycloak-test", issuer=cfg.issuer, subject="sub-suspended")
        # Email collision user with different subject must NOT be auto-linked
        collision_user = create_user(db, display_name="Collision", email="collision@example.com", email_verified=True)
        link_external_identity(db, user_id=collision_user.id, provider_name="other-idp", issuer="https://other.example.com", subject="sub-other")
        db.commit()

        # 1. Successful login -> callback -> AuthenticatedPrincipal (no roles, no session issued)
        init = initiate_oidc_login(db, config=cfg, return_to="/audits", transport=transport)
        qs = parse_qs(urlparse(init.authorization_url).query)
        provider.expected_challenge = qs["code_challenge"][0]
        provider.next_id_token = provider.sign_id_token(sub="sub-active", nonce=qs["nonce"][0])

        res = complete_oidc_callback(
            db, config=cfg, code="auth-code-1", state=qs["state"][0],
            client_binding_token=init.client_binding_token, jwks_cache=cache, transport=transport,
        )
        assert res.principal.user_id == active_user.id
        assert res.principal.issuer == cfg.issuer
        assert res.principal.subject == "sub-active"
        assert res.principal.session is not None
        assert res.session_issued is True
        assert res.session_status == "ACTIVE"
        assert res.return_to == "/audits"
        assert db.query(OrganizationMembershipModel).filter_by(user_id=active_user.id).count() == 0

        # 2. Replay rejected
        with pytest.raises(OidcAuthenticationError, match="already consumed"):
            complete_oidc_callback(
                db, config=cfg, code="auth-code-1", state=qs["state"][0],
                client_binding_token=init.client_binding_token, jwks_cache=cache, transport=transport,
            )

        # 3. Concurrent callback consumption: only 1 succeeds
        init_conc = initiate_oidc_login(db, config=cfg, transport=transport)
        qs_conc = parse_qs(urlparse(init_conc.authorization_url).query)
        provider.expected_challenge = qs_conc["code_challenge"][0]
        provider.next_id_token = provider.sign_id_token(sub="sub-active", nonce=qs_conc["nonce"][0])

        barrier = threading.Barrier(2)
        def _worker():
            local_db = Session()
            try:
                barrier.wait()
                complete_oidc_callback(
                    local_db, config=cfg, code="conc-code", state=qs_conc["state"][0],
                    client_binding_token=init_conc.client_binding_token, jwks_cache=cache, transport=transport,
                )
                return "OK"
            except OidcAuthenticationError:
                return "REJECTED"
            finally:
                local_db.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: _worker(), range(2)))
        assert sorted(outcomes) == ["OK", "REJECTED"]

        # 4. State mismatch & client binding mismatch & expired transaction
        init2 = initiate_oidc_login(db, config=cfg, transport=transport)
        qs2 = parse_qs(urlparse(init2.authorization_url).query)
        with pytest.raises(OidcAuthenticationError):
            complete_oidc_callback(db, config=cfg, code="c", state="wrong-state", client_binding_token=init2.client_binding_token, jwks_cache=cache, transport=transport)
        with pytest.raises(OidcAuthenticationError, match="binding"):
            complete_oidc_callback(db, config=cfg, code="c", state=qs2["state"][0], client_binding_token="wrong-cookie", jwks_cache=cache, transport=transport)

        init_exp = initiate_oidc_login(db, config=cfg, transport=transport)
        qs_exp = parse_qs(urlparse(init_exp.authorization_url).query)
        db.query(OidcAuthTransactionModel).filter_by(
            state_hash=hashlib.sha256(qs_exp["state"][0].encode()).hexdigest()
        ).update({"expires_at": datetime.utcnow() - timedelta(seconds=10)})
        db.commit()
        with pytest.raises(OidcAuthenticationError, match="expired"):
            complete_oidc_callback(db, config=cfg, code="c", state=qs_exp["state"][0], client_binding_token=init_exp.client_binding_token, jwks_cache=cache, transport=transport)

        # 5. PKCE mismatch
        init_pkce = initiate_oidc_login(db, config=cfg, transport=transport)
        qs_pkce = parse_qs(urlparse(init_pkce.authorization_url).query)
        provider.expected_challenge = "wrong-challenge"
        with pytest.raises(OidcAuthenticationError, match="token exchange"):
            complete_oidc_callback(db, config=cfg, code="c", state=qs_pkce["state"][0], client_binding_token=init_pkce.client_binding_token, jwks_cache=cache, transport=transport)
        provider.expected_challenge = None

        # 6. Disabled, suspended, and unauthorized provisioning / email collision
        for sub_name in ("sub-disabled", "sub-suspended", "sub-unprovisioned"):
            it = initiate_oidc_login(db, config=cfg, transport=transport)
            qt = parse_qs(urlparse(it.authorization_url).query)
            provider.next_id_token = provider.sign_id_token(sub=sub_name, nonce=qt["nonce"][0], email="collision@example.com")
            with pytest.raises(OidcAuthenticationError):
                complete_oidc_callback(db, config=cfg, code="c", state=qt["state"][0], client_binding_token=it.client_binding_token, jwks_cache=cache, transport=transport)

        # 7. Discovery redirect and provider unavailable rejected
        provider.redirect_discovery = True
        with pytest.raises(OidcAuthenticationError, match="Redirect blocked"):
            initiate_oidc_login(db, config=cfg, transport=transport)
        provider.redirect_discovery = False
        provider.unavailable = True
        with pytest.raises(OidcAuthenticationError, match="unavailable"):
            initiate_oidc_login(db, config=cfg, transport=transport)
        provider.unavailable = False

        # 8. Unsafe return_to rejected
        with pytest.raises(OidcAuthenticationError, match="return destination"):
            initiate_oidc_login(db, config=cfg, return_to="https://evil.example.com/phish", transport=transport)
        db.close()
    finally:
        engine.dispose()


def test_oidc_api_endpoints_fail_closed_and_preserve_legacy_isolation(tmp_path, monkeypatch):
    engine, Session = _sqlite_db(tmp_path)
    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        client = TestClient(fastapi_app)
        # Unconfigured OIDC fails closed (400/401)
        resp = client.get("/api/v1/auth/oidc/login")
        assert resp.status_code == 400
        cb_resp = client.get("/api/v1/auth/oidc/callback?code=c&state=s")
        assert cb_resp.status_code == 401

        # Legacy session-scoped repository access isolation remains intact
        r1 = client.post("/api/v1/repositories", json={"github_url": "https://github.com/example/repo"}, headers={"X-Session-ID": "11111111-1111-4111-8111-111111111111"})
        assert r1.status_code == 200
        repo_id = r1.json()["id"]
        r2 = client.get(f"/api/v1/repositories/{repo_id}", headers={"X-Session-ID": "22222222-2222-4222-8222-222222222222"})
        assert r2.status_code == 403
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_oidc_network_ssrf_dns_rebinding_sni_and_limits(monkeypatch):
    cfg = _make_config()

    # Alternate numeric IPs and IPv4-mapped IPv6 prohibited
    for bad_url in (
        "https://2130706433/jwks.json",
        "https://0x7f000001/jwks.json",
        "https://0177.0.0.1/jwks.json",
        "https://[::ffff:127.0.0.1]/jwks.json",
        "https://[::ffff:169.254.169.254]/jwks.json",
    ):
        with pytest.raises(OidcConfigError):
            validate_oidc_endpoint_url(bad_url, environment="production", allow_insecure_http_localhost=False)

    # Hostname resolving to prohibited or mixed public/private DNS results rejected
    for resolved_ips in (["127.0.0.1"], ["169.254.169.254"], ["93.184.216.34", "10.0.0.5"]):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda h, p, *a, _ips=resolved_ips, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, p or 443))
                for ip in _ips
            ],
        )
        with pytest.raises(OidcConfigError, match="blocked"):
            fetch_bounded_json("https://idp.example.com/jwks", config=cfg)

    # Connection-time destination pinning, Host header, and TLS SNI preservation
    observed = {}
    def _pinning_handler(request: httpx.Request) -> httpx.Response:
        observed["url_host"] = request.url.host
        observed["host_header"] = request.headers.get("host")
        observed["sni_hostname"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, json={"keys": []})

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda h, p, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))],
    )
    payload = fetch_bounded_json(
        "https://idp.example.com/jwks",
        config=cfg,
        transport=httpx.MockTransport(_pinning_handler),
    )
    assert payload == {"keys": []}
    assert observed == {
        "url_host": "93.184.216.34",
        "host_header": "idp.example.com",
        "sni_hostname": "idp.example.com",
    }

    # Simulated DNS rebinding: first call public, second call private -> blocked
    call_count = {"n": 0}
    def _rebinding_dns(h, p, *a, **kw):
        call_count["n"] += 1
        ip = "93.184.216.34" if call_count["n"] == 1 else "10.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _rebinding_dns)
    assert fetch_bounded_json("https://idp.example.com/jwks", config=cfg, transport=httpx.MockTransport(_pinning_handler)) == {"keys": []}
    with pytest.raises(OidcConfigError, match="blocked"):
        fetch_bounded_json("https://idp.example.com/jwks", config=cfg, transport=httpx.MockTransport(_pinning_handler))

    # Restricted dev/test localhost allowance: loopback allowed, non-loopback blocked
    dev_cfg = _make_config(issuer="http://localhost:8080/realms/dev")
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda h, p, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 8080))],
    )
    assert fetch_bounded_json(
        "http://localhost:8080/realms/dev/certs",
        config=dev_cfg,
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"keys": []})),
    ) == {"keys": []}

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda h, p, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("169.254.169.254", 8080))],
    )
    with pytest.raises(OidcConfigError, match="blocked"):
        fetch_bounded_json("http://localhost:8080/realms/dev/certs", config=dev_cfg)

    # Response size limit and timeout enforcement
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda h, p, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))],
    )
    oversized = b'{"data":"' + (b"a" * (cfg.max_response_bytes + 100)) + b'"}'
    with pytest.raises(OidcConfigError, match="blocked"):
        fetch_bounded_json(
            "https://idp.example.com/jwks",
            config=cfg,
            transport=httpx.MockTransport(lambda req: httpx.Response(200, content=oversized)),
        )

    def _timeout_handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=req)

    with pytest.raises(OidcConfigError, match="failed"):
        fetch_bounded_json(
            "https://idp.example.com/jwks",
            config=cfg,
            transport=httpx.MockTransport(_timeout_handler),
        )
