"""Unified multi-provider authentication registry and provider contracts (Tasks 01-05)."""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import json
from typing import Any, Literal, Protocol
from urllib.parse import urlencode

import httpx

from app.auth.oidc_config import (
    OidcConfigError,
    OidcProviderConfig,
    fetch_bounded_json,
    fetch_discovery_metadata,
    validate_oidc_endpoint_url,
)
from app.auth.oidc_verifier import (
    JwksCache,
    OidcTokenVerificationError,
    _DEFAULT_JWKS_CACHE,
    verify_id_token,
)
from app.core.config import Settings


class AuthProviderId(StrEnum):
    GOOGLE = "google"
    GITHUB = "github"
    ENTERPRISE_OIDC = "enterprise_oidc"
    KEYCLOAK = "keycloak"


@dataclass(frozen=True)
class PublicProviderMetadata:
    """Safe public metadata returned by GET /api/v1/auth/providers (never exposes secrets)."""

    provider_id: str
    display_name: str
    category: Literal["individual", "enterprise"]
    enabled: bool
    configured: bool
    visible: bool
    login_path: str
    description: str


@dataclass(frozen=True)
class VerifiedExternalIdentity:
    """Normalized, verified external identity produced by a provider adapter."""

    provider_id: str
    issuer: str
    subject: str
    email: str | None
    email_verified: bool
    display_name: str | None


class AuthProviderError(ValueError):
    """Raised when a provider is disabled, misconfigured, or fails verification."""


class AuthProviderContract(Protocol):
    """Common authentication contract implemented by all 4 providers."""

    provider_id: AuthProviderId
    display_name: str
    category: Literal["individual", "enterprise"]

    def is_enabled(self, settings: Settings) -> bool: ...
    def is_configured(self, settings: Settings) -> bool: ...
    def is_visible(self, settings: Settings) -> bool: ...
    def auto_provision_enabled(self, settings: Settings) -> bool: ...
    def issuer_value(self, settings: Settings) -> str: ...
    def redirect_uri_value(self, settings: Settings) -> str: ...

    def build_authorization_url(
        self,
        settings: Settings,
        *,
        state: str,
        nonce: str,
        code_challenge: str,
        transport: httpx.BaseTransport | None = None,
    ) -> str: ...

    def exchange_and_verify(
        self,
        settings: Settings,
        *,
        code: str,
        code_verifier: str,
        expected_nonce_hash: str,
        redirect_uri: str,
        jwks_cache: JwksCache = _DEFAULT_JWKS_CACHE,
        transport: httpx.BaseTransport | None = None,
    ) -> VerifiedExternalIdentity: ...


def _callback_url(settings: Settings, provider_id: str) -> str:
    import os
    callback_base = getattr(settings, "AUTH_CALLBACK_BASE_URL", None)
    public_url = getattr(settings, "PUBLIC_APP_URL", None)
    bound_frontend = os.environ.get("FRONTEND_URL", "").strip()
    if callback_base and callback_base != "http://127.0.0.1:4173":
        base = callback_base
    elif public_url and public_url != "http://127.0.0.1:4173":
        base = public_url
    elif bound_frontend:
        base = bound_frontend
    else:
        base = callback_base or public_url or "http://127.0.0.1:4173"
    return f"{base.rstrip('/')}/auth/callback/{provider_id}"


def _build_oidc_config(
    settings: Settings,
    *,
    provider_name: str,
    issuer: str | None,
    client_id: str | None,
    client_secret: str | None,
    redirect_uri: str,
    auto_provision: bool,
) -> OidcProviderConfig:
    is_dev = settings.ENVIRONMENT.lower() in ("development", "test")
    allow_http_local = bool(settings.OIDC_ALLOW_INSECURE_HTTP_LOCALHOST or is_dev)
    if not issuer or not client_id:
        raise AuthProviderError(f"Provider '{provider_name}' is missing issuer or client_id.")
    validated_issuer = validate_oidc_endpoint_url(
        issuer,
        environment=settings.ENVIRONMENT,
        allow_insecure_http_localhost=allow_http_local,
        label=f"{provider_name} issuer",
    )
    validated_redirect = validate_oidc_endpoint_url(
        redirect_uri,
        environment=settings.ENVIRONMENT,
        allow_insecure_http_localhost=allow_http_local,
        label=f"{provider_name} redirect_uri",
    )
    return OidcProviderConfig(
        provider_name=provider_name,
        issuer=validated_issuer,
        client_id=client_id.strip(),
        client_secret=client_secret.strip() if client_secret else None,
        redirect_uri=validated_redirect,
        allowed_algorithms=tuple(settings.OIDC_ALLOWED_ALGORITHMS),
        http_timeout_seconds=float(settings.OIDC_HTTP_TIMEOUT_SECONDS),
        max_response_bytes=int(settings.OIDC_MAX_RESPONSE_BYTES),
        clock_skew_seconds=int(settings.OIDC_CLOCK_SKEW_SECONDS),
        jwks_cache_ttl_seconds=int(settings.OIDC_JWKS_CACHE_TTL_SECONDS),
        unknown_kid_min_refresh_interval_seconds=int(settings.OIDC_UNKNOWN_KID_MIN_REFRESH_INTERVAL_SECONDS),
        auth_transaction_ttl_seconds=int(settings.OIDC_AUTH_TRANSACTION_TTL_SECONDS),
        auto_provision_users=auto_provision,
        environment=settings.ENVIRONMENT,
        allow_insecure_http_localhost=allow_http_local,
    )


def _oidc_authorize_and_verify(
    config: OidcProviderConfig,
    *,
    scopes: str,
    state: str,
    nonce: str,
    code_challenge: str,
    code: str | None = None,
    code_verifier: str | None = None,
    expected_nonce_hash: str | None = None,
    jwks_cache: JwksCache = _DEFAULT_JWKS_CACHE,
    transport: httpx.BaseTransport | None = None,
    build_only: bool = True,
) -> str | VerifiedExternalIdentity:
    try:
        discovery = fetch_discovery_metadata(config, transport=transport)
    except OidcConfigError as exc:
        raise AuthProviderError(f"OIDC discovery failed for '{config.provider_name}': {exc}") from exc

    if build_only:
        params = urlencode({
            "response_type": "code",
            "client_id": config.client_id,
            "redirect_uri": config.redirect_uri,
            "scope": scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        })
        sep = "&" if "?" in discovery.authorization_endpoint else "?"
        return f"{discovery.authorization_endpoint}{sep}{params}"

    token_form: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code or "",
        "redirect_uri": config.redirect_uri,
        "client_id": config.client_id,
        "code_verifier": code_verifier or "",
    }
    if config.client_secret:
        token_form["client_secret"] = config.client_secret

    try:
        token_payload = fetch_bounded_json(
            discovery.token_endpoint,
            config=config,
            method="POST",
            data=token_form,
            transport=transport,
        )
    except OidcConfigError as exc:
        raise AuthProviderError(f"Token exchange failed for '{config.provider_name}': {exc}") from exc

    raw_id_token = token_payload.get("id_token")
    if not isinstance(raw_id_token, str) or not raw_id_token.strip():
        raise AuthProviderError(f"Provider '{config.provider_name}' did not return a signed id_token.")

    try:
        verified = verify_id_token(
            raw_id_token,
            config=config,
            jwks_uri=discovery.jwks_uri,
            expected_nonce_hash=expected_nonce_hash,
            jwks_cache=jwks_cache,
            transport=transport,
        )
    except (OidcTokenVerificationError, OidcConfigError) as exc:
        raise AuthProviderError(f"ID token verification failed for '{config.provider_name}': {exc}") from exc

    return VerifiedExternalIdentity(
        provider_id=config.provider_name,
        issuer=verified.iss,
        subject=verified.sub,
        email=verified.email,
        email_verified=verified.email_verified,
        display_name=verified.name,
    )


class GoogleOidcProvider:
    provider_id = AuthProviderId.GOOGLE
    display_name = "Google"
    category: Literal["individual", "enterprise"] = "individual"
    _ISSUER = "https://accounts.google.com"
    _SCOPES = "openid email profile"

    def is_enabled(self, settings: Settings) -> bool:
        return bool(settings.GOOGLE_AUTH_ENABLED)

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET)

    def is_visible(self, settings: Settings) -> bool:
        return True

    def auto_provision_enabled(self, settings: Settings) -> bool:
        return bool(settings.GOOGLE_AUTO_PROVISION_USERS)

    def issuer_value(self, settings: Settings) -> str:
        return self._ISSUER

    def redirect_uri_value(self, settings: Settings) -> str:
        return _callback_url(settings, self.provider_id.value)

    def _config(self, settings: Settings) -> OidcProviderConfig:
        if not self.is_enabled(settings) or not self.is_configured(settings):
            raise AuthProviderError("Google sign-in is disabled or not configured.")
        return _build_oidc_config(
            settings,
            provider_name=self.provider_id.value,
            issuer=self._ISSUER,
            client_id=settings.GOOGLE_CLIENT_ID,
            client_secret=settings.GOOGLE_CLIENT_SECRET,
            redirect_uri=self.redirect_uri_value(settings),
            auto_provision=self.auto_provision_enabled(settings),
        )

    def build_authorization_url(self, settings: Settings, *, state: str, nonce: str, code_challenge: str, transport=None) -> str:
        res = _oidc_authorize_and_verify(
            self._config(settings),
            scopes=self._SCOPES,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            transport=transport,
            build_only=True,
        )
        if not isinstance(res, str):
            raise AuthProviderError("Expected authorization URL string from OIDC builder.")
        return res

    def exchange_and_verify(
        self,
        settings: Settings,
        *,
        code: str,
        code_verifier: str,
        expected_nonce_hash: str,
        redirect_uri: str,
        jwks_cache: JwksCache = _DEFAULT_JWKS_CACHE,
        transport=None,
    ) -> VerifiedExternalIdentity:
        cfg = self._config(settings)
        if redirect_uri != cfg.redirect_uri:
            raise AuthProviderError("Callback redirect_uri mismatch.")
        res = _oidc_authorize_and_verify(
            cfg,
            scopes=self._SCOPES,
            state="",
            nonce="",
            code_challenge="",
            code=code,
            code_verifier=code_verifier,
            expected_nonce_hash=expected_nonce_hash,
            jwks_cache=jwks_cache,
            transport=transport,
            build_only=False,
        )
        if not isinstance(res, VerifiedExternalIdentity):
            raise AuthProviderError("Expected VerifiedExternalIdentity from OIDC verifier.")
        return res


class GitHubOAuthProvider:
    provider_id = AuthProviderId.GITHUB
    display_name = "GitHub"
    category: Literal["individual", "enterprise"] = "individual"
    _ISSUER = "https://github.com"
    _AUTH_URL = "https://github.com/login/oauth/authorize"
    _TOKEN_URL = "https://github.com/login/oauth/access_token"
    _USER_URL = "https://api.github.com/user"
    _EMAILS_URL = "https://api.github.com/user/emails"
    # Strictly minimal identity-only scopes — never repo, admin:org, or write permissions
    _SCOPES = "read:user user:email"

    def is_enabled(self, settings: Settings) -> bool:
        return bool(settings.GITHUB_AUTH_ENABLED)

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.GITHUB_CLIENT_ID and settings.GITHUB_CLIENT_SECRET)

    def is_visible(self, settings: Settings) -> bool:
        return True

    def auto_provision_enabled(self, settings: Settings) -> bool:
        return bool(settings.GITHUB_AUTO_PROVISION_USERS)

    def issuer_value(self, settings: Settings) -> str:
        return self._ISSUER

    def redirect_uri_value(self, settings: Settings) -> str:
        return _callback_url(settings, self.provider_id.value)

    def _validate_ready(self, settings: Settings) -> tuple[str, str, str]:
        if not self.is_enabled(settings) or not self.is_configured(settings):
            raise AuthProviderError("GitHub sign-in is disabled or not configured.")
        is_dev = settings.ENVIRONMENT.lower() in ("development", "test")
        redirect_uri = validate_oidc_endpoint_url(
            self.redirect_uri_value(settings),
            environment=settings.ENVIRONMENT,
            allow_insecure_http_localhost=bool(settings.OIDC_ALLOW_INSECURE_HTTP_LOCALHOST or is_dev),
            label="github redirect_uri",
        )
        return settings.GITHUB_CLIENT_ID.strip(), settings.GITHUB_CLIENT_SECRET.strip(), redirect_uri  # type: ignore[union-attr]

    def build_authorization_url(self, settings: Settings, *, state: str, nonce: str, code_challenge: str, transport=None) -> str:
        client_id, _secret, redirect_uri = self._validate_ready(settings)
        params = urlencode({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": self._SCOPES,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        })
        return f"{self._AUTH_URL}?{params}"

    def exchange_and_verify(
        self,
        settings: Settings,
        *,
        code: str,
        code_verifier: str,
        expected_nonce_hash: str,
        redirect_uri: str,
        jwks_cache: JwksCache = _DEFAULT_JWKS_CACHE,
        transport: httpx.BaseTransport | None = None,
    ) -> VerifiedExternalIdentity:
        client_id, client_secret, expected_redirect = self._validate_ready(settings)
        if redirect_uri != expected_redirect:
            raise AuthProviderError("GitHub callback redirect_uri mismatch.")

        timeout = float(settings.OIDC_HTTP_TIMEOUT_SECONDS)
        max_bytes = int(settings.OIDC_MAX_RESPONSE_BYTES)

        def _http_call(method: str, url: str, *, data: dict[str, str] | None = None, headers: dict[str, str] | None = None) -> Any:
            from app.core.errors import SSRFBlockedError
            from app.core.safe_fetch import safe_fetch_bytes

            try:
                status_code, raw_body, _ = safe_fetch_bytes(
                    url,
                    method=method,
                    allowed_schemes=("https",),
                    allowed_hosts=("github.com", "api.github.com"),
                    allow_localhost_loopback=False,
                    timeout=timeout,
                    max_response_bytes=max_bytes,
                    headers=headers,
                    data=data,
                    transport=transport,
                    reject_compressed=True,
                )
            except SSRFBlockedError as exc:
                raise AuthProviderError(f"GitHub endpoint request blocked: {exc}") from exc
            except httpx.HTTPError as exc:
                raise AuthProviderError("GitHub endpoint request failed.") from exc
            if status_code != 200:
                raise AuthProviderError(f"GitHub endpoint '{url}' returned HTTP {status_code}.")
            try:
                return json.loads(raw_body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise AuthProviderError("GitHub endpoint returned invalid JSON.") from exc

        token_data = _http_call(
            "POST",
            self._TOKEN_URL,
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "code": code,
                "redirect_uri": expected_redirect,
                "code_verifier": code_verifier,
            },
            headers={"Accept": "application/json"},
        )
        access_token = token_data.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise AuthProviderError("GitHub token exchange failed to return an access token.")

        # Use access token transiently ONLY for identity lookup, never persist or return it
        auth_headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "SecureScan-3.0",
        }
        user_info = _http_call("GET", self._USER_URL, headers=auth_headers)
        gh_id = user_info.get("id")
        if gh_id is None or str(gh_id).strip() == "":
            raise AuthProviderError("GitHub user profile missing stable numeric 'id'.")

        display_name = user_info.get("name") or user_info.get("login")
        email: str | None = None
        email_verified = False

        try:
            emails = _http_call("GET", self._EMAILS_URL, headers=auth_headers)
            if isinstance(emails, list):
                verified_list = [e for e in emails if isinstance(e, dict) and e.get("verified") is True and e.get("email")]
                primary = next((e for e in verified_list if e.get("primary") is True), None)
                chosen = primary or (verified_list[0] if verified_list else None)
                if chosen:
                    email = str(chosen["email"]).strip().lower()
                    email_verified = True
        except AuthProviderError:
            # Private/missing email is allowed; account identity relies on stable GitHub user ID
            email = None
            email_verified = False

        del access_token
        return VerifiedExternalIdentity(
            provider_id=self.provider_id.value,
            issuer=self._ISSUER,
            subject=str(gh_id),
            email=email,
            email_verified=email_verified,
            display_name=str(display_name).strip() if display_name else None,
        )


class EnterpriseOidcProvider:
    provider_id = AuthProviderId.ENTERPRISE_OIDC
    display_name = "Enterprise SSO"
    category: Literal["individual", "enterprise"] = "enterprise"
    _SCOPES = "openid email profile"

    def _resolved(self, settings: Settings) -> tuple[bool, str | None, str | None, str | None, str, bool]:
        if settings.ENTERPRISE_OIDC_ENABLED:
            return (
                True,
                settings.ENTERPRISE_OIDC_ISSUER,
                settings.ENTERPRISE_OIDC_CLIENT_ID,
                settings.ENTERPRISE_OIDC_CLIENT_SECRET,
                _callback_url(settings, self.provider_id.value),
                bool(settings.ENTERPRISE_OIDC_AUTO_PROVISION_USERS),
            )
        # Backward compatibility with Phase 02.2 OIDC_* configuration
        return (
            bool(settings.OIDC_ENABLED),
            settings.OIDC_ISSUER,
            settings.OIDC_CLIENT_ID,
            settings.OIDC_CLIENT_SECRET,
            settings.OIDC_REDIRECT_URI or _callback_url(settings, self.provider_id.value),
            bool(settings.OIDC_AUTO_PROVISION_USERS),
        )

    def is_enabled(self, settings: Settings) -> bool:
        enabled, *_ = self._resolved(settings)
        return enabled

    def is_configured(self, settings: Settings) -> bool:
        _en, issuer, client_id, _sec, _red, _ap = self._resolved(settings)
        return bool(issuer and client_id)

    def is_visible(self, settings: Settings) -> bool:
        return True

    def auto_provision_enabled(self, settings: Settings) -> bool:
        *_, ap = self._resolved(settings)
        return ap

    def issuer_value(self, settings: Settings) -> str:
        _, issuer, *_ = self._resolved(settings)
        return (issuer or "").rstrip("/")

    def redirect_uri_value(self, settings: Settings) -> str:
        _, _, _, _, redir, _ = self._resolved(settings)
        return redir

    def _config(self, settings: Settings) -> OidcProviderConfig:
        en, issuer, client_id, secret, redir, ap = self._resolved(settings)
        if not en or not issuer or not client_id:
            raise AuthProviderError("Enterprise SSO is disabled or not configured.")
        return _build_oidc_config(
            settings,
            provider_name=self.provider_id.value,
            issuer=issuer,
            client_id=client_id,
            client_secret=secret,
            redirect_uri=redir,
            auto_provision=ap,
        )

    def build_authorization_url(self, settings: Settings, *, state: str, nonce: str, code_challenge: str, transport=None) -> str:
        res = _oidc_authorize_and_verify(
            self._config(settings),
            scopes=self._SCOPES,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            transport=transport,
            build_only=True,
        )
        if not isinstance(res, str):
            raise AuthProviderError("Expected authorization URL string from OIDC builder.")
        return res

    def exchange_and_verify(
        self,
        settings: Settings,
        *,
        code: str,
        code_verifier: str,
        expected_nonce_hash: str,
        redirect_uri: str,
        jwks_cache: JwksCache = _DEFAULT_JWKS_CACHE,
        transport=None,
    ) -> VerifiedExternalIdentity:
        cfg = self._config(settings)
        if redirect_uri != cfg.redirect_uri:
            raise AuthProviderError("Enterprise SSO callback redirect_uri mismatch.")
        res = _oidc_authorize_and_verify(
            cfg,
            scopes=self._SCOPES,
            state="",
            nonce="",
            code_challenge="",
            code=code,
            code_verifier=code_verifier,
            expected_nonce_hash=expected_nonce_hash,
            jwks_cache=jwks_cache,
            transport=transport,
            build_only=False,
        )
        if not isinstance(res, VerifiedExternalIdentity):
            raise AuthProviderError("Expected VerifiedExternalIdentity from OIDC verifier.")
        return res


class KeycloakOidcProvider:
    provider_id = AuthProviderId.KEYCLOAK
    display_name = "Keycloak"
    category: Literal["individual", "enterprise"] = "enterprise"
    _SCOPES = "openid email profile"

    def is_enabled(self, settings: Settings) -> bool:
        return bool(settings.KEYCLOAK_AUTH_ENABLED)

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.KEYCLOAK_ISSUER and settings.KEYCLOAK_CLIENT_ID)

    def is_visible(self, settings: Settings) -> bool:
        return bool(settings.KEYCLOAK_VISIBLE)

    def auto_provision_enabled(self, settings: Settings) -> bool:
        return bool(settings.KEYCLOAK_AUTO_PROVISION_USERS)

    def issuer_value(self, settings: Settings) -> str:
        return (settings.KEYCLOAK_ISSUER or "").rstrip("/")

    def redirect_uri_value(self, settings: Settings) -> str:
        return _callback_url(settings, self.provider_id.value)

    def _config(self, settings: Settings) -> OidcProviderConfig:
        if not self.is_enabled(settings) or not self.is_configured(settings):
            raise AuthProviderError("Keycloak sign-in is disabled or not configured.")
        return _build_oidc_config(
            settings,
            provider_name=self.provider_id.value,
            issuer=settings.KEYCLOAK_ISSUER,
            client_id=settings.KEYCLOAK_CLIENT_ID,
            client_secret=settings.KEYCLOAK_CLIENT_SECRET,
            redirect_uri=self.redirect_uri_value(settings),
            auto_provision=self.auto_provision_enabled(settings),
        )

    def build_authorization_url(self, settings: Settings, *, state: str, nonce: str, code_challenge: str, transport=None) -> str:
        res = _oidc_authorize_and_verify(
            self._config(settings),
            scopes=self._SCOPES,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            transport=transport,
            build_only=True,
        )
        if not isinstance(res, str):
            raise AuthProviderError("Expected authorization URL string from OIDC builder.")
        return res

    def exchange_and_verify(
        self,
        settings: Settings,
        *,
        code: str,
        code_verifier: str,
        expected_nonce_hash: str,
        redirect_uri: str,
        jwks_cache: JwksCache = _DEFAULT_JWKS_CACHE,
        transport=None,
    ) -> VerifiedExternalIdentity:
        cfg = self._config(settings)
        if redirect_uri != cfg.redirect_uri:
            raise AuthProviderError("Keycloak callback redirect_uri mismatch.")
        res = _oidc_authorize_and_verify(
            cfg,
            scopes=self._SCOPES,
            state="",
            nonce="",
            code_challenge="",
            code=code,
            code_verifier=code_verifier,
            expected_nonce_hash=expected_nonce_hash,
            jwks_cache=jwks_cache,
            transport=transport,
            build_only=False,
        )
        if not isinstance(res, VerifiedExternalIdentity):
            raise AuthProviderError("Expected VerifiedExternalIdentity from OIDC verifier.")
        return res


_REGISTRY: dict[str, AuthProviderContract] = {
    AuthProviderId.GOOGLE.value: GoogleOidcProvider(),
    AuthProviderId.GITHUB.value: GitHubOAuthProvider(),
    AuthProviderId.ENTERPRISE_OIDC.value: EnterpriseOidcProvider(),
    AuthProviderId.KEYCLOAK.value: KeycloakOidcProvider(),
}

_DESCRIPTIONS: dict[str, str] = {
    AuthProviderId.GOOGLE.value: "Sign in with your Google account (OpenID Connect).",
    AuthProviderId.GITHUB.value: "Sign in with GitHub identity only (no private repository access).",
    AuthProviderId.ENTERPRISE_OIDC.value: "Sign in with your organization's approved OIDC identity provider.",
    AuthProviderId.KEYCLOAK.value: "Sign in with self-hosted Keycloak OIDC.",
}


def get_provider(provider_id: str) -> AuthProviderContract:
    cleaned = (provider_id or "").strip().lower()
    if cleaned not in _REGISTRY:
        raise AuthProviderError(f"Unknown authentication provider '{provider_id}'.")
    return _REGISTRY[cleaned]


def list_public_providers(settings: Settings) -> list[PublicProviderMetadata]:
    out: list[PublicProviderMetadata] = []
    for pid, adapter in _REGISTRY.items():
        if not adapter.is_visible(settings):
            continue
        enabled = adapter.is_enabled(settings)
        configured = adapter.is_configured(settings)
        out.append(
            PublicProviderMetadata(
                provider_id=pid,
                display_name=adapter.display_name,
                category=adapter.category,
                enabled=enabled and configured,
                configured=configured,
                visible=True,
                login_path=f"/api/v1/auth/{pid}/login",
                description=_DESCRIPTIONS[pid],
            )
        )
    return out


def validate_enabled_auth_providers(settings: Settings) -> list[str]:
    """Validate all enabled providers; returns list of configuration warnings/errors."""
    errors: list[str] = []
    for pid, adapter in _REGISTRY.items():
        if adapter.is_enabled(settings) and not adapter.is_configured(settings):
            errors.append(f"Auth provider '{pid}' is enabled but missing required configuration.")
    return errors
