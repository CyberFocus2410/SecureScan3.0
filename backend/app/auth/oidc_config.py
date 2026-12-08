"""Trusted OpenID Connect provider configuration and SSRF/URL policy (Phase 02.2)."""
from dataclasses import dataclass
import json
from typing import Any
from urllib.parse import urlparse

import httpx

from app.core.config import Settings, settings as default_settings
from app.core.errors import SSRFBlockedError
from app.core.safe_fetch import (
    _unwrap_ip,
    is_noncanonical_numeric_ip,
    is_private_ip,
    safe_fetch_bytes,
)


class OidcConfigError(ValueError):
    """Raised when OIDC configuration or provider metadata is missing or unsafe."""


_ALLOWED_ASYMMETRIC_ALGS = frozenset({
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512",
    "PS256", "PS384", "PS512",
    "EdDSA",
})
_LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1"})


def validate_oidc_endpoint_url(
    url: str,
    *,
    environment: str,
    allow_insecure_http_localhost: bool,
    label: str = "OIDC endpoint",
) -> str:
    """Validate an OIDC URL against HTTPS, SSRF, and redirect-safety rules."""
    if not url or not isinstance(url, str):
        raise OidcConfigError(f"{label} URL is required.")
    cleaned = url.strip()
    if any(ch in cleaned for ch in ("\r", "\n", "\0", " ")):
        raise OidcConfigError(f"{label} URL contains invalid characters.")

    parsed = urlparse(cleaned)
    if parsed.username or parsed.password or parsed.fragment:
        raise OidcConfigError(f"{label} URL must not contain credentials or fragments.")
    if not parsed.hostname:
        raise OidcConfigError(f"{label} URL must contain a valid hostname.")

    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower().rstrip(".")
    is_dev_or_test = environment.lower() in ("development", "test")

    if scheme == "https":
        pass
    elif scheme == "http":
        if not (allow_insecure_http_localhost and is_dev_or_test and host in _LOCALHOST_HOSTS):
            raise OidcConfigError(
                f"{label} URL must use HTTPS (HTTP is restricted to isolated dev/test localhost fixtures)."
            )
    else:
        raise OidcConfigError(f"{label} URL scheme '{scheme}' is not permitted.")

    if is_noncanonical_numeric_ip(host):
        raise OidcConfigError(f"{label} URL host '{host}' uses prohibited non-canonical IP notation.")

    # Block direct private/link-local/metadata IP literals (including IPv4-mapped IPv6)
    ip_obj = None
    try:
        ip_obj = _unwrap_ip(host)
    except ValueError:
        if host in {"metadata.google.internal", "169.254.169.254"}:
            raise OidcConfigError(f"{label} URL host '{host}' is not permitted.")

    if ip_obj is not None:
        if not (allow_insecure_http_localhost and is_dev_or_test and ip_obj.is_loopback):
            if is_private_ip(str(ip_obj)):
                raise OidcConfigError(f"{label} URL host IP '{host}' is not permitted.")
    elif not (allow_insecure_http_localhost and is_dev_or_test):
        if host == "localhost" or host.endswith(".localhost"):
            raise OidcConfigError(f"{label} URL host '{host}' is not permitted in {environment}.")

    return cleaned.rstrip("/") if (label == "issuer" or label.endswith(" issuer")) else cleaned


@dataclass(frozen=True)
class OidcProviderConfig:
    """Validated, immutable OIDC provider configuration."""

    provider_name: str
    issuer: str
    client_id: str
    client_secret: str | None
    redirect_uri: str
    allowed_algorithms: tuple[str, ...]
    http_timeout_seconds: float
    max_response_bytes: int
    clock_skew_seconds: int
    jwks_cache_ttl_seconds: int
    unknown_kid_min_refresh_interval_seconds: int
    auth_transaction_ttl_seconds: int
    auto_provision_users: bool
    environment: str
    allow_insecure_http_localhost: bool

    @property
    def discovery_url(self) -> str:
        return f"{self.issuer}/.well-known/openid-configuration"


@dataclass(frozen=True)
class OidcDiscoveryMetadata:
    """Validated subset of OIDC provider discovery metadata."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    authorization_response_iss_parameter_supported: bool = False


def load_trusted_oidc_config(cfg: Settings = default_settings) -> OidcProviderConfig:
    """Load and fail-closed validate OIDC configuration from application Settings."""
    if not cfg.OIDC_ENABLED:
        raise OidcConfigError("OIDC authentication is disabled.")

    issuer = validate_oidc_endpoint_url(
        cfg.OIDC_ISSUER or "",
        environment=cfg.ENVIRONMENT,
        allow_insecure_http_localhost=cfg.OIDC_ALLOW_INSECURE_HTTP_LOCALHOST,
        label="issuer",
    )
    client_id = (cfg.OIDC_CLIENT_ID or "").strip()
    if not client_id:
        raise OidcConfigError("OIDC_CLIENT_ID is required.")

    redirect_uri = validate_oidc_endpoint_url(
        cfg.OIDC_REDIRECT_URI or "",
        environment=cfg.ENVIRONMENT,
        allow_insecure_http_localhost=cfg.OIDC_ALLOW_INSECURE_HTTP_LOCALHOST,
        label="redirect_uri",
    )

    algs = tuple(a.strip() for a in (cfg.OIDC_ALLOWED_ALGORITHMS or []) if a.strip())
    if not algs:
        raise OidcConfigError("OIDC_ALLOWED_ALGORITHMS must contain at least one algorithm.")
    disallowed = [a for a in algs if a not in _ALLOWED_ASYMMETRIC_ALGS]
    if disallowed:
        raise OidcConfigError(f"Unsupported or unsafe OIDC signing algorithms: {disallowed}")

    provider_name = (cfg.OIDC_PROVIDER_NAME or "oidc").strip()
    if not provider_name:
        raise OidcConfigError("OIDC_PROVIDER_NAME must be non-empty.")

    return OidcProviderConfig(
        provider_name=provider_name,
        issuer=issuer,
        client_id=client_id,
        client_secret=cfg.OIDC_CLIENT_SECRET,
        redirect_uri=redirect_uri,
        allowed_algorithms=algs,
        http_timeout_seconds=max(1.0, float(cfg.OIDC_HTTP_TIMEOUT_SECONDS)),
        max_response_bytes=max(4096, int(cfg.OIDC_MAX_RESPONSE_BYTES)),
        clock_skew_seconds=max(0, min(300, int(cfg.OIDC_CLOCK_SKEW_SECONDS))),
        jwks_cache_ttl_seconds=max(10, int(cfg.OIDC_JWKS_CACHE_TTL_SECONDS)),
        unknown_kid_min_refresh_interval_seconds=max(
            5, int(cfg.OIDC_UNKNOWN_KID_MIN_REFRESH_INTERVAL_SECONDS)
        ),
        auth_transaction_ttl_seconds=max(30, min(900, int(cfg.OIDC_AUTH_TRANSACTION_TTL_SECONDS))),
        auto_provision_users=bool(cfg.OIDC_AUTO_PROVISION_USERS),
        environment=cfg.ENVIRONMENT,
        allow_insecure_http_localhost=bool(cfg.OIDC_ALLOW_INSECURE_HTTP_LOCALHOST),
    )


def fetch_bounded_json(
    url: str,
    *,
    config: OidcProviderConfig,
    method: str = "GET",
    data: dict[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Fetch JSON from a validated, DNS-pinned OIDC endpoint without redirects or proxy bypass."""
    validate_oidc_endpoint_url(
        url,
        environment=config.environment,
        allow_insecure_http_localhost=config.allow_insecure_http_localhost,
        label="provider_request",
    )
    is_dev_or_test = config.environment.lower() in ("development", "test")
    allow_localhost = bool(config.allow_insecure_http_localhost and is_dev_or_test)
    allowed_schemes = ("https", "http") if allow_localhost else ("https",)
    allowed_loopback_hosts: tuple[str, ...] | None = None
    if allow_localhost:
        iss_parsed = urlparse(config.issuer)
        iss_host = (iss_parsed.hostname or "").lower().rstrip(".")
        if iss_host in _LOCALHOST_HOSTS:
            iss_port = iss_parsed.port or (443 if iss_parsed.scheme.lower() == "https" else 80)
            allowed_loopback_hosts = (f"{iss_host}:{iss_port}",)

    try:
        status_code, raw_body, _ = safe_fetch_bytes(
            url,
            method=method,
            allowed_schemes=allowed_schemes,
            allow_localhost_loopback=allow_localhost,
            allowed_loopback_hosts=allowed_loopback_hosts,
            timeout=config.http_timeout_seconds,
            max_response_bytes=config.max_response_bytes,
            data=data,
            transport=transport,
            reject_compressed=True,
        )
    except SSRFBlockedError as exc:
        raise OidcConfigError(f"OIDC provider request blocked: {exc}") from exc
    except httpx.HTTPError as exc:
        raise OidcConfigError("OIDC provider request failed.") from exc

    if status_code >= 400:
        raise OidcConfigError(f"OIDC provider returned HTTP {status_code}.")

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OidcConfigError("OIDC provider returned invalid JSON.") from exc
    if not isinstance(payload, dict):
        raise OidcConfigError("OIDC provider JSON payload must be an object.")
    return payload


def fetch_discovery_metadata(
    config: OidcProviderConfig,
    *,
    transport: httpx.BaseTransport | None = None,
) -> OidcDiscoveryMetadata:
    """Fetch and validate OIDC discovery metadata against the configured issuer."""
    raw = fetch_bounded_json(config.discovery_url, config=config, transport=transport)
    discovered_issuer = str(raw.get("issuer") or "").rstrip("/")
    if discovered_issuer != config.issuer:
        raise OidcConfigError("OIDC discovery issuer does not match configured OIDC_ISSUER.")

    auth_ep = validate_oidc_endpoint_url(
        str(raw.get("authorization_endpoint") or ""),
        environment=config.environment,
        allow_insecure_http_localhost=config.allow_insecure_http_localhost,
        label="authorization_endpoint",
    )
    token_ep = validate_oidc_endpoint_url(
        str(raw.get("token_endpoint") or ""),
        environment=config.environment,
        allow_insecure_http_localhost=config.allow_insecure_http_localhost,
        label="token_endpoint",
    )
    jwks_uri = validate_oidc_endpoint_url(
        str(raw.get("jwks_uri") or ""),
        environment=config.environment,
        allow_insecure_http_localhost=config.allow_insecure_http_localhost,
        label="jwks_uri",
    )
    return OidcDiscoveryMetadata(
        issuer=discovered_issuer,
        authorization_endpoint=auth_ep,
        token_endpoint=token_ep,
        jwks_uri=jwks_uri,
        authorization_response_iss_parameter_supported=bool(
            raw.get("authorization_response_iss_parameter_supported") is True
        ),
    )
