"""OIDC ID token verification and bounded JWKS cache (Phase 02.2)."""
from dataclasses import dataclass
import hashlib
import hmac
import threading
import time
from typing import Any

import httpx
import jwt
from jwt import PyJWK

from app.auth.oidc_config import OidcConfigError, OidcProviderConfig, fetch_bounded_json


class OidcTokenVerificationError(ValueError):
    """Raised when an OIDC ID token fails cryptographic or claim verification."""


@dataclass(frozen=True)
class VerifiedIdTokenClaims:
    """Verified OIDC ID token claims."""

    iss: str
    sub: str
    aud: str | list[str]
    exp: int
    iat: int
    nonce: str | None
    email: str | None
    email_verified: bool
    name: str | None


class JwksCache:
    """Thread-safe bounded JWKS cache with unknown-kid refresh throttling."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._keys_by_uri: dict[str, tuple[float, dict[str, PyJWK]]] = {}
        self._last_forced_refresh: dict[str, float] = {}

    def clear(self) -> None:
        with self._lock:
            self._keys_by_uri.clear()
            self._last_forced_refresh.clear()

    def get_signing_key(
        self,
        jwks_uri: str,
        kid: str | None,
        *,
        config: OidcProviderConfig,
        transport: httpx.BaseTransport | None = None,
    ) -> PyJWK:
        now = time.monotonic()
        with self._lock:
            cached = self._keys_by_uri.get(jwks_uri)
            if cached is not None:
                fetched_at, key_map = cached
                if (now - fetched_at) < config.jwks_cache_ttl_seconds:
                    if kid and kid in key_map:
                        return key_map[kid]
                    if kid is None and len(key_map) == 1:
                        return next(iter(key_map.values()))
                    last_refresh = self._last_forced_refresh.get(jwks_uri, 0.0)
                    if (now - last_refresh) < config.unknown_kid_min_refresh_interval_seconds:
                        raise OidcTokenVerificationError(
                            "Unknown signing key ID (JWKS refresh throttled)."
                        )

            self._last_forced_refresh[jwks_uri] = now

        # Fetch outside lock? Keep simple & serialized per URI under lock to prevent stampede
        try:
            jwks_payload = fetch_bounded_json(jwks_uri, config=config, transport=transport)
        except OidcConfigError as exc:
            raise OidcTokenVerificationError("Failed to fetch trusted JWKS.") from exc

        raw_keys = jwks_payload.get("keys")
        if not isinstance(raw_keys, list) or not raw_keys:
            raise OidcTokenVerificationError("JWKS response contains no signing keys.")

        parsed_map: dict[str, PyJWK] = {}
        for idx, jwk_dict in enumerate(raw_keys[:32]):
            if not isinstance(jwk_dict, dict):
                continue
            if jwk_dict.get("kty") not in ("RSA", "EC", "OKP"):
                continue
            if jwk_dict.get("use") not in (None, "sig"):
                continue
            try:
                jwk_obj = PyJWK.from_dict(jwk_dict)
            except Exception as exc:
                import logging
                logging.getLogger(__name__).debug("Skipping malformed JWK entry at index %d: %s", idx, exc)
                continue
            key_id = str(jwk_dict.get("kid") or f"__unnamed_{idx}")
            parsed_map[key_id] = jwk_obj

        if not parsed_map:
            raise OidcTokenVerificationError("No valid signing keys found in JWKS.")

        with self._lock:
            self._keys_by_uri[jwks_uri] = (time.monotonic(), parsed_map)

        if kid:
            if kid not in parsed_map:
                raise OidcTokenVerificationError("Signing key ID not found in trusted JWKS.")
            return parsed_map[kid]
        if len(parsed_map) == 1:
            return next(iter(parsed_map.values()))
        raise OidcTokenVerificationError("Token missing 'kid' header for multi-key JWKS.")


_DEFAULT_JWKS_CACHE = JwksCache()


def verify_id_token(
    id_token: str,
    *,
    config: OidcProviderConfig,
    jwks_uri: str,
    expected_nonce: str | None = None,
    expected_nonce_hash: str | None = None,
    jwks_cache: JwksCache = _DEFAULT_JWKS_CACHE,
    transport: httpx.BaseTransport | None = None,
) -> VerifiedIdTokenClaims:
    """Verify an OIDC ID token signature, headers, and mandatory claims."""
    if not id_token or not isinstance(id_token, str):
        raise OidcTokenVerificationError("ID token must be a non-empty string.")

    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as exc:
        raise OidcTokenVerificationError("Malformed JWT header.") from exc

    alg = str(header.get("alg") or "")
    if alg.lower() == "none" or alg not in config.allowed_algorithms:
        raise OidcTokenVerificationError(f"Unsupported or disallowed signing algorithm '{alg}'.")

    # Reject inline/remote header key injection vectors
    for forbidden_header in ("jku", "x5u", "jwk"):
        if forbidden_header in header:
            raise OidcTokenVerificationError(f"Forbidden JWT header '{forbidden_header}' present.")

    # Reject RFC 9068 access tokens presented as ID tokens
    typ = str(header.get("typ") or "").lower()
    if typ in ("at+jwt", "application/at+jwt"):
        raise OidcTokenVerificationError("Access token cannot be presented as an ID token.")

    kid = header.get("kid")
    signing_key = jwks_cache.get_signing_key(
        jwks_uri,
        str(kid) if kid is not None else None,
        config=config,
        transport=transport,
    )

    try:
        claims: dict[str, Any] = jwt.decode(
            id_token,
            key=signing_key.key,
            algorithms=list(config.allowed_algorithms),
            issuer=config.issuer,
            audience=config.client_id,
            leeway=config.clock_skew_seconds,
            options={
                "require": ["exp", "iat", "sub", "iss", "aud"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_nbf": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
    except jwt.PyJWTError as exc:
        raise OidcTokenVerificationError(f"ID token verification failed: {exc}") from exc

    sub = str(claims.get("sub") or "").strip()
    if not sub:
        raise OidcTokenVerificationError("ID token missing required 'sub' claim.")

    # Validate azp when multiple audiences are present or azp is explicitly set
    aud_claim = claims.get("aud")
    azp = claims.get("azp")
    if isinstance(aud_claim, list) and len(aud_claim) > 1:
        if azp != config.client_id:
            raise OidcTokenVerificationError("ID token 'azp' does not match configured client_id.")
    elif azp is not None and azp != config.client_id:
        raise OidcTokenVerificationError("ID token 'azp' does not match configured client_id.")

    # Nonce must be present and match transaction nonce
    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or not token_nonce:
        raise OidcTokenVerificationError("ID token missing required 'nonce' claim.")
    if expected_nonce_hash is not None:
        expected_hash = expected_nonce_hash
    elif expected_nonce is not None:
        expected_hash = hashlib.sha256(expected_nonce.encode("utf-8")).hexdigest()
    else:
        raise OidcTokenVerificationError("Expected nonce or nonce hash is required.")
    actual_hash = hashlib.sha256(token_nonce.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(actual_hash, expected_hash):
        raise OidcTokenVerificationError("ID token 'nonce' mismatch.")

    raw_email = claims.get("email")
    email = str(raw_email).strip().lower() if isinstance(raw_email, str) and raw_email.strip() else None

    return VerifiedIdTokenClaims(
        iss=str(claims["iss"]),
        sub=sub,
        aud=aud_claim,
        exp=int(claims["exp"]),
        iat=int(claims["iat"]),
        nonce=token_nonce,
        email=email,
        email_verified=claims.get("email_verified") is True,
        name=str(claims["name"]).strip() if isinstance(claims.get("name"), str) else None,
    )
