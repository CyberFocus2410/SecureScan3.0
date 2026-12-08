"""OIDC Authorization Code + PKCE flow, verified identity resolution, and principal creation (Phase 02.2)."""
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import hmac
import secrets
from typing import Sequence
from urllib.parse import urlencode

import httpx
from sqlalchemy.orm import Session

from app.auth.oidc_config import (
    OidcConfigError,
    OidcProviderConfig,
    fetch_bounded_json,
    fetch_discovery_metadata,
)
from app.auth.oidc_verifier import (
    JwksCache,
    OidcTokenVerificationError,
    VerifiedIdTokenClaims,
    _DEFAULT_JWKS_CACHE,
    verify_id_token,
)
from app.auth.session_service import (
    SessionSecurityError,
    issue_authenticated_session,
)
from app.authorization.interfaces import AuthenticatedPrincipal, SessionReference
from app.authorization.permissions import PrincipalType
from app.core.config import Settings, settings as default_settings
from app.core.security import is_safe_redirect_url
from app.models.platform import OidcAuthTransactionModel, UserModel
from app.services.platform_foundation import (
    FoundationConflictError,
    create_user,
    get_user_by_external_identity,
    link_external_identity,
)


class OidcAuthenticationError(ValueError):
    """Raised when OIDC login initiation, callback, or identity resolution fails."""


@dataclass(frozen=True)
class OidcLoginInitiation:
    """Result of initiating an OIDC Authorization Code + PKCE transaction."""

    authorization_url: str
    client_binding_token: str
    expires_at: datetime


@dataclass(frozen=True)
class OidcCallbackResult:
    """Verified identity principal and durable server-side session produced by OIDC callback."""

    principal: AuthenticatedPrincipal
    return_to: str
    session_id: str
    raw_credential: str
    csrf_token: str
    session_issued: bool = True
    session_status: str = "ACTIVE"


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _pkce_s256_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def initiate_oidc_login(
    db: Session,
    *,
    config: OidcProviderConfig,
    return_to: str | None = None,
    allowed_return_hosts: Sequence[str] = (),
    transport: httpx.BaseTransport | None = None,
) -> OidcLoginInitiation:
    """Create a short-lived single-use OIDC PKCE transaction and return authorization URL."""
    safe_return = "/"
    if return_to is not None:
        if not is_safe_redirect_url(return_to, allowed_hosts=allowed_return_hosts):
            raise OidcAuthenticationError("Invalid or unsafe login return destination.")
        safe_return = return_to.strip()

    try:
        discovery = fetch_discovery_metadata(config, transport=transport)
    except OidcConfigError as exc:
        raise OidcAuthenticationError(f"OIDC provider unavailable: {exc}") from exc

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    pkce_verifier = secrets.token_urlsafe(64)
    client_binding_token = secrets.token_urlsafe(32)
    now = datetime.utcnow()
    expires_at = now + timedelta(seconds=config.auth_transaction_ttl_seconds)

    tx = OidcAuthTransactionModel(
        state_hash=_sha256_hex(state),
        nonce_hash=_sha256_hex(nonce),
        pkce_verifier=pkce_verifier,
        client_binding_hash=_sha256_hex(client_binding_token),
        provider_name=config.provider_name,
        issuer=config.issuer,
        redirect_uri=config.redirect_uri,
        return_to=safe_return,
        status="PENDING",
        expires_at=expires_at,
    )
    db.add(tx)
    db.commit()

    query = urlencode({
        "response_type": "code",
        "client_id": config.client_id,
        "redirect_uri": config.redirect_uri,
        "scope": "openid profile email",
        "state": state,
        "nonce": nonce,
        "code_challenge": _pkce_s256_challenge(pkce_verifier),
        "code_challenge_method": "S256",
    })
    separator = "&" if "?" in discovery.authorization_endpoint else "?"
    return OidcLoginInitiation(
        authorization_url=f"{discovery.authorization_endpoint}{separator}{query}",
        client_binding_token=client_binding_token,
        expires_at=expires_at,
    )


def resolve_verified_identity(
    db: Session,
    *,
    claims: VerifiedIdTokenClaims,
    config: OidcProviderConfig,
) -> UserModel:
    """Resolve an internal UserModel strictly via verified (issuer, subject)."""
    user = get_user_by_external_identity(db, issuer=claims.iss, subject=claims.sub)
    if user is None:
        if not config.auto_provision_users:
            raise OidcAuthenticationError(
                "No provisioned account exists for this verified external identity."
            )
        try:
            user = create_user(
                db,
                display_name=claims.name,
                email=claims.email,
                email_verified=claims.email_verified,
                status="ACTIVE",
            )
            link_external_identity(
                db,
                user_id=user.id,
                provider_name=config.provider_name,
                issuer=claims.iss,
                subject=claims.sub,
                email_at_provider=claims.email,
                email_verified_at_provider=claims.email_verified,
            )
            db.commit()
        except FoundationConflictError:
            db.rollback()
            user = get_user_by_external_identity(db, issuer=claims.iss, subject=claims.sub)
            if user is None:
                raise OidcAuthenticationError("Failed to resolve external identity.")

    if user.status != "ACTIVE":
        raise OidcAuthenticationError(f"User account is not active (status={user.status}).")
    return user


def complete_oidc_callback(
    db: Session,
    *,
    config: OidcProviderConfig,
    code: str | None,
    state: str | None,
    client_binding_token: str | None,
    provider_error: str | None = None,
    provider_error_description: str | None = None,
    jwks_cache: JwksCache = _DEFAULT_JWKS_CACHE,
    transport: httpx.BaseTransport | None = None,
    app_settings: Settings = default_settings,
) -> OidcCallbackResult:
    """Atomically consume OIDC transaction, verify ID token, and build AuthenticatedPrincipal."""
    if provider_error:
        raise OidcAuthenticationError("OIDC provider returned an authentication error.")
    if not code or not state or not client_binding_token:
        raise OidcAuthenticationError("Missing required OIDC callback parameters.")

    state_hash = _sha256_hex(state.strip())
    binding_hash = _sha256_hex(client_binding_token.strip())
    now = datetime.utcnow()

    tx_pre = (
        db.query(OidcAuthTransactionModel)
        .filter(OidcAuthTransactionModel.state_hash == state_hash)
        .first()
    )
    if tx_pre is None or tx_pre.status != "PENDING" or tx_pre.expires_at <= now:
        raise OidcAuthenticationError(
            "OIDC authorization transaction is invalid, expired, or already consumed."
        )
    if tx_pre.intent != "login":
        raise OidcAuthenticationError("Legacy OIDC callback cannot complete an account-linking transaction.")
    pkce_verifier = tx_pre.pkce_verifier

    # Atomic single-use state consumption safe across concurrent workers (scrub verifier)
    updated = (
        db.query(OidcAuthTransactionModel)
        .filter(
            OidcAuthTransactionModel.id == tx_pre.id,
            OidcAuthTransactionModel.status == "PENDING",
            OidcAuthTransactionModel.expires_at > now,
        )
        .update({"status": "CONSUMED", "consumed_at": now, "pkce_verifier": "[CONSUMED]"}, synchronize_session=False)
    )
    db.commit()
    if updated != 1:
        raise OidcAuthenticationError(
            "OIDC authorization transaction is invalid, expired, or already consumed."
        )

    tx = tx_pre
    if not hmac.compare_digest(tx.client_binding_hash, binding_hash):
        raise OidcAuthenticationError("OIDC client context binding verification failed.")
    if tx.issuer != config.issuer or tx.redirect_uri != config.redirect_uri:
        raise OidcAuthenticationError("OIDC transaction configuration mismatch.")

    try:
        discovery = fetch_discovery_metadata(config, transport=transport)
        token_form = {
            "grant_type": "authorization_code",
            "code": code.strip(),
            "redirect_uri": config.redirect_uri,
            "client_id": config.client_id,
            "code_verifier": pkce_verifier,
        }
        if config.client_secret:
            token_form["client_secret"] = config.client_secret
        token_payload = fetch_bounded_json(
            discovery.token_endpoint,
            config=config,
            method="POST",
            data=token_form,
            transport=transport,
        )
    except OidcConfigError as exc:
        raise OidcAuthenticationError(f"OIDC token exchange failed: {exc}") from exc

    id_token = token_payload.get("id_token")
    if not isinstance(id_token, str) or not id_token:
        raise OidcAuthenticationError("OIDC token response missing 'id_token'.")

    try:
        claims = verify_id_token(
            id_token,
            config=config,
            jwks_uri=discovery.jwks_uri,
            expected_nonce_hash=tx.nonce_hash,
            jwks_cache=jwks_cache,
            transport=transport,
        )
    except OidcTokenVerificationError as exc:
        raise OidcAuthenticationError(f"ID token verification failed: {exc}") from exc

    user = resolve_verified_identity(db, claims=claims, config=config)
    try:
        issued = issue_authenticated_session(
            db,
            user=user,
            issuer=claims.iss,
            subject=claims.sub,
            provider_name=config.provider_name,
            cfg=app_settings,
        )
    except SessionSecurityError as exc:
        raise OidcAuthenticationError(f"Session issuance failed: {exc}") from exc

    effective_expiry = min(issued.session.idle_expires_at, issued.session.absolute_expires_at)
    principal = AuthenticatedPrincipal(
        user_id=user.id,
        principal_type=PrincipalType.HUMAN_USER,
        issuer=claims.iss,
        subject=claims.sub,
        session=SessionReference(
            session_id=issued.session.id,
            issued_at=issued.session.created_at,
            expires_at=effective_expiry,
            revoked=False,
        ),
        is_active=True,
    )
    return OidcCallbackResult(
        principal=principal,
        return_to=tx.return_to or "/",
        session_id=issued.session.id,
        raw_credential=issued.raw_credential,
        csrf_token=issued.csrf_token,
        session_issued=True,
        session_status="ACTIVE",
    )
