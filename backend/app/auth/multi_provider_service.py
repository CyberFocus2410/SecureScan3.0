"""Unified multi-provider login, callback, provisioning, and secure account-linking service."""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import hmac
import secrets
from typing import Sequence

import httpx
from sqlalchemy.orm import Session

from app.auth.oidc_verifier import JwksCache, _DEFAULT_JWKS_CACHE
from app.auth.providers import (
    AuthProviderError,
    VerifiedExternalIdentity,
    get_provider,
)
from app.auth.session_service import issue_authenticated_session
from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.permissions import PrincipalType
from app.core.config import Settings
from app.core.security import is_safe_redirect_url
from app.models.platform import (
    AuthorizationAuditEventModel,
    ExternalIdentityModel,
    OidcAuthTransactionModel,
    UserModel,
)
from app.services.platform_foundation import (
    FoundationConflictError,
    create_user,
    get_user_by_external_identity,
    link_external_identity,
)


class MultiProviderAuthError(ValueError):
    """Raised when multi-provider initiation, callback, or linking fails."""


@dataclass(frozen=True)
class ProviderLoginInitiation:
    authorization_url: str
    client_binding_token: str
    expires_at: datetime
    provider_id: str


@dataclass(frozen=True)
class ProviderCallbackResult:
    principal: AuthenticatedPrincipal
    return_to: str
    session_id: str
    raw_credential: str
    csrf_token: str
    provider_id: str
    intent: str
    is_new_user: bool = False
    session_issued: bool = True
    session_status: str = "ACTIVE"


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _pkce_s256_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def initiate_provider_login(
    db: Session,
    *,
    settings: Settings,
    provider_id: str,
    return_to: str | None = "/",
    intent: str = "login",
    linking_user_id: str | None = None,
    allowed_return_hosts: Sequence[str] = (),
    transport: httpx.BaseTransport | None = None,
) -> ProviderLoginInitiation:
    """Create a single-use, provider-bound PKCE/state transaction for login or account linking."""
    if intent not in ("login", "link"):
        raise MultiProviderAuthError("Invalid authentication intent.")
    if intent == "link" and not linking_user_id:
        raise MultiProviderAuthError("Authenticated user required for account linking.")

    safe_return = "/"
    if return_to is not None:
        if not is_safe_redirect_url(return_to, allowed_hosts=allowed_return_hosts):
            raise MultiProviderAuthError("Invalid or unsafe post-login redirect destination.")
        safe_return = return_to.strip()

    try:
        adapter = get_provider(provider_id)
        if not adapter.is_enabled(settings) or not adapter.is_configured(settings):
            raise AuthProviderError(f"Provider '{provider_id}' is disabled or not configured.")
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        pkce_verifier = secrets.token_urlsafe(64)
        code_challenge = _pkce_s256_challenge(pkce_verifier)
        auth_url = adapter.build_authorization_url(
            settings,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            transport=transport,
        )
    except AuthProviderError as exc:
        raise MultiProviderAuthError(str(exc)) from exc

    client_binding_token = secrets.token_urlsafe(32)
    now = datetime.utcnow()
    ttl = int(settings.OIDC_AUTH_TRANSACTION_TTL_SECONDS)
    expires_at = now + timedelta(seconds=ttl)

    tx = OidcAuthTransactionModel(
        state_hash=_sha256_hex(state),
        nonce_hash=_sha256_hex(nonce),
        pkce_verifier=pkce_verifier,
        client_binding_hash=_sha256_hex(client_binding_token),
        provider_name=adapter.provider_id.value,
        issuer=adapter.issuer_value(settings),
        redirect_uri=adapter.redirect_uri_value(settings),
        return_to=safe_return,
        status="PENDING",
        intent=intent,
        linking_user_id=linking_user_id,
        code_challenge_method="S256",
        expires_at=expires_at,
    )
    db.add(tx)
    db.commit()

    return ProviderLoginInitiation(
        authorization_url=auth_url,
        client_binding_token=client_binding_token,
        expires_at=expires_at,
        provider_id=adapter.provider_id.value,
    )


def _record_identity_audit(
    db: Session,
    *,
    user_id: str,
    event_type: str,
    provider_id: str,
    issuer: str,
    subject: str,
    outcome: str = "ALLOW",
) -> None:
    db.add(
        AuthorizationAuditEventModel(
            actor_user_id=user_id,
            principal_type=PrincipalType.HUMAN_USER.value,
            permission=event_type[:64],
            decision=outcome,
            reason_code=f"{event_type}:{provider_id}"[:64],
            resource_type="external_identity",
            resource_id=f"{provider_id}:{subject}"[:64],
        )
    )


def complete_provider_callback(
    db: Session,
    *,
    settings: Settings,
    provider_id: str,
    code: str,
    state: str,
    client_binding_token: str | None,
    current_user_id: str | None = None,
    recent_auth_ok: bool = False,
    callback_iss: str | None = None,
    jwks_cache: JwksCache = _DEFAULT_JWKS_CACHE,
    transport: httpx.BaseTransport | None = None,
    user_agent: str | None = None,
    source_ip: str | None = None,
) -> ProviderCallbackResult:
    """Verify state, browser binding, provider identity, and issue session (or link identity)."""
    if not code or not state or not client_binding_token:
        raise MultiProviderAuthError("Missing authentication code, state, or browser binding.")

    try:
        adapter = get_provider(provider_id)
    except AuthProviderError as exc:
        raise MultiProviderAuthError(str(exc)) from exc

    state_hash = _sha256_hex(state)
    tx = (
        db.query(OidcAuthTransactionModel)
        .filter(OidcAuthTransactionModel.state_hash == state_hash)
        .first()
    )
    if tx is None:
        raise MultiProviderAuthError("Invalid or unknown authentication state.")

    if tx.status != "PENDING":
        raise MultiProviderAuthError("Authentication transaction has already been consumed.")

    now = datetime.utcnow()
    # Prevent provider mix-up attacks: transaction provider MUST match callback provider
    if tx.provider_name != adapter.provider_id.value:
        db.query(OidcAuthTransactionModel).filter(
            OidcAuthTransactionModel.id == tx.id,
            OidcAuthTransactionModel.status == "PENDING",
        ).update({"status": "FAILED", "consumed_at": now, "pkce_verifier": "[CONSUMED]"}, synchronize_session=False)
        db.commit()
        raise MultiProviderAuthError("Provider mix-up rejected: callback provider does not match transaction.")

    # RFC 9207: verify iss query param if supplied by the authorization server
    if callback_iss is not None and callback_iss.strip().rstrip("/") != tx.issuer.rstrip("/"):
        db.query(OidcAuthTransactionModel).filter(
            OidcAuthTransactionModel.id == tx.id,
            OidcAuthTransactionModel.status == "PENDING",
        ).update({"status": "FAILED", "consumed_at": now, "pkce_verifier": "[CONSUMED]"}, synchronize_session=False)
        db.commit()
        raise MultiProviderAuthError("Provider mix-up rejected: callback 'iss' parameter mismatch.")

    if tx.expires_at <= now:
        db.query(OidcAuthTransactionModel).filter(
            OidcAuthTransactionModel.id == tx.id,
            OidcAuthTransactionModel.status == "PENDING",
        ).update({"status": "EXPIRED", "consumed_at": now, "pkce_verifier": "[CONSUMED]"}, synchronize_session=False)
        db.commit()
        raise MultiProviderAuthError("Authentication transaction has expired.")

    if not hmac.compare_digest(tx.client_binding_hash, _sha256_hex(client_binding_token)):
        db.query(OidcAuthTransactionModel).filter(
            OidcAuthTransactionModel.id == tx.id,
            OidcAuthTransactionModel.status == "PENDING",
        ).update({"status": "FAILED", "consumed_at": now, "pkce_verifier": "[CONSUMED]"}, synchronize_session=False)
        db.commit()
        raise MultiProviderAuthError("Browser binding mismatch.")

    if tx.intent == "link":
        if (
            not current_user_id
            or not tx.linking_user_id
            or not hmac.compare_digest(current_user_id, tx.linking_user_id)
        ):
            raise MultiProviderAuthError("Active authenticated session for the linking user is required.")
        if not recent_auth_ok:
            raise MultiProviderAuthError("Recent authentication required to complete account linking.")

    pkce_verifier = tx.pkce_verifier
    # Atomically consume transaction BEFORE network exchange and scrub pkce_verifier
    updated = (
        db.query(OidcAuthTransactionModel)
        .filter(
            OidcAuthTransactionModel.id == tx.id,
            OidcAuthTransactionModel.status == "PENDING",
        )
        .update({"status": "CONSUMED", "consumed_at": now, "pkce_verifier": "[CONSUMED]"}, synchronize_session=False)
    )
    db.commit()
    if updated != 1:
        raise MultiProviderAuthError("Authentication transaction replay rejected.")

    try:
        verified: VerifiedExternalIdentity = adapter.exchange_and_verify(
            settings,
            code=code,
            code_verifier=pkce_verifier,
            expected_nonce_hash=tx.nonce_hash,
            redirect_uri=tx.redirect_uri,
            jwks_cache=jwks_cache,
            transport=transport,
        )
    except AuthProviderError as exc:
        raise MultiProviderAuthError(str(exc)) from exc

    if verified.issuer != tx.issuer:
        raise MultiProviderAuthError("Verified issuer mismatch against transaction.")

    existing_user = get_user_by_external_identity(db, issuer=verified.issuer, subject=verified.subject)
    is_new_user = False

    if tx.intent == "link":
        if not tx.linking_user_id:
            raise MultiProviderAuthError("Missing target user for account linking.")
        target_user = db.query(UserModel).filter(UserModel.id == tx.linking_user_id).first()
        if target_user is None or target_user.status != "ACTIVE":
            raise MultiProviderAuthError("Target user account is missing or inactive.")
        if existing_user is not None:
            if existing_user.id == target_user.id:
                user = target_user
            else:
                _record_identity_audit(
                    db,
                    user_id=target_user.id,
                    event_type="identity:link_denied_conflict",
                    provider_id=adapter.provider_id.value,
                    issuer=verified.issuer,
                    subject=verified.subject,
                    outcome="DENY",
                )
                db.commit()
                raise MultiProviderAuthError("External identity is already linked to another user account.")
        else:
            try:
                link_external_identity(
                    db,
                    user_id=target_user.id,
                    provider_name=adapter.provider_id.value,
                    issuer=verified.issuer,
                    subject=verified.subject,
                    email_at_provider=verified.email,
                    email_verified_at_provider=verified.email_verified,
                )
            except FoundationConflictError as exc:
                raise MultiProviderAuthError("External identity conflict during linking.") from exc
            _record_identity_audit(
                db,
                user_id=target_user.id,
                event_type="identity:linked",
                provider_id=adapter.provider_id.value,
                issuer=verified.issuer,
                subject=verified.subject,
            )
            user = target_user
    else:
        if existing_user is not None:
            if existing_user.status != "ACTIVE":
                raise MultiProviderAuthError(f"User account is '{existing_user.status}' and cannot sign in.")
            user = existing_user
        else:
            if not adapter.auto_provision_enabled(settings):
                raise MultiProviderAuthError(
                    f"Account provisioning is disabled for '{adapter.display_name}'; contact your administrator."
                )
            # Never auto-merge by email; always create a distinct internal UserModel keyed by (issuer, subject)
            try:
                user = create_user(
                    db,
                    display_name=verified.display_name,
                    email=verified.email,
                    email_verified=verified.email_verified,
                    status="ACTIVE",
                )
                link_external_identity(
                    db,
                    user_id=user.id,
                    provider_name=adapter.provider_id.value,
                    issuer=verified.issuer,
                    subject=verified.subject,
                    email_at_provider=verified.email,
                    email_verified_at_provider=verified.email_verified,
                )
                is_new_user = True
            except FoundationConflictError:
                # Concurrent sign-in race: rollback orphan nested UserModel and re-fetch winner
                db.rollback()
                raced_user = get_user_by_external_identity(db, issuer=verified.issuer, subject=verified.subject)
                if raced_user is None or raced_user.status != "ACTIVE":
                    raise MultiProviderAuthError("Concurrent sign-in conflict; user unavailable.")
                user = raced_user

    session_res = issue_authenticated_session(
        db,
        user=user,
        issuer=verified.issuer,
        subject=verified.subject,
        provider_name=adapter.provider_id.value,
        cfg=settings,
    )
    db.commit()

    principal = AuthenticatedPrincipal(
        user_id=user.id,
        principal_type=PrincipalType.HUMAN_USER,
        issuer=verified.issuer,
        subject=verified.subject,
        is_active=True,
    )
    return ProviderCallbackResult(
        principal=principal,
        return_to=tx.return_to or "/",
        session_id=session_res.session.id,
        raw_credential=session_res.raw_credential,
        csrf_token=session_res.csrf_token,
        provider_id=adapter.provider_id.value,
        intent=tx.intent,
        is_new_user=is_new_user,
    )


def unlink_user_identity(db: Session, *, user_id: str, identity_id: str) -> None:
    """Remove a linked external identity while ensuring at least one usable identity remains."""
    dialect = db.bind.dialect.name if db.bind is not None else ""
    if dialect == "sqlite":
        db.rollback()
        db.query(UserModel).filter(UserModel.id == user_id).update(
            {"updated_at": datetime.utcnow()}, synchronize_session=False
        )
    else:
        db.query(UserModel).filter(UserModel.id == user_id).with_for_update().first()

    identities = (
        db.query(ExternalIdentityModel)
        .filter(ExternalIdentityModel.user_id == user_id)
        .all()
    )
    target = next((i for i in identities if i.id == identity_id), None)
    if target is None:
        db.rollback()
        raise MultiProviderAuthError("Linked identity not found.")
    if len(identities) <= 1:
        db.rollback()
        raise MultiProviderAuthError("Cannot unlink your final authentication method.")
    _record_identity_audit(
        db,
        user_id=user_id,
        event_type="identity:unlinked",
        provider_id=target.provider_name,
        issuer=target.issuer,
        subject=target.subject,
    )
    db.delete(target)
    db.flush()
    remaining = (
        db.query(ExternalIdentityModel)
        .filter(ExternalIdentityModel.user_id == user_id)
        .count()
    )
    if remaining < 1:
        db.rollback()
        raise MultiProviderAuthError("Cannot unlink your final authentication method.")
    db.commit()
