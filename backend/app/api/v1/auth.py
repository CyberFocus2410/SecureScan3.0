"""OIDC authentication and server-side session lifecycle endpoints (Phases 02.2–02.3)."""
from datetime import datetime, timedelta
from fastapi import APIRouter, Cookie, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.auth.multi_provider_service import (
    MultiProviderAuthError,
    complete_provider_callback,
    initiate_provider_login,
    unlink_user_identity,
)
from app.auth.oidc_config import OidcConfigError, load_trusted_oidc_config
from app.auth.oidc_service import (
    OidcAuthenticationError,
    complete_oidc_callback,
    initiate_oidc_login,
)
from app.auth.providers import list_public_providers
from app.auth.session_deps import (
    clear_session_cookie,
    effective_cookie_samesite,
    get_authenticated_principal,
    get_validated_session,
    require_csrf_and_origin,
    session_cookie_name,
    set_session_cookie,
    validate_trusted_origin,
)
from app.auth.session_service import (
    SessionSecurityError,
    ValidatedSession,
    renew_and_rotate_session,
    revoke_all_user_sessions,
    revoke_session,
    rotate_csrf_token,
    validate_authenticated_session,
)
from app.authorization.interfaces import AuthenticatedPrincipal
from app.core.config import settings
from app.core.db import get_db
from app.models.platform import AuthenticatedSessionModel, ExternalIdentityModel

router = APIRouter(prefix="/auth", tags=["Authentication"])

_BINDING_COOKIE_NAME = "securescan_oidc_bind"


def _binding_cookie_name(cfg=settings) -> str:
    return "__Host-securescan_oidc_bind" if cfg.ENVIRONMENT.lower() not in ("development", "test") else _BINDING_COOKIE_NAME


def _set_binding_cookie(response: Response, token: str, *, max_age: int) -> None:
    is_prod = settings.ENVIRONMENT.lower() not in ("development", "test")
    samesite = effective_cookie_samesite(settings)
    response.set_cookie(
        key=_binding_cookie_name(settings),
        value=token,
        max_age=max_age,
        httponly=True,
        secure=is_prod or samesite == "none",
        samesite=samesite,
        path="/",
    )


def _delete_binding_cookie(response: Response) -> None:
    is_prod = settings.ENVIRONMENT.lower() not in ("development", "test")
    samesite = effective_cookie_samesite(settings)
    response.delete_cookie(
        key=_binding_cookie_name(settings),
        path="/",
        secure=is_prod or samesite == "none",
        httponly=True,
        samesite=samesite,
    )


class OidcLoginResponse(BaseModel):
    authorization_url: str
    expires_at: str


class AuthenticatedPrincipalSummary(BaseModel):
    user_id: str
    principal_type: str
    issuer: str | None
    subject: str | None
    is_active: bool


class OidcCallbackResponse(BaseModel):
    authenticated: bool
    principal: AuthenticatedPrincipalSummary
    return_to: str
    session_id: str
    csrf_token: str
    session_issued: bool
    session_status: str


class SessionStatusResponse(BaseModel):
    session_id: str
    user_id: str
    status: str
    auth_provider: str = "oidc"
    rotation_count: int
    created_at: str
    last_activity_at: str
    idle_expires_at: str
    absolute_expires_at: str


class SessionRenewResponse(BaseModel):
    session: SessionStatusResponse
    csrf_token: str


class SessionRevokeResponse(BaseModel):
    revoked: bool
    revoked_count: int = 1


def _to_session_status(session) -> SessionStatusResponse:
    return SessionStatusResponse(
        session_id=session.id,
        user_id=session.user_id,
        status=session.status,
        auth_provider=getattr(session, "auth_provider", "oidc") or "oidc",
        rotation_count=session.rotation_count,
        created_at=session.created_at.isoformat() + "Z",
        last_activity_at=session.last_activity_at.isoformat() + "Z",
        idle_expires_at=session.idle_expires_at.isoformat() + "Z",
        absolute_expires_at=session.absolute_expires_at.isoformat() + "Z",
    )


class ProviderMetadataResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider_id: str
    display_name: str
    category: str
    enabled: bool
    configured: bool
    visible: bool
    login_path: str
    description: str


class LinkedIdentityItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    identity_id: str
    provider_name: str
    issuer: str
    subject: str
    email_at_provider: str | None = None
    email_verified_at_provider: bool = False
    created_at: str


class IdentityUnlinkResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    unlinked: bool
    identity_id: str


@router.get("/providers", response_model=list[ProviderMetadataResponse])
def get_auth_providers(response: Response):
    """Return safe public metadata for enabled/configured/visible auth providers."""
    response.headers["Cache-Control"] = "no-store"
    return [
        ProviderMetadataResponse(
            provider_id=p.provider_id,
            display_name=p.display_name,
            category=p.category,
            enabled=p.enabled,
            configured=p.configured,
            visible=p.visible,
            login_path=p.login_path,
            description=p.description,
        )
        for p in list_public_providers(settings)
    ]


@router.get("/identities", response_model=list[LinkedIdentityItem])
def list_linked_identities(
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """List external identities linked to the currently authenticated user."""
    response.headers["Cache-Control"] = "no-store"
    rows = (
        db.query(ExternalIdentityModel)
        .filter(ExternalIdentityModel.user_id == principal.user_id)
        .order_by(ExternalIdentityModel.created_at.asc(), ExternalIdentityModel.id)
        .offset(offset).limit(limit)
        .all()
    )
    return [
        LinkedIdentityItem(
            identity_id=r.id,
            provider_name=r.provider_name,
            issuer=r.issuer,
            subject=r.subject,
            email_at_provider=r.email_at_provider,
            email_verified_at_provider=bool(r.email_verified_at_provider),
            created_at=r.created_at.isoformat() + "Z",
        )
        for r in rows
    ]


def _require_recent_auth(validated: ValidatedSession) -> None:
    """Require recent interactive authentication (<= 15 min) for sensitive account-linking ops."""
    now = datetime.utcnow()
    if (now - validated.session.created_at) > timedelta(minutes=15):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Recent authentication required for identity linking operations.",
        )


@router.post(
    "/identities/{provider}/link",
    response_model=OidcLoginResponse,
    dependencies=[Depends(require_csrf_and_origin)],
)
def start_identity_link(
    provider: str,
    response: Response,
    return_to: str | None = Query(default="/workspace"),
    validated: ValidatedSession = Depends(get_validated_session),
    db: Session = Depends(get_db),
):
    """Initiate single-use CSRF-protected external identity linking for the active user."""
    response.headers["Cache-Control"] = "no-store"
    _require_recent_auth(validated)
    try:
        initiation = initiate_provider_login(
            db,
            settings=settings,
            provider_id=provider,
            return_to=return_to,
            intent="link",
            linking_user_id=validated.principal.user_id,
            allowed_return_hosts=settings.OIDC_ALLOWED_RETURN_HOSTS,
        )
    except MultiProviderAuthError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    _set_binding_cookie(
        response,
        initiation.client_binding_token,
        max_age=int(settings.OIDC_AUTH_TRANSACTION_TTL_SECONDS),
    )
    return OidcLoginResponse(
        authorization_url=initiation.authorization_url,
        expires_at=initiation.expires_at.isoformat() + "Z",
    )


@router.post(
    "/identities/{identity_id}/unlink",
    response_model=IdentityUnlinkResponse,
    dependencies=[Depends(require_csrf_and_origin)],
)
def unlink_identity(
    identity_id: str,
    response: Response,
    validated: ValidatedSession = Depends(get_validated_session),
    db: Session = Depends(get_db),
):
    """Unlink a secondary external identity while preserving at least one usable method."""
    response.headers["Cache-Control"] = "no-store"
    _require_recent_auth(validated)
    try:
        unlink_user_identity(db, user_id=validated.principal.user_id, identity_id=identity_id)
    except MultiProviderAuthError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return IdentityUnlinkResponse(unlinked=True, identity_id=identity_id)


@router.get("/oidc/login", response_model=OidcLoginResponse)
def oidc_login(
    response: Response,
    return_to: str | None = Query(default="/"),
    db: Session = Depends(get_db),
):
    """Initiate OIDC Authorization Code + PKCE login and bind browser context."""
    response.headers["Cache-Control"] = "no-store"
    try:
        config = load_trusted_oidc_config(settings)
        initiation = initiate_oidc_login(
            db,
            config=config,
            return_to=return_to,
            allowed_return_hosts=settings.OIDC_ALLOWED_RETURN_HOSTS,
        )
    except (OidcConfigError, OidcAuthenticationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    _set_binding_cookie(
        response,
        initiation.client_binding_token,
        max_age=config.auth_transaction_ttl_seconds,
    )
    return OidcLoginResponse(
        authorization_url=initiation.authorization_url,
        expires_at=initiation.expires_at.isoformat() + "Z",
    )


@router.get("/oidc/callback", response_model=OidcCallbackResponse)
def oidc_callback(
    request: Request,
    response: Response,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    error_description: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    """Handle OIDC callback, verify ID token, and issue a durable opaque session."""
    response.headers["Cache-Control"] = "no-store"
    binding_token = request.cookies.get(_binding_cookie_name(settings)) or request.cookies.get(_BINDING_COOKIE_NAME)
    _delete_binding_cookie(response)
    try:
        config = load_trusted_oidc_config(settings)
        result = complete_oidc_callback(
            db,
            config=config,
            code=code,
            state=state,
            client_binding_token=binding_token,
            provider_error=error,
            provider_error_description=error_description,
            app_settings=settings,
        )
    except (OidcConfigError, OidcAuthenticationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    set_session_cookie(response, result.raw_credential, cfg=settings)
    return OidcCallbackResponse(
        authenticated=True,
        principal=AuthenticatedPrincipalSummary(
            user_id=result.principal.user_id,
            principal_type=result.principal.principal_type.value,
            issuer=result.principal.issuer,
            subject=result.principal.subject,
            is_active=result.principal.is_active,
        ),
        return_to=result.return_to,
        session_id=result.session_id,
        csrf_token=result.csrf_token,
        session_issued=result.session_issued,
        session_status=result.session_status,
    )


@router.get("/me", response_model=AuthenticatedPrincipalSummary)
def get_current_identity(
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
):
    """Return the verified AuthenticatedPrincipal for the current session."""
    response.headers["Cache-Control"] = "no-store"
    return AuthenticatedPrincipalSummary(
        user_id=principal.user_id,
        principal_type=principal.principal_type.value,
        issuer=principal.issuer,
        subject=principal.subject,
        is_active=principal.is_active,
    )


@router.get("/session", response_model=SessionStatusResponse)
def get_current_session_status(
    response: Response,
    validated: ValidatedSession = Depends(get_validated_session),
):
    """Return non-sensitive lifecycle metadata for the current session."""
    response.headers["Cache-Control"] = "no-store"
    return _to_session_status(validated.session)


@router.get("/sessions", response_model=list[SessionStatusResponse])
def list_own_sessions(
    response: Response,
    validated: ValidatedSession = Depends(get_validated_session),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """List non-sensitive lifecycle metadata for the authenticated user's own sessions."""
    response.headers["Cache-Control"] = "no-store"
    rows = (
        db.query(AuthenticatedSessionModel)
        .filter(AuthenticatedSessionModel.user_id == validated.principal.user_id)
        .order_by(AuthenticatedSessionModel.created_at.desc(), AuthenticatedSessionModel.id)
        .offset(offset).limit(limit)
        .all()
    )
    return [_to_session_status(r) for r in rows]


class CsrfRefreshResponse(BaseModel):
    csrf_token: str


@router.post("/csrf/refresh", response_model=CsrfRefreshResponse)
def refresh_csrf_token(
    request: Request,
    response: Response,
    validated: ValidatedSession = Depends(get_validated_session),
    db: Session = Depends(get_db),
):
    """Restore a fresh in-memory CSRF token on page reload for an Origin-verified active session."""
    response.headers["Cache-Control"] = "no-store"
    validate_trusted_origin(request, cfg=settings)
    try:
        token = rotate_csrf_token(db, session=validated.session)
    except SessionSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return CsrfRefreshResponse(csrf_token=token)


@router.post("/session/renew", response_model=SessionRenewResponse)
def renew_current_session(
    request: Request,
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Atomically rotate session credential and CSRF token."""
    response.headers["Cache-Control"] = "no-store"
    raw_credential = request.cookies.get(session_cookie_name(settings))
    try:
        rotated = renew_and_rotate_session(db, raw_credential=raw_credential, cfg=settings)
    except SessionSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    set_session_cookie(response, rotated.raw_credential, cfg=settings)
    return SessionRenewResponse(
        session=_to_session_status(rotated.session),
        csrf_token=rotated.csrf_token,
    )


@router.post("/logout", response_model=SessionRevokeResponse)
def logout_current_session(
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Revoke the current session server-side and clear the session cookie."""
    response.headers["Cache-Control"] = "no-store"
    try:
        revoked = revoke_session(
            db,
            session_id=validated.session.id,
            actor_user_id=validated.user.id,
            reason="user_logout",
            event_type="LOGOUT",
        )
    except SessionSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    clear_session_cookie(response, cfg=settings)
    return SessionRevokeResponse(revoked=revoked, revoked_count=1 if revoked else 0)


@router.post("/sessions/revoke-all", response_model=SessionRevokeResponse)
def revoke_all_own_sessions(
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Revoke all active sessions belonging to the authenticated user."""
    response.headers["Cache-Control"] = "no-store"
    try:
        count = revoke_all_user_sessions(
            db,
            user_id=validated.user.id,
            reason="user_revoked_all",
        )
    except SessionSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    clear_session_cookie(response, cfg=settings)
    return SessionRevokeResponse(revoked=count > 0, revoked_count=count)


@router.post("/sessions/{session_id}/revoke", response_model=SessionRevokeResponse)
def revoke_specific_own_session(
    session_id: str,
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Revoke a specific session owned by the authenticated user."""
    response.headers["Cache-Control"] = "no-store"
    try:
        revoked = revoke_session(
            db,
            session_id=session_id,
            actor_user_id=validated.user.id,
            reason="user_revoked_session",
            event_type="REVOKED",
        )
    except SessionSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    if session_id == validated.session.id:
        clear_session_cookie(response, cfg=settings)
    return SessionRevokeResponse(revoked=revoked, revoked_count=1 if revoked else 0)


@router.get("/{provider}/login", response_model=OidcLoginResponse)
def provider_login(
    provider: str,
    response: Response,
    return_to: str | None = Query(default="/"),
    db: Session = Depends(get_db),
):
    """Initiate multi-provider Authorization Code + PKCE login for a configured provider."""
    response.headers["Cache-Control"] = "no-store"
    try:
        initiation = initiate_provider_login(
            db,
            settings=settings,
            provider_id=provider,
            return_to=return_to,
            intent="login",
            allowed_return_hosts=settings.OIDC_ALLOWED_RETURN_HOSTS,
        )
    except MultiProviderAuthError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    _set_binding_cookie(
        response,
        initiation.client_binding_token,
        max_age=int(settings.OIDC_AUTH_TRANSACTION_TTL_SECONDS),
    )
    return OidcLoginResponse(
        authorization_url=initiation.authorization_url,
        expires_at=initiation.expires_at.isoformat() + "Z",
    )


@router.get("/{provider}/callback", response_model=OidcCallbackResponse)
def provider_callback(
    provider: str,
    request: Request,
    response: Response,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    iss: str | None = Query(default=None),
    error: str | None = Query(default=None),
    error_description: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    """Handle multi-provider callback, verify identity, and issue durable opaque session."""
    response.headers["Cache-Control"] = "no-store"
    binding_token = request.cookies.get(_binding_cookie_name(settings)) or request.cookies.get(_BINDING_COOKIE_NAME)
    _delete_binding_cookie(response)
    if error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Identity provider returned error '{error}': {error_description or 'access denied'}",
        )
    current_user_id: str | None = None
    recent_auth_ok = False
    raw_session_cred = request.cookies.get(session_cookie_name(settings))
    if raw_session_cred:
        try:
            active_sess = validate_authenticated_session(
                db,
                raw_credential=raw_session_cred,
                cfg=settings,
                touch_activity=False,
            )
            current_user_id = active_sess.user.id
            recent_auth_ok = (datetime.utcnow() - active_sess.session.created_at) <= timedelta(minutes=15)
        except SessionSecurityError:
            current_user_id = None
            recent_auth_ok = False
    try:
        result = complete_provider_callback(
            db,
            settings=settings,
            provider_id=provider,
            code=code or "",
            state=state or "",
            client_binding_token=binding_token,
            current_user_id=current_user_id,
            recent_auth_ok=recent_auth_ok,
            callback_iss=iss,
            user_agent=request.headers.get("user-agent"),
            source_ip=request.client.host if request.client else None,
        )
    except MultiProviderAuthError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    set_session_cookie(response, result.raw_credential, cfg=settings)
    return OidcCallbackResponse(
        authenticated=True,
        principal=AuthenticatedPrincipalSummary(
            user_id=result.principal.user_id,
            principal_type=result.principal.principal_type.value,
            issuer=result.principal.issuer,
            subject=result.principal.subject,
            is_active=result.principal.is_active,
        ),
        return_to=result.return_to,
        session_id=result.session_id,
        csrf_token=result.csrf_token,
        session_issued=result.session_issued,
        session_status=result.session_status,
    )
