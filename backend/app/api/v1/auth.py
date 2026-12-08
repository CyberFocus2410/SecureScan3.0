"""OIDC authentication and server-side session lifecycle endpoints (Phases 02.2–02.3)."""
from fastapi import APIRouter, Cookie, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.auth.oidc_config import OidcConfigError, load_trusted_oidc_config
from app.auth.oidc_service import (
    OidcAuthenticationError,
    complete_oidc_callback,
    initiate_oidc_login,
)
from app.auth.session_deps import (
    clear_session_cookie,
    get_authenticated_principal,
    get_validated_session,
    require_csrf_and_origin,
    session_cookie_name,
    set_session_cookie,
)
from app.auth.session_service import (
    SessionSecurityError,
    ValidatedSession,
    renew_and_rotate_session,
    revoke_all_user_sessions,
    revoke_session,
)
from app.authorization.interfaces import AuthenticatedPrincipal
from app.core.config import settings
from app.core.db import get_db
from app.models.platform import AuthenticatedSessionModel

router = APIRouter(prefix="/auth", tags=["Authentication"])

_BINDING_COOKIE_NAME = "securescan_oidc_bind"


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

    response.set_cookie(
        key=_BINDING_COOKIE_NAME,
        value=initiation.client_binding_token,
        max_age=config.auth_transaction_ttl_seconds,
        httponly=True,
        secure=settings.ENVIRONMENT.lower() not in ("development", "test"),
        samesite="lax",
    )
    return OidcLoginResponse(
        authorization_url=initiation.authorization_url,
        expires_at=initiation.expires_at.isoformat() + "Z",
    )


@router.get("/oidc/callback", response_model=OidcCallbackResponse)
def oidc_callback(
    response: Response,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    error_description: str | None = Query(default=None),
    binding_token: str | None = Cookie(default=None, alias=_BINDING_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    """Handle OIDC callback, verify ID token, and issue a durable opaque session."""
    response.headers["Cache-Control"] = "no-store"
    response.delete_cookie(key=_BINDING_COOKIE_NAME)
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
    db: Session = Depends(get_db),
):
    """List non-sensitive lifecycle metadata for the authenticated user's own sessions."""
    response.headers["Cache-Control"] = "no-store"
    rows = (
        db.query(AuthenticatedSessionModel)
        .filter(AuthenticatedSessionModel.user_id == validated.principal.user_id)
        .order_by(AuthenticatedSessionModel.created_at.desc())
        .all()
    )
    return [_to_session_status(r) for r in rows]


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
