"""OIDC authentication initiation and callback endpoints (Phase 02.2)."""
from fastapi import APIRouter, Cookie, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.auth.oidc_config import OidcConfigError, load_trusted_oidc_config
from app.auth.oidc_service import (
    OidcAuthenticationError,
    complete_oidc_callback,
    initiate_oidc_login,
)
from app.core.config import settings
from app.core.db import get_db

router = APIRouter(prefix="/auth/oidc", tags=["Authentication"])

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
    session_issued: bool
    session_status: str


@router.get("/login", response_model=OidcLoginResponse)
def oidc_login(
    response: Response,
    return_to: str | None = Query(default="/"),
    db: Session = Depends(get_db),
):
    """Initiate OIDC Authorization Code + PKCE login and bind browser context."""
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


@router.get("/callback", response_model=OidcCallbackResponse)
def oidc_callback(
    response: Response,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    error_description: str | None = Query(default=None),
    binding_token: str | None = Cookie(default=None, alias=_BINDING_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    """Handle OIDC callback, verify ID token, and resolve AuthenticatedPrincipal."""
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
        )
    except (OidcConfigError, OidcAuthenticationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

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
        session_issued=result.session_issued,
        session_status=result.session_status,
    )
