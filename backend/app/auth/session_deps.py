"""FastAPI session cookie, CSRF synchronizer-token, and Origin/Referer dependencies (Phase 02.3)."""
import hmac
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.auth.session_service import (
    SessionSecurityError,
    ValidatedSession,
    sha256_hex,
    validate_authenticated_session,
)
from app.authorization.interfaces import AuthenticatedPrincipal
from app.core.config import Settings, settings
from app.core.db import get_db


def session_cookie_name(cfg: Settings = settings) -> str:
    if cfg.ENVIRONMENT.lower() in ("development", "test"):
        return "securescan_session"
    return "__Host-securescan_session"


def effective_cookie_samesite(cfg: Settings = settings) -> str:
    """Use SameSite=None when production frontend and backend are HTTPS on different hosts."""
    if cfg.ENVIRONMENT.lower() in ("development", "test"):
        return "lax"
    configured = (getattr(cfg, "SESSION_COOKIE_SAMESITE", "lax") or "lax").strip().lower()
    if configured == "none":
        return "none"
    pub = (getattr(cfg, "PUBLIC_APP_URL", "") or "").strip()
    cb = (getattr(cfg, "AUTH_CALLBACK_BASE_URL", "") or "").strip()
    if pub.startswith("https://") and cb.startswith("https://"):
        from urllib.parse import urlparse
        if urlparse(pub).netloc.lower() != urlparse(cb).netloc.lower():
            return "none"
    return "lax"


def set_session_cookie(
    response: Response,
    raw_credential: str,
    *,
    cfg: Settings = settings,
) -> None:
    is_prod_like = cfg.ENVIRONMENT.lower() not in ("development", "test")
    samesite = effective_cookie_samesite(cfg)
    response.set_cookie(
        key=session_cookie_name(cfg),
        value=raw_credential,
        max_age=max(60, int(cfg.SESSION_ABSOLUTE_TTL_SECONDS)),
        httponly=True,
        secure=is_prod_like or samesite == "none",
        samesite=samesite,
        path="/",
    )


def clear_session_cookie(response: Response, *, cfg: Settings = settings) -> None:
    is_prod_like = cfg.ENVIRONMENT.lower() not in ("development", "test")
    samesite = effective_cookie_samesite(cfg)
    response.delete_cookie(
        key=session_cookie_name(cfg),
        path="/",
        httponly=True,
        secure=is_prod_like or samesite == "none",
        samesite=samesite,
    )


def _extract_origin_from_headers(request: Request) -> str | None:
    origin = request.headers.get("origin")
    if origin:
        parsed = urlparse(origin.strip())
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        return None
    referer = request.headers.get("referer")
    if referer:
        parsed = urlparse(referer.strip())
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        return None
    return None


def validate_trusted_origin(request: Request, *, cfg: Settings = settings) -> None:
    """Validate Origin/Referer against configured trusted origins (never trust forwarded headers)."""
    explicit = list(cfg.SESSION_TRUSTED_ORIGINS or []) + list(getattr(cfg, "TRUSTED_FRONTEND_ORIGINS", []) or [])
    is_prod_like = cfg.ENVIRONMENT.lower() not in ("development", "test")
    if explicit:
        raw_origins = explicit
    else:
        raw_origins = [
            o
            for o in (cfg.CORS_ORIGINS or [])
            if not (is_prod_like and (o.startswith("http://localhost") or o.startswith("http://127.0.0.1")))
        ]
    import os
    bound_frontend = os.environ.get("FRONTEND_URL", "").strip()
    if bound_frontend:
        raw_origins = [*raw_origins, bound_frontend]
    trusted = {o.strip().rstrip("/").lower() for o in raw_origins if o and o.strip()}
    req_origin = _extract_origin_from_headers(request)
    if not req_origin or req_origin not in trusted:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Untrusted or missing request Origin.",
        )


def get_validated_session(
    request: Request,
    db: Session = Depends(get_db),
) -> ValidatedSession:
    """Centralized session validation dependency producing ValidatedSession."""
    raw_credential = request.cookies.get(session_cookie_name(settings))
    try:
        return validate_authenticated_session(
            db,
            raw_credential=raw_credential,
            cfg=settings,
            touch_activity=True,
        )
    except SessionSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


def get_authenticated_principal(
    validated: ValidatedSession = Depends(get_validated_session),
) -> AuthenticatedPrincipal:
    """Return AuthenticatedPrincipal derived exclusively from validated server-side session."""
    return validated.principal


def get_optional_authenticated_principal(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthenticatedPrincipal | None:
    """Return AuthenticatedPrincipal when session cookie is present; None for legacy X-Session-ID."""
    raw_credential = request.cookies.get(session_cookie_name(settings))
    if raw_credential is None:
        return None
    try:
        validated = validate_authenticated_session(
            db,
            raw_credential=raw_credential,
            cfg=settings,
            touch_activity=True,
        )
        return validated.principal
    except SessionSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


def get_optional_mutation_principal(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthenticatedPrincipal | None:
    """Enforce CSRF+Origin when session cookie is present on state-changing routes; None otherwise."""
    raw_credential = request.cookies.get(session_cookie_name(settings))
    if raw_credential is None:
        return None
    validated = get_validated_session(request, db)
    validate_trusted_origin(request, cfg=settings)
    csrf_header = (request.headers.get(settings.SESSION_CSRF_HEADER_NAME) or "").strip()
    if not csrf_header:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Missing CSRF token.")
    if not hmac.compare_digest(sha256_hex(csrf_header), validated.session.csrf_token_hash):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token.")
    return validated.principal


def require_csrf_and_origin(
    request: Request,
    validated: ValidatedSession = Depends(get_validated_session),
) -> ValidatedSession:
    """Enforce trusted Origin/Referer AND synchronizer CSRF token for state-changing routes."""
    validate_trusted_origin(request, cfg=settings)
    csrf_header = (request.headers.get(settings.SESSION_CSRF_HEADER_NAME) or "").strip()
    if not csrf_header:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing CSRF token.",
        )
    if not hmac.compare_digest(sha256_hex(csrf_header), validated.session.csrf_token_hash):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token.",
        )
    return validated
