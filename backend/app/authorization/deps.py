"""Reusable FastAPI authorization dependencies (Phase 02.4)."""
from fastapi import Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth.session_deps import get_authenticated_principal
from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationDecision, AuthorizationRequest
from app.authorization.permissions import Permission
from app.core.db import get_db


def require_org_permission(
    permission: Permission,
    *,
    not_found_on_deny: bool = True,
):
    """FastAPI dependency enforcing an organization-scoped permission."""

    def _dependency(
        org_id: str,
        principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
        db: Session = Depends(get_db),
    ) -> AuthorizationDecision:
        try:
            return require_authorized(
                db,
                AuthorizationRequest(
                    principal=principal,
                    permission=permission,
                    organization_id=org_id,
                    resource_type="organization",
                    resource_id=org_id,
                ),
                not_found_on_deny=not_found_on_deny,
            )
        except AuthorizationDeniedError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail="Resource not found." if exc.status_code == 404 else "Forbidden.",
            ) from exc

    return _dependency
