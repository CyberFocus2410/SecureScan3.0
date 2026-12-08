"""Session-scoped capability management (FR-ACC-01, D-11) with default-deny."""
import uuid
from fastapi import Depends, Header, HTTPException, status
from app.auth.session_deps import get_optional_authenticated_principal
from app.authorization.interfaces import AuthenticatedPrincipal
from app.core.errors import UnauthorizedSessionError


def get_session_id(
    principal: AuthenticatedPrincipal | None = Depends(get_optional_authenticated_principal),
    x_session_id: str | None = Header(default=None, alias="X-Session-ID"),
) -> str:
    """
    Require either an authenticated session principal or a valid UUID X-Session-ID header.
    """
    if principal is not None:
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, principal.user_id))
    if not x_session_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication or X-Session-ID header is required.",
        )
    x_session_id = x_session_id.strip()
    try:
        # Validate UUID format
        val = uuid.UUID(x_session_id)
        return str(val)
    except ValueError:
        raise UnauthorizedSessionError("X-Session-ID header must be a valid UUID format.")

