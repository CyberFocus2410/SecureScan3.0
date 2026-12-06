"""Authorization domain contracts, permission catalog, and interfaces (Phase 02.1)."""
from app.authorization.permissions import (
    Permission,
    PrincipalType,
    RoleKey,
    ROLE_PERMISSION_CATALOG,
    permissions_for_role,
)
from app.authorization.interfaces import (
    AgentCapabilityReference,
    AuthenticatedPrincipal,
    AuthorizationDecision,
    AuthorizationRequest,
    OrganizationContext,
    ProjectContext,
    ServicePrincipal,
    SessionReference,
)
from app.authorization.engine import (
    AuthorizationDeniedError,
    POLICY_REVISION,
    authorize,
    require_authorized,
)

__all__ = [
    "Permission",
    "PrincipalType",
    "RoleKey",
    "ROLE_PERMISSION_CATALOG",
    "permissions_for_role",
    "AgentCapabilityReference",
    "AuthenticatedPrincipal",
    "AuthorizationDecision",
    "AuthorizationRequest",
    "OrganizationContext",
    "ProjectContext",
    "ServicePrincipal",
    "SessionReference",
    "AuthorizationDeniedError",
    "POLICY_REVISION",
    "authorize",
    "require_authorized",
]
