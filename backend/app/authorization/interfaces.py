"""Authentication and authorization interface contracts for Phase 02.2–02.5.

Identity, authorization, and execution capability are strictly separate:
- AuthenticatedPrincipal represents verified identity only (never caller-supplied).
- AuthorizationDecision represents RBAC + tenant/project scope evaluation (Phase 02.4).
- Execution capability remains gated by Phase 01 runtime prerequisites (INV-01).
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from app.authorization.permissions import Permission, PrincipalType


@dataclass(frozen=True)
class SessionReference:
    """Server-side session reference (lifecycle implemented in Phase 02.3)."""

    session_id: str
    issued_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    revoked: bool = False


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified internal identity derived solely from authenticated credentials."""

    user_id: str
    principal_type: PrincipalType = PrincipalType.HUMAN_USER
    issuer: Optional[str] = None
    subject: Optional[str] = None
    session: Optional[SessionReference] = None
    is_active: bool = True


@dataclass(frozen=True)
class OrganizationContext:
    """Verified organization scope for an authorized request."""

    organization_id: str
    membership_id: str
    role_key: str
    membership_status: str


@dataclass(frozen=True)
class ProjectContext:
    """Verified project scope bound to its owning organization."""

    organization_id: str
    project_id: str
    membership_id: Optional[str] = None
    role_key: Optional[str] = None
    membership_status: Optional[str] = None


@dataclass(frozen=True)
class AuthorizationRequest:
    """Typed authorization evaluation request."""

    principal: AuthenticatedPrincipal
    permission: Permission | str
    organization_id: Optional[str] = None
    project_id: Optional[str] = None
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    delegated_permissions: Optional[frozenset[Permission]] = None
    delegator_user_id: Optional[str] = None


@dataclass(frozen=True)
class AuthorizationDecision:
    """Result of evaluating a principal, permission, and target context."""

    allowed: bool
    permission: Permission | str
    reason: str
    principal_id: str
    principal_type: PrincipalType = PrincipalType.HUMAN_USER
    organization_id: Optional[str] = None
    project_id: Optional[str] = None
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    reason_code: str = "DENIED"
    policy_revision: str = "02.4"
    requires_execution_capability: bool = False


@dataclass(frozen=True)
class ServicePrincipal:
    """Non-human service identity for background workers and internal jobs."""

    service_id: str
    role_key: str
    organization_id: Optional[str] = None
    scoped_project_ids: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class AgentCapabilityReference:
    """Bounded capability reference for future Swarm agents (Phase 06)."""

    agent_id: str
    role_key: str
    organization_id: str
    project_id: str
    allowed_permissions: frozenset[Permission] = field(default_factory=frozenset)
    execution_broker_required: bool = True
