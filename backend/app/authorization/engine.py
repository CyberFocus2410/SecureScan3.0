"""Centralized default-deny RBAC authorization engine (Phase 02.4)."""
from datetime import datetime
from typing import Optional

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.authorization.interfaces import (
    AuthenticatedPrincipal,
    AuthorizationDecision,
    AuthorizationRequest,
)
from app.authorization.permissions import (
    EXECUTION_GATED_PERMISSIONS,
    HUMAN_ROLE_KEYS,
    ORG_GOVERNANCE_PROJECT_PERMISSIONS,
    PROJECT_SCOPED_PERMISSIONS,
    Permission,
    PrincipalType,
    RoleKey,
    permissions_for_role,
)
from app.core.assessment_execution import execution_capabilities
from app.models.platform import (
    AuthenticatedSessionModel,
    AuthorizationAuditEventModel,
    OrganizationMembershipModel,
    OrganizationModel,
    ProjectMembershipModel,
    ProjectModel,
    UserModel,
)

POLICY_REVISION = "02.4"


class AuthorizationDeniedError(PermissionError):
    """Raised when an authorization check denies access."""

    def __init__(self, decision: AuthorizationDecision, *, status_code: int = 403) -> None:
        super().__init__(decision.reason)
        self.decision = decision
        self.status_code = status_code


def _deny(
    req: AuthorizationRequest,
    *,
    reason_code: str,
    reason: str,
    requires_execution_capability: bool = False,
) -> AuthorizationDecision:
    return AuthorizationDecision(
        allowed=False,
        permission=req.permission,
        reason=reason,
        principal_id=req.principal.user_id,
        principal_type=req.principal.principal_type,
        organization_id=req.organization_id,
        project_id=req.project_id,
        resource_type=req.resource_type,
        resource_id=req.resource_id,
        reason_code=reason_code,
        policy_revision=POLICY_REVISION,
        requires_execution_capability=requires_execution_capability,
    )


def _record_authz_event(db: Session, decision: AuthorizationDecision, *, decision_label: str) -> None:
    try:
        db.add(
            AuthorizationAuditEventModel(
                actor_user_id=decision.principal_id if decision.principal_type == PrincipalType.HUMAN_USER else None,
                principal_type=decision.principal_type.value,
                organization_id=decision.organization_id,
                project_id=decision.project_id,
                permission=str(decision.permission.value if isinstance(decision.permission, Permission) else decision.permission),
                resource_type=decision.resource_type,
                resource_id=decision.resource_id,
                decision=decision_label,
                reason_code=decision.reason_code,
                created_at=datetime.utcnow(),
            )
        )
        db.flush()
    except SQLAlchemyError:
        db.rollback()


def _effective_human_permissions(
    db: Session,
    *,
    user_id: str,
    organization_id: str,
    project_id: Optional[str],
    perm: Permission,
) -> tuple[frozenset[Permission], Optional[str]]:
    """Compute authoritative permissions from persisted org/project memberships."""
    org = db.get(OrganizationModel, organization_id)
    if org is None or org.status != "ACTIVE":
        return frozenset(), "ORGANIZATION_NOT_ACTIVE"

    org_mem = (
        db.query(OrganizationMembershipModel)
        .filter(
            OrganizationMembershipModel.organization_id == organization_id,
            OrganizationMembershipModel.user_id == user_id,
        )
        .first()
    )
    if org_mem is None or org_mem.status != "ACTIVE":
        return frozenset(), "ORG_MEMBERSHIP_INACTIVE_OR_MISSING"

    try:
        org_role = RoleKey(org_mem.role_key)
    except ValueError:
        return frozenset(), "INVALID_ORG_ROLE"
    if org_role not in HUMAN_ROLE_KEYS:
        return frozenset(), "NON_HUMAN_ROLE_ON_HUMAN_MEMBERSHIP"

    org_perms = permissions_for_role(org_role.value)

    if project_id is None:
        if perm in PROJECT_SCOPED_PERMISSIONS:
            return frozenset(), "PROJECT_SCOPE_REQUIRED"
        return org_perms, None

    project = db.get(ProjectModel, project_id)
    if project is None or project.organization_id != organization_id or project.status != "ACTIVE":
        return frozenset(), "PROJECT_SCOPE_MISMATCH_OR_INACTIVE"

    proj_mem = (
        db.query(ProjectMembershipModel)
        .filter(
            ProjectMembershipModel.organization_id == organization_id,
            ProjectMembershipModel.project_id == project_id,
            ProjectMembershipModel.user_id == user_id,
        )
        .first()
    )
    if proj_mem is not None:
        if proj_mem.status != "ACTIVE":
            return frozenset(), "PROJECT_MEMBERSHIP_INACTIVE"
        try:
            proj_role = RoleKey(proj_mem.role_key)
        except ValueError:
            return frozenset(), "INVALID_PROJECT_ROLE"
        if proj_role not in HUMAN_ROLE_KEYS:
            return frozenset(), "NON_HUMAN_ROLE_ON_PROJECT_MEMBERSHIP"
        return permissions_for_role(proj_role.value), None

    # No explicit project membership: org membership does NOT grant operational project access.
    # Only ORG_OWNER / ORG_ADMIN may perform project governance (create/read/manage membership).
    if org_role in (RoleKey.ORG_OWNER, RoleKey.ORG_ADMIN) and perm in ORG_GOVERNANCE_PROJECT_PERMISSIONS:
        return org_perms & ORG_GOVERNANCE_PROJECT_PERMISSIONS, None

    return frozenset(), "PROJECT_MEMBERSHIP_REQUIRED"


def readable_org_projects(db: Session, principal: AuthenticatedPrincipal, organization_id: str):
    """Filter authorized projects before pagination, including governance-only access."""
    require_authorized(db, AuthorizationRequest(
        principal=principal, permission=Permission.ORG_READ, organization_id=organization_id,
        resource_type="organization", resource_id=organization_id,
    ), not_found_on_deny=True)
    projects = db.query(ProjectModel).filter_by(organization_id=organization_id, status="ACTIVE")
    if principal.principal_type != PrincipalType.HUMAN_USER:
        return projects.filter(False)
    membership = db.query(ProjectMembershipModel).filter(
        ProjectMembershipModel.organization_id == organization_id,
        ProjectMembershipModel.project_id == ProjectModel.id,
        ProjectMembershipModel.user_id == principal.user_id,
    )
    read_roles = [role.value for role in HUMAN_ROLE_KEYS if Permission.PROJECT_READ in permissions_for_role(role.value)]
    explicit_read = membership.filter(
        ProjectMembershipModel.status == "ACTIVE", ProjectMembershipModel.role_key.in_(read_roles),
    ).exists()
    org_governance = db.query(OrganizationMembershipModel).filter(
        OrganizationMembershipModel.organization_id == organization_id,
        OrganizationMembershipModel.user_id == principal.user_id,
        OrganizationMembershipModel.status == "ACTIVE",
        OrganizationMembershipModel.role_key.in_([RoleKey.ORG_OWNER.value, RoleKey.ORG_ADMIN.value]),
    ).exists()
    return projects.filter(explicit_read | (~membership.exists() & org_governance))


def authorize(
    db: Session,
    request: AuthorizationRequest,
    *,
    record_audit: bool = False,
) -> AuthorizationDecision:
    """Authoritative default-deny policy evaluation against persisted state."""
    decision = _authorize_eval(db, request)
    if record_audit:
        _record_authz_event(db, decision, decision_label="ALLOW" if decision.allowed else "DENY")
    return decision


def _authorize_eval(db: Session, request: AuthorizationRequest) -> AuthorizationDecision:
    principal = request.principal
    if principal is None or not principal.user_id or not principal.is_active:
        return _deny(request, reason_code="PRINCIPAL_INACTIVE", reason="Principal is missing or inactive.")

    try:
        perm = request.permission if isinstance(request.permission, Permission) else Permission(str(request.permission))
    except ValueError:
        return _deny(request, reason_code="UNKNOWN_PERMISSION", reason="Unknown permission identifier.")

    requires_exec = perm in EXECUTION_GATED_PERMISSIONS
    if requires_exec:
        caps = execution_capabilities()
        if not any(v == "AVAILABLE" for v in caps.values()):
            return _deny(
                request,
                reason_code="EXECUTION_CAPABILITY_UNAVAILABLE",
                reason="Assessment execution capabilities are unavailable.",
                requires_execution_capability=True,
            )

    if not request.organization_id or not str(request.organization_id).strip():
        return _deny(
            request,
            reason_code="ORGANIZATION_SCOPE_REQUIRED",
            reason="Organization scope is required.",
            requires_execution_capability=requires_exec,
        )

    try:
        # Non-human principals (strictly bounded, never inherit human admin roles)
        if principal.principal_type == PrincipalType.SERVICE_PRINCIPAL:
            allowed_set = permissions_for_role(RoleKey.SERVICE_WORKER.value)
            if perm not in allowed_set:
                return _deny(
                    request,
                    reason_code="SERVICE_PRINCIPAL_DENIED",
                    reason="Permission not permitted for service principal.",
                    requires_execution_capability=requires_exec,
                )
            org = db.get(OrganizationModel, request.organization_id)
            if org is None or org.status != "ACTIVE":
                return _deny(request, reason_code="ORGANIZATION_NOT_ACTIVE", reason="Organization not active.")
            if request.project_id:
                proj = db.get(ProjectModel, request.project_id)
                if proj is None or proj.organization_id != request.organization_id or proj.status != "ACTIVE":
                    return _deny(request, reason_code="PROJECT_SCOPE_MISMATCH_OR_INACTIVE", reason="Invalid project scope.")
            return AuthorizationDecision(
                allowed=True,
                permission=perm,
                reason="Authorized for service principal.",
                principal_id=principal.user_id,
                principal_type=principal.principal_type,
                organization_id=request.organization_id,
                project_id=request.project_id,
                resource_type=request.resource_type,
                resource_id=request.resource_id,
                reason_code="ALLOWED_SERVICE_PRINCIPAL",
                policy_revision=POLICY_REVISION,
                requires_execution_capability=requires_exec,
            )

        if principal.principal_type == PrincipalType.AGENT_PRINCIPAL:
            agent_ceiling = permissions_for_role(RoleKey.AGENT_RESTRICTED.value)
            if perm not in agent_ceiling:
                return _deny(
                    request,
                    reason_code="AGENT_CEILING_DENIED",
                    reason="Permission exceeds restricted agent ceiling.",
                    requires_execution_capability=requires_exec,
                )
            if request.delegated_permissions is None or perm not in request.delegated_permissions:
                return _deny(
                    request,
                    reason_code="AGENT_DELEGATION_MISSING",
                    reason="Permission not in agent delegated capability set.",
                    requires_execution_capability=requires_exec,
                )
            if not request.delegator_user_id or not str(request.delegator_user_id).strip():
                return _deny(
                    request,
                    reason_code="DELEGATOR_REQUIRED",
                    reason="Agent authorization requires an active delegator_user_id.",
                    requires_execution_capability=requires_exec,
                )
            delegator = db.get(UserModel, request.delegator_user_id)
            if delegator is None or delegator.status != "ACTIVE":
                return _deny(
                    request,
                    reason_code="DELEGATOR_NOT_ACTIVE",
                    reason="Delegator user account is missing or not active.",
                    requires_execution_capability=requires_exec,
                )
            delegator_perms, err_code = _effective_human_permissions(
                db,
                user_id=request.delegator_user_id,
                organization_id=request.organization_id,
                project_id=request.project_id,
                perm=perm,
            )
            if err_code or perm not in delegator_perms:
                return _deny(
                    request,
                    reason_code=err_code or "DELEGATOR_LACKS_PERMISSION",
                    reason="Delegated agent cannot exceed delegator effective permissions.",
                    requires_execution_capability=requires_exec,
                )
            return AuthorizationDecision(
                allowed=True,
                permission=perm,
                reason="Authorized within bounded agent delegation.",
                principal_id=principal.user_id,
                principal_type=principal.principal_type,
                organization_id=request.organization_id,
                project_id=request.project_id,
                resource_type=request.resource_type,
                resource_id=request.resource_id,
                reason_code="ALLOWED_AGENT_DELEGATED",
                policy_revision=POLICY_REVISION,
                requires_execution_capability=requires_exec,
            )

        # Human user evaluation: verify active user and non-revoked session in DB
        user = db.get(UserModel, principal.user_id)
        if user is None or user.status != "ACTIVE":
            return _deny(
                request,
                reason_code="USER_NOT_ACTIVE",
                reason="User account is missing or not active.",
                requires_execution_capability=requires_exec,
            )

        if principal.session is not None:
            now = datetime.utcnow()
            sess = db.get(AuthenticatedSessionModel, principal.session.session_id)
            if (
                sess is None
                or sess.user_id != principal.user_id
                or sess.status != "ACTIVE"
                or now >= sess.idle_expires_at
                or now >= sess.absolute_expires_at
            ):
                return _deny(
                    request,
                    reason_code="SESSION_INVALID_OR_REVOKED",
                    reason="Session is invalid, expired, or revoked.",
                    requires_execution_capability=requires_exec,
                )

        effective_perms, err_code = _effective_human_permissions(
            db,
            user_id=principal.user_id,
            organization_id=request.organization_id,
            project_id=request.project_id,
            perm=perm,
        )
        if err_code:
            return _deny(
                request,
                reason_code=err_code,
                reason=f"Access denied ({err_code}).",
                requires_execution_capability=requires_exec,
            )

        if perm not in effective_perms:
            return _deny(
                request,
                reason_code="PERMISSION_DENIED",
                reason="Principal lacks required permission in scope.",
                requires_execution_capability=requires_exec,
            )

        return AuthorizationDecision(
            allowed=True,
            permission=perm,
            reason="Authorized.",
            principal_id=principal.user_id,
            principal_type=principal.principal_type,
            organization_id=request.organization_id,
            project_id=request.project_id,
            resource_type=request.resource_type,
            resource_id=request.resource_id,
            reason_code="ALLOWED",
            policy_revision=POLICY_REVISION,
            requires_execution_capability=requires_exec,
        )
    except SQLAlchemyError:
        db.rollback()
        return _deny(
            request,
            reason_code="AUTHORIZATION_UNAVAILABLE",
            reason="Authorization store unavailable (fail closed).",
            requires_execution_capability=requires_exec,
        )


def require_authorized(
    db: Session,
    request: AuthorizationRequest,
    *,
    record_audit: bool = False,
    not_found_on_deny: bool = False,
) -> AuthorizationDecision:
    """Evaluate authorization and raise AuthorizationDeniedError on denial."""
    decision = authorize(db, request, record_audit=record_audit)
    if not decision.allowed:
        raise AuthorizationDeniedError(
            decision,
            status_code=404 if not_found_on_deny else 403,
        )
    return decision
