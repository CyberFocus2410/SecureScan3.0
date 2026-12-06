"""Privilege-escalation-protected membership, role, and scoped revocation services (Phase 02.4)."""
from datetime import datetime
from typing import Optional

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth.session_service import revoke_all_user_sessions
from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import (
    HUMAN_ROLE_KEYS,
    Permission,
    PrincipalType,
    RoleKey,
    permissions_for_role,
)
from app.models.platform import (
    AuthorizationAuditEventModel,
    OrganizationMembershipModel,
    OrganizationModel,
    ProjectMembershipModel,
    ProjectModel,
    UserModel,
)
from app.services.platform_foundation import (
    FoundationConflictError,
    FoundationValidationError,
    add_organization_membership,
    add_project_membership,
    create_organization,
)


class MembershipGovernanceError(ValueError):
    """Raised when a membership or role lifecycle change violates security rules."""

    def __init__(self, message: str, *, status_code: int = 403, reason_code: str = "FORBIDDEN") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.reason_code = reason_code


def _validate_human_role(role_key: str) -> RoleKey:
    try:
        role = RoleKey(role_key)
    except ValueError as exc:
        raise MembershipGovernanceError(
            f"Unknown role '{role_key}'.",
            status_code=400,
            reason_code="INVALID_ROLE",
        ) from exc
    if role not in HUMAN_ROLE_KEYS:
        raise MembershipGovernanceError(
            f"Non-human role '{role_key}' cannot be assigned to a human membership.",
            status_code=400,
            reason_code="NON_HUMAN_ROLE_FORBIDDEN",
        )
    return role


def _record_governance_event(
    db: Session,
    *,
    actor: AuthenticatedPrincipal,
    organization_id: Optional[str],
    project_id: Optional[str],
    permission: Permission,
    resource_type: str,
    resource_id: Optional[str],
    decision: str,
    reason_code: str,
) -> None:
    db.add(
        AuthorizationAuditEventModel(
            actor_user_id=actor.user_id,
            principal_type=actor.principal_type.value,
            organization_id=organization_id,
            project_id=project_id,
            permission=permission.value,
            resource_type=resource_type,
            resource_id=resource_id,
            decision=decision,
            reason_code=reason_code,
            created_at=datetime.utcnow(),
        )
    )


def bootstrap_organization_with_owner(
    db: Session,
    *,
    creator_principal: AuthenticatedPrincipal,
    name: str,
    slug: str,
) -> tuple[OrganizationModel, OrganizationMembershipModel]:
    """Authenticated bootstrap creating an organization and its initial org_owner atomically."""
    if creator_principal.principal_type != PrincipalType.HUMAN_USER or not creator_principal.is_active:
        raise MembershipGovernanceError("Active human principal required.", status_code=403)
    user = db.get(UserModel, creator_principal.user_id)
    if user is None or user.status != "ACTIVE":
        raise MembershipGovernanceError("Active user account required.", status_code=403)

    try:
        org = create_organization(db, name=name, slug=slug, created_by_user_id=user.id)
        membership = add_organization_membership(
            db,
            organization_id=org.id,
            user_id=user.id,
            role_key=RoleKey.ORG_OWNER.value,
            status="ACTIVE",
        )
        _record_governance_event(
            db,
            actor=creator_principal,
            organization_id=org.id,
            project_id=None,
            permission=Permission.ORG_ADMIN,
            resource_type="organization",
            resource_id=org.id,
            decision="ROLE_CHANGE",
            reason_code="ORG_BOOTSTRAP_OWNER",
        )
        db.commit()
        db.refresh(org)
        db.refresh(membership)
        return org, membership
    except (FoundationValidationError, FoundationConflictError) as exc:
        db.rollback()
        raise MembershipGovernanceError(str(exc), status_code=409, reason_code="ORG_CONFLICT") from exc
    except SQLAlchemyError as exc:
        db.rollback()
        raise MembershipGovernanceError("Organization bootstrap failed.", status_code=500) from exc


def assign_organization_role(
    db: Session,
    *,
    actor_principal: AuthenticatedPrincipal,
    organization_id: str,
    target_user_id: str,
    target_role_key: str,
) -> OrganizationMembershipModel:
    """Assign or update an organization role with anti-escalation & final-owner guards."""
    require_authorized(
        db,
        AuthorizationRequest(
            principal=actor_principal,
            permission=Permission.MEMBERSHIP_MANAGE,
            organization_id=organization_id,
            resource_type="organization_membership",
            resource_id=target_user_id,
        ),
        not_found_on_deny=True,
    )

    if actor_principal.user_id == target_user_id:
        raise MembershipGovernanceError(
            "Self-promotion or self-role modification is prohibited.",
            status_code=403,
            reason_code="SELF_PROMOTION_FORBIDDEN",
        )

    target_role = _validate_human_role(target_role_key)
    target_user = db.get(UserModel, target_user_id)
    if target_user is None or target_user.status != "ACTIVE":
        raise MembershipGovernanceError(
            "Target user must exist and be active.",
            status_code=404,
            reason_code="TARGET_USER_NOT_ACTIVE",
        )

    actor_mem = (
        db.query(OrganizationMembershipModel)
        .filter_by(organization_id=organization_id, user_id=actor_principal.user_id, status="ACTIVE")
        .first()
    )
    if actor_mem is None:
        raise MembershipGovernanceError("Actor membership missing.", status_code=403)

    actor_perms = permissions_for_role(actor_mem.role_key)
    target_perms = permissions_for_role(target_role.value)
    if not target_perms.issubset(actor_perms):
        raise MembershipGovernanceError(
            "Cannot assign a role exceeding caller permissions.",
            status_code=403,
            reason_code="DELEGATION_BOUNDARY_EXCEEDED",
        )
    if target_role == RoleKey.ORG_OWNER and actor_mem.role_key != RoleKey.ORG_OWNER.value:
        raise MembershipGovernanceError(
            "Only an active organization owner may assign org_owner.",
            status_code=403,
            reason_code="UNAUTHORIZED_OWNER_CREATION",
        )

    try:
        if db.bind and db.bind.dialect.name == "sqlite":
            # End read snapshot from require_authorized so SQLite can acquire a clean write lock
            db.rollback()
            db.query(OrganizationModel).filter_by(id=organization_id).update(
                {"updated_at": datetime.utcnow()}, synchronize_session=False
            )
        elif db.bind and db.bind.dialect.name == "postgresql":
            db.query(OrganizationModel).filter_by(id=organization_id).with_for_update().first()

        query = db.query(OrganizationMembershipModel).filter_by(
            organization_id=organization_id,
            user_id=target_user_id,
        )
        if db.bind and db.bind.dialect.name == "postgresql":
            query = query.with_for_update()
        existing = query.first()

        if existing is not None:
            if (
                existing.status == "ACTIVE"
                and existing.role_key == RoleKey.ORG_OWNER.value
                and target_role != RoleKey.ORG_OWNER
            ):
                owner_q = (
                    db.query(OrganizationMembershipModel)
                    .join(UserModel, UserModel.id == OrganizationMembershipModel.user_id)
                    .filter(
                        OrganizationMembershipModel.organization_id == organization_id,
                        OrganizationMembershipModel.role_key == RoleKey.ORG_OWNER.value,
                        OrganizationMembershipModel.status == "ACTIVE",
                        UserModel.status == "ACTIVE",
                    )
                )
                if owner_q.count() <= 1:
                    raise MembershipGovernanceError(
                        "Cannot demote the final active organization owner.",
                        status_code=409,
                        reason_code="LAST_ACTIVE_OWNER_PROTECTED",
                    )
            existing.role_key = target_role.value
            existing.status = "ACTIVE"
            existing.updated_at = datetime.utcnow()
            membership = existing
        else:
            membership = add_organization_membership(
                db,
                organization_id=organization_id,
                user_id=target_user_id,
                role_key=target_role.value,
                status="ACTIVE",
            )

        _record_governance_event(
            db,
            actor=actor_principal,
            organization_id=organization_id,
            project_id=None,
            permission=Permission.MEMBERSHIP_MANAGE,
            resource_type="organization_membership",
            resource_id=target_user_id,
            decision="ROLE_CHANGE",
            reason_code=f"ASSIGN_ORG_ROLE:{target_role.value}",
        )
        db.commit()
        db.refresh(membership)
        return membership
    except MembershipGovernanceError:
        db.rollback()
        raise
    except (FoundationValidationError, FoundationConflictError, IntegrityError, SQLAlchemyError) as exc:
        db.rollback()
        raise MembershipGovernanceError("Organization role update failed.", status_code=409) from exc


def revoke_organization_membership(
    db: Session,
    *,
    actor_principal: AuthenticatedPrincipal,
    organization_id: str,
    target_user_id: str,
) -> bool:
    """Revoke an organization membership (and its project memberships), protecting final active owner."""
    require_authorized(
        db,
        AuthorizationRequest(
            principal=actor_principal,
            permission=Permission.MEMBERSHIP_MANAGE,
            organization_id=organization_id,
            resource_type="organization_membership",
            resource_id=target_user_id,
        ),
        not_found_on_deny=True,
    )

    try:
        if db.bind and db.bind.dialect.name == "sqlite":
            # End read snapshot from require_authorized so SQLite can acquire a clean write lock
            db.rollback()
            db.query(OrganizationModel).filter_by(id=organization_id).update(
                {"updated_at": datetime.utcnow()}, synchronize_session=False
            )
        elif db.bind and db.bind.dialect.name == "postgresql":
            db.query(OrganizationModel).filter_by(id=organization_id).with_for_update().first()

        query = db.query(OrganizationMembershipModel).filter_by(
            organization_id=organization_id,
            user_id=target_user_id,
        )
        if db.bind and db.bind.dialect.name == "postgresql":
            query = query.with_for_update()
        target_mem = query.first()
        if target_mem is None or target_mem.status == "REVOKED":
            raise MembershipGovernanceError("Active organization membership not found.", status_code=404)

        if target_mem.status == "ACTIVE" and target_mem.role_key == RoleKey.ORG_OWNER.value:
            owner_q = (
                db.query(OrganizationMembershipModel)
                .join(UserModel, UserModel.id == OrganizationMembershipModel.user_id)
                .filter(
                    OrganizationMembershipModel.organization_id == organization_id,
                    OrganizationMembershipModel.role_key == RoleKey.ORG_OWNER.value,
                    OrganizationMembershipModel.status == "ACTIVE",
                    UserModel.status == "ACTIVE",
                )
            )
            if owner_q.count() <= 1:
                raise MembershipGovernanceError(
                    "Cannot revoke the final active organization owner.",
                    status_code=409,
                    reason_code="LAST_ACTIVE_OWNER_PROTECTED",
                )

        now = datetime.utcnow()
        target_mem.status = "REVOKED"
        target_mem.updated_at = now
        db.query(ProjectMembershipModel).filter(
            ProjectMembershipModel.organization_id == organization_id,
            ProjectMembershipModel.user_id == target_user_id,
            ProjectMembershipModel.status == "ACTIVE",
        ).update({"status": "REVOKED", "updated_at": now}, synchronize_session=False)

        _record_governance_event(
            db,
            actor=actor_principal,
            organization_id=organization_id,
            project_id=None,
            permission=Permission.MEMBERSHIP_MANAGE,
            resource_type="organization_membership",
            resource_id=target_user_id,
            decision="REVOCATION",
            reason_code="ORG_MEMBERSHIP_REVOKED",
        )
        db.commit()
        return True
    except MembershipGovernanceError:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise MembershipGovernanceError("Membership revocation failed.", status_code=500) from exc


def assign_project_role(
    db: Session,
    *,
    actor_principal: AuthenticatedPrincipal,
    organization_id: str,
    project_id: str,
    target_user_id: str,
    target_role_key: str,
) -> ProjectMembershipModel:
    """Assign a project role within the same organization with anti-escalation checks."""
    require_authorized(
        db,
        AuthorizationRequest(
            principal=actor_principal,
            permission=Permission.MEMBERSHIP_MANAGE,
            organization_id=organization_id,
            project_id=project_id,
            resource_type="project_membership",
            resource_id=target_user_id,
        ),
        not_found_on_deny=True,
    )
    if actor_principal.user_id == target_user_id:
        raise MembershipGovernanceError(
            "Self-promotion at project scope is prohibited.",
            status_code=403,
            reason_code="SELF_PROMOTION_FORBIDDEN",
        )
    target_role = _validate_human_role(target_role_key)
    if target_role in (RoleKey.ORG_OWNER, RoleKey.ORG_ADMIN):
        raise MembershipGovernanceError(
            "Organization-wide owner/admin roles cannot be assigned at project scope.",
            status_code=400,
            reason_code="INVALID_PROJECT_ROLE",
        )

    # Ensure target user has an ACTIVE membership in the SAME organization
    target_org_mem = (
        db.query(OrganizationMembershipModel)
        .filter_by(organization_id=organization_id, user_id=target_user_id, status="ACTIVE")
        .first()
    )
    if target_org_mem is None:
        raise MembershipGovernanceError(
            "Target user must hold an active membership in the owning organization.",
            status_code=403,
            reason_code="CROSS_ORG_PROJECT_ASSIGNMENT_FORBIDDEN",
        )

    try:
        existing = (
            db.query(ProjectMembershipModel)
            .filter_by(organization_id=organization_id, project_id=project_id, user_id=target_user_id)
            .first()
        )
        if existing is not None:
            existing.role_key = target_role.value
            existing.status = "ACTIVE"
            existing.updated_at = datetime.utcnow()
            pm = existing
        else:
            pm = add_project_membership(
                db,
                organization_id=organization_id,
                project_id=project_id,
                user_id=target_user_id,
                role_key=target_role.value,
                status="ACTIVE",
            )
        _record_governance_event(
            db,
            actor=actor_principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.MEMBERSHIP_MANAGE,
            resource_type="project_membership",
            resource_id=target_user_id,
            decision="ROLE_CHANGE",
            reason_code=f"ASSIGN_PROJECT_ROLE:{target_role.value}",
        )
        db.commit()
        db.refresh(pm)
        return pm
    except (FoundationValidationError, FoundationConflictError, IntegrityError, SQLAlchemyError) as exc:
        db.rollback()
        raise MembershipGovernanceError("Project role update failed.", status_code=409) from exc


def admin_revoke_user_sessions_in_org(
    db: Session,
    *,
    actor_principal: AuthenticatedPrincipal,
    organization_id: str,
    target_user_id: str,
    reason: str = "org_admin_revocation",
) -> int:
    """Scoped administrative session revocation requiring MEMBERSHIP_MANAGE and shared org."""
    require_authorized(
        db,
        AuthorizationRequest(
            principal=actor_principal,
            permission=Permission.MEMBERSHIP_MANAGE,
            organization_id=organization_id,
            resource_type="user_sessions",
            resource_id=target_user_id,
        ),
        not_found_on_deny=True,
    )

    target_mem = (
        db.query(OrganizationMembershipModel)
        .filter_by(organization_id=organization_id, user_id=target_user_id)
        .first()
    )
    if target_mem is None:
        raise MembershipGovernanceError(
            "Target user does not belong to this organization.",
            status_code=404,
            reason_code="CROSS_ORG_REVOCATION_FORBIDDEN",
        )

    if actor_principal.user_id != target_user_id:
        _record_governance_event(
            db,
            actor=actor_principal,
            organization_id=organization_id,
            project_id=None,
            permission=Permission.MEMBERSHIP_MANAGE,
            resource_type="user_sessions",
            resource_id=target_user_id,
            decision="DENY",
            reason_code="CROSS_USER_GLOBAL_SESSION_REVOCATION_FORBIDDEN",
        )
        db.commit()
        raise MembershipGovernanceError(
            "Cross-user global session revocation is not permitted through organization-scoped authority; revoke organization membership instead.",
            status_code=403,
            reason_code="CROSS_USER_GLOBAL_SESSION_REVOCATION_FORBIDDEN",
        )

    count = revoke_all_user_sessions(db, user_id=target_user_id, reason=reason)
    _record_governance_event(
        db,
        actor=actor_principal,
        organization_id=organization_id,
        project_id=None,
        permission=Permission.MEMBERSHIP_MANAGE,
        resource_type="user_sessions",
        resource_id=target_user_id,
        decision="REVOCATION",
        reason_code="ADMIN_REVOKED_ORG_USER_SESSIONS",
    )
    db.commit()
    return count
