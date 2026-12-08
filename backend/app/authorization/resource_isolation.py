"""Authoritative tenant/project resource isolation & legacy ownership transition (Phase 02.5)."""
from datetime import datetime
from typing import Optional

from fastapi import HTTPException
from sqlalchemy import func, tuple_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Query, Session

from app.authorization.engine import AuthorizationDeniedError, authorize, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationRequest
from app.authorization.permissions import HUMAN_ROLE_KEYS, Permission, PrincipalType, RoleKey, permissions_for_role
from app.core.errors import UnauthorizedSessionError
from app.models.models import (
    AuditModel,
    FindingModel,
    ReportArtifactModel,
    RepositoryAccessModel,
    RepositoryModel,
    TargetModel,
)
from app.models.platform import (
    AuthenticatedSessionModel,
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
    create_project,
)


class ResourceIsolationError(PermissionError):
    """Raised when resource ownership, scope, or legacy transition fails."""

    def __init__(self, message: str, *, status_code: int = 404, reason_code: str = "RESOURCE_ACCESS_DENIED") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.reason_code = reason_code


def _lock_resource_row(db: Session, model, resource_id: str):
    if db.bind and db.bind.dialect.name == "sqlite":
        db.rollback()
    query = db.query(model).filter(model.id == resource_id)
    if db.bind and db.bind.dialect.name == "postgresql":
        query = query.with_for_update()
    return query.first()


def _record_transition_event(
    db: Session,
    *,
    actor: AuthenticatedPrincipal,
    organization_id: str,
    project_id: str,
    permission: Permission,
    resource_type: str,
    resource_id: str,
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


def authorized_project_scopes(
    db: Session,
    principal: Optional[AuthenticatedPrincipal],
    permission: Permission,
) -> list[tuple[str, str]]:
    """Return authoritative (organization_id, project_id) pairs where principal holds permission."""
    if principal is None or not principal.is_active or principal.principal_type != PrincipalType.HUMAN_USER:
        return []
    try:
        user = db.get(UserModel, principal.user_id)
        if user is None or user.status != "ACTIVE":
            return []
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
                return []

        rows = (
            db.query(ProjectMembershipModel.organization_id, ProjectMembershipModel.project_id, ProjectMembershipModel.role_key)
            .join(
                OrganizationMembershipModel,
                (OrganizationMembershipModel.organization_id == ProjectMembershipModel.organization_id)
                & (OrganizationMembershipModel.user_id == ProjectMembershipModel.user_id),
            )
            .join(OrganizationModel, OrganizationModel.id == ProjectMembershipModel.organization_id)
            .join(ProjectModel, (ProjectModel.id == ProjectMembershipModel.project_id) & (ProjectModel.organization_id == ProjectMembershipModel.organization_id))
            .filter(
                ProjectMembershipModel.user_id == principal.user_id,
                ProjectMembershipModel.status == "ACTIVE",
                OrganizationMembershipModel.status == "ACTIVE",
                OrganizationModel.status == "ACTIVE",
                ProjectModel.status == "ACTIVE",
            )
            .all()
        )
        scopes: list[tuple[str, str]] = []
        for org_id, proj_id, role_key in rows:
            try:
                rk = RoleKey(role_key)
            except ValueError:
                continue
            if rk not in HUMAN_ROLE_KEYS:
                continue
            if permission in permissions_for_role(rk.value):
                scopes.append((org_id, proj_id))
        return scopes
    except SQLAlchemyError:
        db.rollback()
        return []


def apply_tenant_scope_filter(
    query: Query,
    model,
    db: Session,
    principal: AuthenticatedPrincipal,
    permission: Permission,
) -> Query:
    """Filter SQLAlchemy query to authoritative tenant/project scopes before retrieval."""
    scopes = authorized_project_scopes(db, principal, permission)
    if not scopes:
        return query.filter(model.id == "__never_match__")
    return query.filter(
        model.organization_id.isnot(None),
        model.project_id.isnot(None),
        tuple_(model.organization_id, model.project_id).in_(scopes),
    )


def _enforce_tenant_resource(
    db: Session,
    *,
    principal: Optional[AuthenticatedPrincipal],
    organization_id: Optional[str],
    project_id: Optional[str],
    permission: Permission,
    resource_type: str,
    resource_id: str,
) -> None:
    if principal is None:
        raise HTTPException(status_code=404, detail="Resource not found.")
    if not organization_id or not project_id:
        raise HTTPException(status_code=404, detail="Resource not found.")
    try:
        require_authorized(
            db,
            AuthorizationRequest(
                principal=principal,
                permission=permission,
                organization_id=organization_id,
                project_id=project_id,
                resource_type=resource_type,
                resource_id=resource_id,
            ),
            not_found_on_deny=True,
        )
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc


def authorize_repository_access(
    db: Session,
    *,
    repo_id: str,
    principal: Optional[AuthenticatedPrincipal],
    session_id: Optional[str],
    permission: Permission = Permission.REPOSITORY_READ,
) -> RepositoryModel:
    """Authorize access to a repository (tenant RBAC if owned; legacy session capability if historical)."""
    repo = db.query(RepositoryModel).filter(RepositoryModel.id == repo_id).first()
    if repo is None:
        raise HTTPException(status_code=404, detail="Resource not found.")

    if repo.organization_id is not None or repo.project_id is not None:
        _enforce_tenant_resource(
            db,
            principal=principal,
            organization_id=repo.organization_id,
            project_id=repo.project_id,
            permission=permission,
            resource_type="repository",
            resource_id=repo.id,
        )
        return repo

    # Historical / unassigned resource: never accessible to authenticated tenant-only calls or public
    if principal is not None:
        raise HTTPException(status_code=404, detail="Resource not found.")
    if not session_id or not db.get(RepositoryAccessModel, (repo.id, session_id)):
        raise UnauthorizedSessionError("Unauthorized session access to repository.")
    return repo


def authorize_target_access(
    db: Session,
    *,
    target_id: str,
    principal: Optional[AuthenticatedPrincipal],
    session_id: Optional[str],
    permission: Permission = Permission.PROJECT_READ,
) -> TargetModel:
    """Authorize access to a target (tenant RBAC if owned; legacy session capability if historical)."""
    target = db.query(TargetModel).filter(TargetModel.id == target_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="Resource not found.")

    if target.organization_id is not None or target.project_id is not None:
        _enforce_tenant_resource(
            db,
            principal=principal,
            organization_id=target.organization_id,
            project_id=target.project_id,
            permission=permission,
            resource_type="target",
            resource_id=target.id,
        )
        return target

    if principal is not None:
        raise HTTPException(status_code=404, detail="Resource not found.")
    if not session_id or target.session_id != session_id:
        raise UnauthorizedSessionError("Unauthorized session access to target.")
    return target


def authorize_audit_access(
    db: Session,
    *,
    audit_id: str,
    principal: Optional[AuthenticatedPrincipal],
    session_id: Optional[str],
    permission: Permission = Permission.ASSESSMENT_READ,
) -> AuditModel:
    """Authorize access to an audit and validate parent-child tenant consistency."""
    audit = db.query(AuditModel).filter(AuditModel.id == audit_id).first()
    if audit is None:
        raise HTTPException(status_code=404, detail="Resource not found.")

    if audit.organization_id is not None or audit.project_id is not None:
        # Validate parent repository/target tenant consistency
        repo = db.query(RepositoryModel).filter(RepositoryModel.id == audit.repository_id).first()
        if repo is None or (repo.organization_id != audit.organization_id or repo.project_id != audit.project_id):
            raise HTTPException(status_code=404, detail="Resource not found.")
        if audit.target_id:
            target = db.query(TargetModel).filter(TargetModel.id == audit.target_id).first()
            if target is None or (target.organization_id != audit.organization_id or target.project_id != audit.project_id):
                raise HTTPException(status_code=404, detail="Resource not found.")

        _enforce_tenant_resource(
            db,
            principal=principal,
            organization_id=audit.organization_id,
            project_id=audit.project_id,
            permission=permission,
            resource_type="audit",
            resource_id=audit.id,
        )
        return audit

    if principal is not None:
        raise HTTPException(status_code=404, detail="Resource not found.")
    # Ownership consistency invariant: a legacy audit linked to a tenant-owned repository or target
    # MUST NOT receive legacy authorization.
    repo = db.query(RepositoryModel).filter(RepositoryModel.id == audit.repository_id).first()
    if repo is not None and (repo.organization_id is not None or repo.project_id is not None):
        raise HTTPException(status_code=404, detail="Resource not found.")
    if audit.target_id:
        target = db.query(TargetModel).filter(TargetModel.id == audit.target_id).first()
        if target is not None and (target.organization_id is not None or target.project_id is not None):
            raise HTTPException(status_code=404, detail="Resource not found.")
    if not session_id or audit.session_id != session_id:
        raise UnauthorizedSessionError("Audit belongs to another session. Access denied.")
    return audit


def authorize_finding_access(
    db: Session,
    *,
    finding_id: str,
    principal: Optional[AuthenticatedPrincipal],
    session_id: Optional[str],
    permission: Permission = Permission.EVIDENCE_READ,
) -> tuple[FindingModel, AuditModel]:
    """Authorize access to a finding via its owning audit."""
    finding = db.query(FindingModel).filter(FindingModel.id == finding_id).first()
    if finding is None:
        raise HTTPException(status_code=404, detail="Resource not found.")
    audit = authorize_audit_access(
        db,
        audit_id=finding.audit_id,
        principal=principal,
        session_id=session_id,
        permission=permission,
    )
    return finding, audit


def authorize_report_access(
    db: Session,
    *,
    report_id: str,
    principal: Optional[AuthenticatedPrincipal],
    session_id: Optional[str],
    permission: Permission = Permission.REPORT_READ,
) -> tuple[ReportArtifactModel, AuditModel]:
    """Authorize access to a report artifact via its owning audit."""
    report = db.query(ReportArtifactModel).filter(ReportArtifactModel.id == report_id).first()
    if report is None:
        raise HTTPException(status_code=404, detail="Resource not found.")
    audit = authorize_audit_access(
        db,
        audit_id=report.audit_id,
        principal=principal,
        session_id=session_id,
        permission=permission,
    )
    return report, audit


def create_tenant_project(
    db: Session,
    *,
    actor_principal: AuthenticatedPrincipal,
    organization_id: str,
    name: str,
    slug: str,
) -> ProjectModel:
    """Create a project inside organization_id (requires ORG_ADMIN)."""
    require_authorized(
        db,
        AuthorizationRequest(
            principal=actor_principal,
            permission=Permission.ORG_ADMIN,
            organization_id=organization_id,
            resource_type="organization",
            resource_id=organization_id,
        ),
        not_found_on_deny=True,
    )
    try:
        proj = create_project(db, organization_id=organization_id, name=name, slug=slug)
        _record_transition_event(
            db,
            actor=actor_principal,
            organization_id=organization_id,
            project_id=proj.id,
            permission=Permission.PROJECT_ADMIN,
            resource_type="project",
            resource_id=proj.id,
            decision="ALLOW",
            reason_code="PROJECT_CREATED",
        )
        db.commit()
        db.refresh(proj)
        return proj
    except (FoundationValidationError, FoundationConflictError) as exc:
        db.rollback()
        raise ResourceIsolationError(str(exc), status_code=409, reason_code="PROJECT_CONFLICT") from exc
    except SQLAlchemyError as exc:
        db.rollback()
        raise ResourceIsolationError("Project creation failed.", status_code=500) from exc


def claim_legacy_repository(
    db: Session,
    *,
    actor_principal: AuthenticatedPrincipal,
    repository_id: str,
    legacy_session_id: str,
    organization_id: str,
    project_id: str,
) -> RepositoryModel:
    """Explicitly claim a legacy session-scoped repository into an authorized destination project."""
    require_authorized(
        db,
        AuthorizationRequest(
            principal=actor_principal,
            permission=Permission.PROJECT_ADMIN,
            organization_id=organization_id,
            project_id=project_id,
            resource_type="repository",
            resource_id=repository_id,
        ),
        not_found_on_deny=True,
    )
    if not legacy_session_id or not legacy_session_id.strip():
        raise ResourceIsolationError("Valid legacy session proof is required.", status_code=403, reason_code="LEGACY_PROOF_REQUIRED")

    try:
        repo = _lock_resource_row(db, RepositoryModel, repository_id)
        if repo is None:
            raise ResourceIsolationError("Resource not found.", status_code=404)
        if repo.organization_id is not None or repo.project_id is not None:
            if repo.organization_id == organization_id and repo.project_id == project_id:
                raise ResourceIsolationError("Resource has already been claimed.", status_code=409, reason_code="ALREADY_CLAIMED")
            raise ResourceIsolationError("Resource not found.", status_code=404)
        grant = db.get(RepositoryAccessModel, (repo.id, legacy_session_id.strip()))
        if grant is None:
            raise ResourceIsolationError("Resource not found.", status_code=404)

        claimed_rows = (
            db.query(RepositoryModel)
            .filter(
                RepositoryModel.id == repo.id,
                RepositoryModel.organization_id.is_(None),
                RepositoryModel.project_id.is_(None),
            )
            .update(
                {
                    "organization_id": organization_id,
                    "project_id": project_id,
                    "claimed_by_user_id": actor_principal.user_id,
                },
                synchronize_session=False,
            )
        )
        if claimed_rows != 1:
            raise ResourceIsolationError("Repository has already been claimed.", status_code=409, reason_code="ALREADY_CLAIMED")
        # Validate and atomically transition related legacy audits (fail closed on conflicting sessions/tenants)
        clean_legacy = legacy_session_id.strip()
        linked_audits = db.query(AuditModel).filter(AuditModel.repository_id == repo.id).all()
        for linked_audit in linked_audits:
            if linked_audit.organization_id is not None:
                if linked_audit.organization_id != organization_id or linked_audit.project_id != project_id:
                    raise ResourceIsolationError("Linked audit belongs to a conflicting project.", status_code=409, reason_code="CONFLICTING_CHILD_OWNERSHIP")
                continue
            if linked_audit.session_id != clean_legacy:
                raise ResourceIsolationError("Linked audit belongs to a different legacy session.", status_code=409, reason_code="CONFLICTING_LEGACY_SESSION")
            if linked_audit.target_id:
                lt = db.query(TargetModel).filter(TargetModel.id == linked_audit.target_id).first()
                if lt is None:
                    raise ResourceIsolationError("Linked target not found.", status_code=404)
                if lt.organization_id is not None:
                    if lt.organization_id != organization_id or lt.project_id != project_id:
                        raise ResourceIsolationError("Linked target belongs to a conflicting project.", status_code=409, reason_code="CONFLICTING_CHILD_OWNERSHIP")
                elif lt.session_id != clean_legacy:
                    raise ResourceIsolationError("Linked target belongs to a different legacy session.", status_code=409, reason_code="CONFLICTING_LEGACY_SESSION")
                else:
                    db.query(TargetModel).filter(TargetModel.id == lt.id, TargetModel.organization_id.is_(None)).update(
                        {"organization_id": organization_id, "project_id": project_id, "claimed_by_user_id": actor_principal.user_id},
                        synchronize_session=False,
                    )
        db.query(AuditModel).filter(
            AuditModel.repository_id == repo.id,
            AuditModel.session_id == clean_legacy,
            AuditModel.organization_id.is_(None),
            AuditModel.project_id.is_(None),
        ).update(
            {"organization_id": organization_id, "project_id": project_id, "claimed_by_user_id": actor_principal.user_id},
            synchronize_session=False,
        )
        # Revoke all legacy session grants so legacy X-Session-ID can no longer bypass RBAC
        db.query(RepositoryAccessModel).filter(RepositoryAccessModel.repository_id == repo.id).delete(synchronize_session=False)
        _record_transition_event(
            db,
            actor=actor_principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.PROJECT_ADMIN,
            resource_type="repository",
            resource_id=repo.id,
            decision="ROLE_CHANGE",
            reason_code="CLAIM_LEGACY_REPOSITORY",
        )
        db.commit()
        db.refresh(repo)
        return repo
    except ResourceIsolationError:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise ResourceIsolationError("Repository claim failed.", status_code=500) from exc


def claim_legacy_target(
    db: Session,
    *,
    actor_principal: AuthenticatedPrincipal,
    target_id: str,
    legacy_session_id: str,
    organization_id: str,
    project_id: str,
) -> TargetModel:
    """Explicitly claim a legacy session-scoped target into an authorized destination project."""
    require_authorized(
        db,
        AuthorizationRequest(
            principal=actor_principal,
            permission=Permission.PROJECT_ADMIN,
            organization_id=organization_id,
            project_id=project_id,
            resource_type="target",
            resource_id=target_id,
        ),
        not_found_on_deny=True,
    )
    if not legacy_session_id or not legacy_session_id.strip():
        raise ResourceIsolationError("Valid legacy session proof is required.", status_code=403, reason_code="LEGACY_PROOF_REQUIRED")

    try:
        target = _lock_resource_row(db, TargetModel, target_id)
        if target is None:
            raise ResourceIsolationError("Resource not found.", status_code=404)
        if target.organization_id is not None or target.project_id is not None:
            if target.organization_id == organization_id and target.project_id == project_id:
                raise ResourceIsolationError("Resource has already been claimed.", status_code=409, reason_code="ALREADY_CLAIMED")
            raise ResourceIsolationError("Resource not found.", status_code=404)
        if target.session_id != legacy_session_id.strip():
            raise ResourceIsolationError("Resource not found.", status_code=404)

        claimed_rows = (
            db.query(TargetModel)
            .filter(
                TargetModel.id == target.id,
                TargetModel.organization_id.is_(None),
                TargetModel.project_id.is_(None),
            )
            .update(
                {
                    "organization_id": organization_id,
                    "project_id": project_id,
                    "claimed_by_user_id": actor_principal.user_id,
                },
                synchronize_session=False,
            )
        )
        if claimed_rows != 1:
            raise ResourceIsolationError("Target has already been claimed.", status_code=409, reason_code="ALREADY_CLAIMED")
        # Validate and atomically transition related legacy audits (fail closed on conflicting sessions/tenants)
        clean_legacy = legacy_session_id.strip()
        linked_audits = db.query(AuditModel).filter(AuditModel.target_id == target.id).all()
        for linked_audit in linked_audits:
            if linked_audit.organization_id is not None:
                if linked_audit.organization_id != organization_id or linked_audit.project_id != project_id:
                    raise ResourceIsolationError("Linked audit belongs to a conflicting project.", status_code=409, reason_code="CONFLICTING_CHILD_OWNERSHIP")
                continue
            if linked_audit.session_id != clean_legacy:
                raise ResourceIsolationError("Linked audit belongs to a different legacy session.", status_code=409, reason_code="CONFLICTING_LEGACY_SESSION")
            lr = db.query(RepositoryModel).filter(RepositoryModel.id == linked_audit.repository_id).first()
            if lr is None:
                raise ResourceIsolationError("Linked repository not found.", status_code=404)
            if lr.organization_id is not None:
                if lr.organization_id != organization_id or lr.project_id != project_id:
                    raise ResourceIsolationError("Linked repository belongs to a conflicting project.", status_code=409, reason_code="CONFLICTING_CHILD_OWNERSHIP")
            elif not db.get(RepositoryAccessModel, (lr.id, clean_legacy)):
                raise ResourceIsolationError("Linked repository belongs to a different legacy session.", status_code=409, reason_code="CONFLICTING_LEGACY_SESSION")
            else:
                db.query(RepositoryModel).filter(RepositoryModel.id == lr.id, RepositoryModel.organization_id.is_(None)).update(
                    {"organization_id": organization_id, "project_id": project_id, "claimed_by_user_id": actor_principal.user_id},
                    synchronize_session=False,
                )
                db.query(RepositoryAccessModel).filter(RepositoryAccessModel.repository_id == lr.id).delete(synchronize_session=False)
        db.query(AuditModel).filter(
            AuditModel.target_id == target.id,
            AuditModel.session_id == clean_legacy,
            AuditModel.organization_id.is_(None),
            AuditModel.project_id.is_(None),
        ).update(
            {"organization_id": organization_id, "project_id": project_id, "claimed_by_user_id": actor_principal.user_id},
            synchronize_session=False,
        )
        _record_transition_event(
            db,
            actor=actor_principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.PROJECT_ADMIN,
            resource_type="target",
            resource_id=target.id,
            decision="ROLE_CHANGE",
            reason_code="CLAIM_LEGACY_TARGET",
        )
        db.commit()
        db.refresh(target)
        return target
    except ResourceIsolationError:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise ResourceIsolationError("Target claim failed.", status_code=500) from exc


def claim_legacy_audit(
    db: Session,
    *,
    actor_principal: AuthenticatedPrincipal,
    audit_id: str,
    legacy_session_id: str,
    organization_id: str,
    project_id: str,
) -> AuditModel:
    """Explicitly claim a legacy audit (and verify/claim its linked repository/target) into a project."""
    require_authorized(
        db,
        AuthorizationRequest(
            principal=actor_principal,
            permission=Permission.PROJECT_ADMIN,
            organization_id=organization_id,
            project_id=project_id,
            resource_type="audit",
            resource_id=audit_id,
        ),
        not_found_on_deny=True,
    )
    if not legacy_session_id or not legacy_session_id.strip():
        raise ResourceIsolationError("Valid legacy session proof is required.", status_code=403, reason_code="LEGACY_PROOF_REQUIRED")

    try:
        audit = _lock_resource_row(db, AuditModel, audit_id)
        if audit is None:
            raise ResourceIsolationError("Resource not found.", status_code=404)
        if audit.organization_id is not None or audit.project_id is not None:
            if audit.organization_id == organization_id and audit.project_id == project_id:
                raise ResourceIsolationError("Resource has already been claimed.", status_code=409, reason_code="ALREADY_CLAIMED")
            raise ResourceIsolationError("Resource not found.", status_code=404)
        if audit.session_id != legacy_session_id.strip():
            raise ResourceIsolationError("Resource not found.", status_code=404)

        repo = db.query(RepositoryModel).filter(RepositoryModel.id == audit.repository_id).first()
        if repo is None:
            raise ResourceIsolationError("Linked repository not found.", status_code=404)
        if repo.organization_id is None:
            if not db.get(RepositoryAccessModel, (repo.id, legacy_session_id.strip())):
                raise ResourceIsolationError("Legacy repository ownership proof failed.", status_code=403)
            repo.organization_id = organization_id
            repo.project_id = project_id
            repo.claimed_by_user_id = actor_principal.user_id
            db.query(RepositoryAccessModel).filter(RepositoryAccessModel.repository_id == repo.id).delete(synchronize_session=False)
        elif repo.organization_id != organization_id or repo.project_id != project_id:
            raise ResourceIsolationError("Linked repository belongs to a different project.", status_code=409)

        if audit.target_id:
            target = db.query(TargetModel).filter(TargetModel.id == audit.target_id).first()
            if target is None:
                raise ResourceIsolationError("Linked target not found.", status_code=404)
            if target.organization_id is None:
                if target.session_id != legacy_session_id.strip():
                    raise ResourceIsolationError("Legacy target ownership proof failed.", status_code=403)
                target.organization_id = organization_id
                target.project_id = project_id
                target.claimed_by_user_id = actor_principal.user_id
            elif target.organization_id != organization_id or target.project_id != project_id:
                raise ResourceIsolationError("Linked target belongs to a different project.", status_code=409)

        claimed_rows = (
            db.query(AuditModel)
            .filter(
                AuditModel.id == audit.id,
                AuditModel.organization_id.is_(None),
                AuditModel.project_id.is_(None),
            )
            .update(
                {
                    "organization_id": organization_id,
                    "project_id": project_id,
                    "claimed_by_user_id": actor_principal.user_id,
                },
                synchronize_session=False,
            )
        )
        if claimed_rows != 1:
            raise ResourceIsolationError("Audit has already been claimed.", status_code=409, reason_code="ALREADY_CLAIMED")
        _record_transition_event(
            db,
            actor=actor_principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.PROJECT_ADMIN,
            resource_type="audit",
            resource_id=audit.id,
            decision="ROLE_CHANGE",
            reason_code="CLAIM_LEGACY_AUDIT",
        )
        db.commit()
        db.refresh(audit)
        return audit
    except ResourceIsolationError:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        raise ResourceIsolationError("Audit claim failed.", status_code=500) from exc


def get_tenant_dashboard_stats(
    db: Session,
    *,
    actor_principal: AuthenticatedPrincipal,
    organization_id: str,
    project_id: Optional[str] = None,
) -> dict:
    """Compute strictly tenant/project-scoped dashboard aggregates."""
    scopes = [
        (org_id, proj_id)
        for org_id, proj_id in authorized_project_scopes(db, actor_principal, Permission.ASSESSMENT_READ)
        if org_id == organization_id and (project_id is None or proj_id == project_id)
    ]
    if not scopes:
        # Check if user has ORG_READ at org scope for empty dashboard vs 404
        decision = authorize(
            db,
            AuthorizationRequest(
                principal=actor_principal,
                permission=Permission.ORG_READ,
                organization_id=organization_id,
                project_id=project_id,
                resource_type="dashboard",
                resource_id=project_id or organization_id,
            ),
        )
        if not decision.allowed:
            raise ResourceIsolationError("Resource not found.", status_code=404)
        return {"repositories": 0, "targets": 0, "audits": 0, "findings": 0}

    repo_count = db.query(func.count(RepositoryModel.id)).filter(
        RepositoryModel.organization_id.isnot(None),
        tuple_(RepositoryModel.organization_id, RepositoryModel.project_id).in_(scopes),
    ).scalar() or 0
    target_count = db.query(func.count(TargetModel.id)).filter(
        TargetModel.organization_id.isnot(None),
        tuple_(TargetModel.organization_id, TargetModel.project_id).in_(scopes),
    ).scalar() or 0
    audit_count = db.query(func.count(AuditModel.id)).filter(
        AuditModel.organization_id.isnot(None),
        tuple_(AuditModel.organization_id, AuditModel.project_id).in_(scopes),
    ).scalar() or 0
    finding_count = (
        db.query(func.count(FindingModel.id))
        .join(AuditModel, AuditModel.id == FindingModel.audit_id)
        .filter(
            AuditModel.organization_id.isnot(None),
            tuple_(AuditModel.organization_id, AuditModel.project_id).in_(scopes),
        )
        .scalar()
        or 0
    )
    return {
        "repositories": int(repo_count),
        "targets": int(target_count),
        "audits": int(audit_count),
        "findings": int(finding_count),
    }
