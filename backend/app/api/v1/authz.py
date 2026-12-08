"""Scoped organization & membership governance endpoints (Phase 02.4)."""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.auth.session_deps import get_authenticated_principal, require_csrf_and_origin
from app.auth.session_service import ValidatedSession
from app.authorization.deps import require_org_permission
from app.authorization.engine import AuthorizationDeniedError, authorize, require_authorized
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationDecision, AuthorizationRequest
from app.authorization.membership_service import (
    MembershipGovernanceError,
    admin_revoke_user_sessions_in_org,
    assign_organization_role,
    assign_project_role,
    bootstrap_organization_with_owner,
    revoke_organization_membership,
)
from app.authorization.permissions import Permission
from app.authorization.resource_isolation import (
    ResourceIsolationError,
    claim_legacy_audit,
    claim_legacy_repository,
    claim_legacy_target,
    create_tenant_project,
    get_tenant_dashboard_stats,
)
from app.core.db import get_db
from app.models.platform import (
    AuthorizationAuditEventModel,
    OrganizationMembershipModel,
    OrganizationModel,
    ProjectMembershipModel,
    ProjectModel,
)

router = APIRouter(prefix="/organizations", tags=["Organizations & RBAC"])


class OrgCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=255)
    slug: str = Field(min_length=1, max_length=100)


class OrgResponse(BaseModel):
    id: str
    name: str
    slug: str
    status: str


class RoleAssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role_key: str = Field(min_length=1, max_length=64)


class MembershipResponse(BaseModel):
    id: str
    organization_id: str
    user_id: str
    role_key: str
    status: str


class AdminSessionRevokeResponse(BaseModel):
    revoked_count: int


@router.post("", response_model=OrgResponse, status_code=status.HTTP_201_CREATED)
def create_org_endpoint(
    payload: OrgCreateRequest,
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Bootstrap a new organization with the authenticated caller as initial org_owner."""
    response.headers["Cache-Control"] = "no-store"
    try:
        org, _ = bootstrap_organization_with_owner(
            db,
            creator_principal=validated.principal,
            name=payload.name,
            slug=payload.slug,
        )
    except MembershipGovernanceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return OrgResponse(id=org.id, name=org.name, slug=org.slug, status=org.status)


@router.get("/{org_id}/members", response_model=list[MembershipResponse])
def list_org_members(
    org_id: str,
    response: Response,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _decision: AuthorizationDecision = Depends(require_org_permission(Permission.ORG_READ)),
    db: Session = Depends(get_db),
):
    """List organization memberships (requires ORG_READ in org_id)."""
    response.headers["Cache-Control"] = "no-store"
    rows = db.query(OrganizationMembershipModel).filter_by(organization_id=org_id).offset(offset).limit(limit).all()
    return [
        MembershipResponse(
            id=r.id,
            organization_id=r.organization_id,
            user_id=r.user_id,
            role_key=r.role_key,
            status=r.status,
        )
        for r in rows
    ]


@router.post("/{org_id}/members/{user_id}/role", response_model=MembershipResponse)
def assign_org_member_role(
    org_id: str,
    user_id: str,
    payload: RoleAssignRequest,
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Assign or update an organization member's role."""
    response.headers["Cache-Control"] = "no-store"
    try:
        mem = assign_organization_role(
            db,
            actor_principal=validated.principal,
            organization_id=org_id,
            target_user_id=user_id,
            target_role_key=payload.role_key,
        )
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
    except MembershipGovernanceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return MembershipResponse(
        id=mem.id,
        organization_id=mem.organization_id,
        user_id=mem.user_id,
        role_key=mem.role_key,
        status=mem.status,
    )


@router.post("/{org_id}/members/{user_id}/revoke")
def revoke_org_member(
    org_id: str,
    user_id: str,
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Revoke an organization membership."""
    response.headers["Cache-Control"] = "no-store"
    try:
        revoked = revoke_organization_membership(
            db,
            actor_principal=validated.principal,
            organization_id=org_id,
            target_user_id=user_id,
        )
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
    except MembershipGovernanceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"revoked": revoked}


@router.post("/{org_id}/users/{user_id}/sessions/revoke", response_model=AdminSessionRevokeResponse)
def admin_revoke_org_user_sessions(
    org_id: str,
    user_id: str,
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Revoke all active sessions for a user belonging to org_id (requires MEMBERSHIP_MANAGE)."""
    response.headers["Cache-Control"] = "no-store"
    try:
        count = admin_revoke_user_sessions_in_org(
            db,
            actor_principal=validated.principal,
            organization_id=org_id,
            target_user_id=user_id,
        )
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
    except MembershipGovernanceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return AdminSessionRevokeResponse(revoked_count=count)


class ProjectCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=255)
    slug: str = Field(min_length=1, max_length=100)


class ProjectResponse(BaseModel):
    id: str
    organization_id: str
    name: str
    slug: str
    status: str


class LegacyClaimRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    resource_type: str = Field(pattern="^(repository|target|audit)$")
    resource_id: str = Field(min_length=1, max_length=64)
    legacy_session_id: str = Field(min_length=1, max_length=64)


@router.post("/{org_id}/projects", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
def create_project_endpoint(
    org_id: str,
    payload: ProjectCreateRequest,
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Create a project inside org_id (requires PROJECT_ADMIN)."""
    response.headers["Cache-Control"] = "no-store"
    try:
        proj = create_tenant_project(
            db,
            actor_principal=validated.principal,
            organization_id=org_id,
            name=payload.name,
            slug=payload.slug,
        )
        if validated.principal.user_id:
            from app.authorization.permissions import RoleKey
            from app.services.platform_foundation import add_project_membership

            org_mem = (
                db.query(OrganizationMembershipModel)
                .filter_by(organization_id=org_id, user_id=validated.principal.user_id, status="ACTIVE")
                .first()
            )
            creator_role = (
                RoleKey.ORG_OWNER.value
                if (org_mem is not None and org_mem.role_key == RoleKey.ORG_OWNER.value)
                else RoleKey.SECURITY_ENGINEER.value
            )
            add_project_membership(
                db,
                organization_id=org_id,
                project_id=proj.id,
                user_id=validated.principal.user_id,
                role_key=creator_role,
                status="ACTIVE",
            )
            db.commit()
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
    except ResourceIsolationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return ProjectResponse(id=proj.id, organization_id=proj.organization_id, name=proj.name, slug=proj.slug, status=proj.status)


@router.post("/{org_id}/projects/{project_id}/members/{user_id}/role")
def assign_project_member_role_endpoint(
    org_id: str,
    project_id: str,
    user_id: str,
    payload: RoleAssignRequest,
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Assign a project-scoped role inside org_id/project_id."""
    response.headers["Cache-Control"] = "no-store"
    try:
        pm = assign_project_role(
            db,
            actor_principal=validated.principal,
            organization_id=org_id,
            project_id=project_id,
            target_user_id=user_id,
            target_role_key=payload.role_key,
        )
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
    except MembershipGovernanceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"id": pm.id, "organization_id": pm.organization_id, "project_id": pm.project_id, "user_id": pm.user_id, "role_key": pm.role_key, "status": pm.status}


@router.post("/{org_id}/projects/{project_id}/legacy/claim")
def claim_legacy_resource_endpoint(
    org_id: str,
    project_id: str,
    payload: LegacyClaimRequest,
    response: Response,
    validated: ValidatedSession = Depends(require_csrf_and_origin),
    db: Session = Depends(get_db),
):
    """Explicitly claim a legacy session-scoped resource into org_id/project_id."""
    response.headers["Cache-Control"] = "no-store"
    try:
        if payload.resource_type == "repository":
            res = claim_legacy_repository(db, actor_principal=validated.principal, repository_id=payload.resource_id, legacy_session_id=payload.legacy_session_id, organization_id=org_id, project_id=project_id)
        elif payload.resource_type == "target":
            res = claim_legacy_target(db, actor_principal=validated.principal, target_id=payload.resource_id, legacy_session_id=payload.legacy_session_id, organization_id=org_id, project_id=project_id)
        else:
            res = claim_legacy_audit(db, actor_principal=validated.principal, audit_id=payload.resource_id, legacy_session_id=payload.legacy_session_id, organization_id=org_id, project_id=project_id)
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
    except ResourceIsolationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"claimed": True, "resource_type": payload.resource_type, "resource_id": res.id, "organization_id": res.organization_id, "project_id": res.project_id}


class OrgSummaryResponse(BaseModel):
    id: str
    name: str
    slug: str
    status: str
    role_key: str


@router.get("", response_model=list[OrgSummaryResponse])
def list_my_organizations(
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
):
    """List active organizations where the authenticated user holds an active membership."""
    response.headers["Cache-Control"] = "no-store"
    rows = (
        db.query(OrganizationModel, OrganizationMembershipModel.role_key)
        .join(OrganizationMembershipModel, OrganizationMembershipModel.organization_id == OrganizationModel.id)
        .filter(
            OrganizationMembershipModel.user_id == principal.user_id,
            OrganizationMembershipModel.status == "ACTIVE",
            OrganizationModel.status == "ACTIVE",
        )
        .order_by(OrganizationModel.created_at.asc())
        .all()
    )
    return [
        OrgSummaryResponse(id=org.id, name=org.name, slug=org.slug, status=org.status, role_key=role_key)
        for org, role_key in rows
    ]


@router.get("/{org_id}", response_model=OrgResponse)
def get_organization_detail(
    org_id: str,
    response: Response,
    _decision: AuthorizationDecision = Depends(require_org_permission(Permission.ORG_READ)),
    db: Session = Depends(get_db),
):
    """Retrieve organization details (requires ORG_READ)."""
    response.headers["Cache-Control"] = "no-store"
    org = db.get(OrganizationModel, org_id)
    if org is None or org.status != "ACTIVE":
        raise HTTPException(status_code=404, detail="Resource not found.")
    return OrgResponse(id=org.id, name=org.name, slug=org.slug, status=org.status)


@router.get("/{org_id}/projects", response_model=list[ProjectResponse])
def list_org_projects(
    org_id: str,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
):
    """List active projects in org_id authorized for the current user."""
    response.headers["Cache-Control"] = "no-store"
    try:
        require_authorized(
            db,
            AuthorizationRequest(
                principal=principal,
                permission=Permission.ORG_READ,
                organization_id=org_id,
                resource_type="organization",
                resource_id=org_id,
            ),
            not_found_on_deny=True,
        )
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc

    all_projects = (
        db.query(ProjectModel)
        .filter(ProjectModel.organization_id == org_id, ProjectModel.status == "ACTIVE")
        .order_by(ProjectModel.created_at.asc())
        .all()
    )
    authorized_projects: list[ProjectResponse] = []
    for proj in all_projects:
        decision = authorize(
            db,
            AuthorizationRequest(
                principal=principal,
                permission=Permission.PROJECT_READ,
                organization_id=org_id,
                project_id=proj.id,
                resource_type="project",
                resource_id=proj.id,
            ),
        )
        if decision.allowed:
            authorized_projects.append(
                ProjectResponse(id=proj.id, organization_id=proj.organization_id, name=proj.name, slug=proj.slug, status=proj.status)
            )
    return authorized_projects


@router.get("/{org_id}/projects/{project_id}", response_model=ProjectResponse)
def get_project_detail(
    org_id: str,
    project_id: str,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
):
    """Retrieve project details (requires PROJECT_READ in org_id/project_id)."""
    response.headers["Cache-Control"] = "no-store"
    try:
        require_authorized(
            db,
            AuthorizationRequest(
                principal=principal,
                permission=Permission.PROJECT_READ,
                organization_id=org_id,
                project_id=project_id,
                resource_type="project",
                resource_id=project_id,
            ),
            not_found_on_deny=True,
        )
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
    proj = db.get(ProjectModel, project_id)
    if proj is None or proj.organization_id != org_id or proj.status != "ACTIVE":
        raise HTTPException(status_code=404, detail="Resource not found.")
    return ProjectResponse(id=proj.id, organization_id=proj.organization_id, name=proj.name, slug=proj.slug, status=proj.status)


@router.get("/{org_id}/projects/{project_id}/members")
def list_project_members(
    org_id: str,
    project_id: str,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
):
    """List project memberships (requires PROJECT_READ in org_id/project_id)."""
    response.headers["Cache-Control"] = "no-store"
    try:
        require_authorized(
            db,
            AuthorizationRequest(
                principal=principal,
                permission=Permission.PROJECT_READ,
                organization_id=org_id,
                project_id=project_id,
                resource_type="project",
                resource_id=project_id,
            ),
            not_found_on_deny=True,
        )
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
    rows = db.query(ProjectMembershipModel).filter_by(organization_id=org_id, project_id=project_id).all()
    return [
        {"id": r.id, "organization_id": r.organization_id, "project_id": r.project_id, "user_id": r.user_id, "role_key": r.role_key, "status": r.status}
        for r in rows
    ]


@router.get("/{org_id}/dashboard")
def org_dashboard_endpoint(
    org_id: str,
    response: Response,
    project_id: Optional[str] = None,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
):
    """Return strictly tenant/project-scoped dashboard aggregates."""
    response.headers["Cache-Control"] = "no-store"
    try:
        return get_tenant_dashboard_stats(db, actor_principal=principal, organization_id=org_id, project_id=project_id)
    except ResourceIsolationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/{org_id}/audit-logs")
def list_org_audit_logs(
    org_id: str,
    response: Response,
    limit: int = 50,
    principal: AuthenticatedPrincipal = Depends(get_authenticated_principal),
    db: Session = Depends(get_db),
):
    """List tenant-scoped authorization audit events (requires AUDIT_LOG_READ in org_id)."""
    response.headers["Cache-Control"] = "no-store"
    try:
        require_authorized(
            db,
            AuthorizationRequest(
                principal=principal,
                permission=Permission.AUDIT_LOG_READ,
                organization_id=org_id,
                resource_type="organization",
                resource_id=org_id,
            ),
            not_found_on_deny=True,
        )
    except AuthorizationDeniedError as exc:
        raise HTTPException(status_code=exc.status_code, detail="Resource not found.") from exc
    bounded_limit = max(1, min(200, limit))
    rows = (
        db.query(AuthorizationAuditEventModel)
        .filter(AuthorizationAuditEventModel.organization_id == org_id)
        .order_by(AuthorizationAuditEventModel.created_at.desc())
        .limit(bounded_limit)
        .all()
    )
    return [
        {
            "id": r.id,
            "actor_user_id": r.actor_user_id,
            "principal_type": r.principal_type,
            "organization_id": r.organization_id,
            "project_id": r.project_id,
            "permission": r.permission,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "decision": r.decision,
            "reason_code": r.reason_code,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
