"""Scoped organization & membership governance endpoints (Phase 02.4)."""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth.session_deps import get_authenticated_principal, require_csrf_and_origin
from app.auth.session_service import ValidatedSession
from app.authorization.deps import require_org_permission
from app.authorization.engine import AuthorizationDeniedError
from app.authorization.interfaces import AuthenticatedPrincipal, AuthorizationDecision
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
from app.models.platform import OrganizationMembershipModel

router = APIRouter(prefix="/organizations", tags=["Organizations & RBAC"])


class OrgCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    slug: str = Field(min_length=1, max_length=100)


class OrgResponse(BaseModel):
    id: str
    name: str
    slug: str
    status: str


class RoleAssignRequest(BaseModel):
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
    _decision: AuthorizationDecision = Depends(require_org_permission(Permission.ORG_READ)),
    db: Session = Depends(get_db),
):
    """List organization memberships (requires ORG_READ in org_id)."""
    response.headers["Cache-Control"] = "no-store"
    rows = db.query(OrganizationMembershipModel).filter_by(organization_id=org_id).all()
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
    name: str = Field(min_length=1, max_length=255)
    slug: str = Field(min_length=1, max_length=100)


class ProjectResponse(BaseModel):
    id: str
    organization_id: str
    name: str
    slug: str
    status: str


class LegacyClaimRequest(BaseModel):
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
