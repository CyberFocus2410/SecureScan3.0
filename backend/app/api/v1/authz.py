"""Scoped organization & membership governance endpoints (Phase 02.4)."""
from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth.session_deps import require_csrf_and_origin
from app.auth.session_service import ValidatedSession
from app.authorization.deps import require_org_permission
from app.authorization.engine import AuthorizationDeniedError
from app.authorization.interfaces import AuthorizationDecision
from app.authorization.membership_service import (
    MembershipGovernanceError,
    admin_revoke_user_sessions_in_org,
    assign_organization_role,
    bootstrap_organization_with_owner,
    revoke_organization_membership,
)
from app.authorization.permissions import Permission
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
