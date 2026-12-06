"""Internal persistence and integrity boundaries for the platform foundation (Phase 02.1).

These services provide transactional persistence for users, external identity links,
organizations, organization memberships, projects, and project memberships.
Public HTTP endpoints and full RBAC/OIDC flows belong to Phases 02.2–02.6.
"""
from datetime import datetime
from typing import Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.authorization.permissions import RoleKey
from app.models.platform import (
    ExternalIdentityModel,
    OrganizationMembershipModel,
    OrganizationModel,
    ProjectMembershipModel,
    ProjectModel,
    UserModel,
)


class FoundationValidationError(ValueError):
    """Raised when platform foundation invariants or inputs are invalid."""


class FoundationConflictError(ValueError):
    """Raised when a database uniqueness or relational integrity constraint is violated."""


_VALID_USER_STATUSES = frozenset({"ACTIVE", "DISABLED", "SUSPENDED", "PENDING"})
_VALID_ORG_STATUSES = frozenset({"ACTIVE", "SUSPENDED", "ARCHIVED"})
_VALID_ORG_MEMBERSHIP_STATUSES = frozenset({"ACTIVE", "INVITED", "SUSPENDED", "REVOKED"})
_VALID_PROJECT_STATUSES = frozenset({"ACTIVE", "ARCHIVED", "SUSPENDED"})
_VALID_PROJECT_MEMBERSHIP_STATUSES = frozenset({"ACTIVE", "SUSPENDED", "REVOKED"})
_VALID_ROLE_KEYS = frozenset(role.value for role in RoleKey)


def _normalize_optional_email(email: Optional[str]) -> Optional[str]:
    if email is None:
        return None
    cleaned = email.strip().lower()
    if not cleaned:
        return None
    if "@" not in cleaned or len(cleaned) > 320:
        raise FoundationValidationError("Email address format is invalid.")
    return cleaned


def _require_nonempty(value: str, field_name: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        raise FoundationValidationError(f"'{field_name}' must be non-empty.")
    return cleaned


def _validate_role_key(role_key: str) -> str:
    cleaned = _require_nonempty(role_key, "role_key")
    if cleaned not in _VALID_ROLE_KEYS:
        raise FoundationValidationError(f"Unknown role_key '{cleaned}'.")
    return cleaned


def create_user(
    db: Session,
    *,
    display_name: Optional[str] = None,
    email: Optional[str] = None,
    email_verified: bool = False,
    status: str = "ACTIVE",
    disabled_reason: Optional[str] = None,
) -> UserModel:
    """Create and persist an internal user identity."""
    if status not in _VALID_USER_STATUSES:
        raise FoundationValidationError(f"Invalid user status '{status}'.")
    normalized_email = _normalize_optional_email(email)
    disabled_at = datetime.utcnow() if status == "DISABLED" else None

    user = UserModel(
        status=status,
        display_name=display_name.strip() if display_name else None,
        email=normalized_email,
        email_verified=bool(email_verified) if normalized_email else False,
        disabled_at=disabled_at,
        disabled_reason=disabled_reason.strip() if disabled_reason else None,
    )
    try:
        with db.begin_nested():
            db.add(user)
            db.flush()
    except IntegrityError as exc:
        raise FoundationConflictError("Failed to persist user identity.") from exc
    return user


def link_external_identity(
    db: Session,
    *,
    user_id: str,
    provider_name: str,
    issuer: str,
    subject: str,
    email_at_provider: Optional[str] = None,
    email_verified_at_provider: bool = False,
) -> ExternalIdentityModel:
    """Associate an external (issuer, subject) identity with an existing internal user."""
    clean_user_id = _require_nonempty(user_id, "user_id")
    clean_provider = _require_nonempty(provider_name, "provider_name")
    clean_issuer = _require_nonempty(issuer, "issuer")
    clean_subject = _require_nonempty(subject, "subject")

    if db.get(UserModel, clean_user_id) is None:
        raise FoundationValidationError(f"User '{clean_user_id}' does not exist.")

    link = ExternalIdentityModel(
        user_id=clean_user_id,
        provider_name=clean_provider,
        issuer=clean_issuer,
        subject=clean_subject,
        email_at_provider=_normalize_optional_email(email_at_provider),
        email_verified_at_provider=bool(email_verified_at_provider),
    )
    try:
        with db.begin_nested():
            db.add(link)
            db.flush()
    except IntegrityError as exc:
        raise FoundationConflictError(
            "External identity for this issuer and subject is already linked."
        ) from exc
    return link


def get_user_by_external_identity(
    db: Session,
    *,
    issuer: str,
    subject: str,
) -> Optional[UserModel]:
    """Look up an internal user strictly by verified (issuer, subject) pair."""
    clean_issuer = _require_nonempty(issuer, "issuer")
    clean_subject = _require_nonempty(subject, "subject")
    link = (
        db.query(ExternalIdentityModel)
        .filter(
            ExternalIdentityModel.issuer == clean_issuer,
            ExternalIdentityModel.subject == clean_subject,
        )
        .first()
    )
    if link is None:
        return None
    return db.get(UserModel, link.user_id)


def create_organization(
    db: Session,
    *,
    name: str,
    slug: str,
    created_by_user_id: Optional[str] = None,
    status: str = "ACTIVE",
) -> OrganizationModel:
    """Create and persist a tenant organization."""
    clean_name = _require_nonempty(name, "name")
    clean_slug = _require_nonempty(slug, "slug").lower()
    if status not in _VALID_ORG_STATUSES:
        raise FoundationValidationError(f"Invalid organization status '{status}'.")
    if created_by_user_id is not None and db.get(UserModel, created_by_user_id) is None:
        raise FoundationValidationError(f"Creator user '{created_by_user_id}' does not exist.")

    org = OrganizationModel(
        name=clean_name,
        slug=clean_slug,
        status=status,
        created_by_user_id=created_by_user_id,
    )
    try:
        with db.begin_nested():
            db.add(org)
            db.flush()
    except IntegrityError as exc:
        raise FoundationConflictError(f"Organization slug '{clean_slug}' already exists.") from exc
    return org


def add_organization_membership(
    db: Session,
    *,
    organization_id: str,
    user_id: str,
    role_key: str,
    status: str = "ACTIVE",
) -> OrganizationMembershipModel:
    """Persist an organization membership for a user."""
    clean_org_id = _require_nonempty(organization_id, "organization_id")
    clean_user_id = _require_nonempty(user_id, "user_id")
    clean_role = _validate_role_key(role_key)
    if status not in _VALID_ORG_MEMBERSHIP_STATUSES:
        raise FoundationValidationError(f"Invalid membership status '{status}'.")

    if db.get(OrganizationModel, clean_org_id) is None:
        raise FoundationValidationError(f"Organization '{clean_org_id}' does not exist.")
    if db.get(UserModel, clean_user_id) is None:
        raise FoundationValidationError(f"User '{clean_user_id}' does not exist.")

    membership = OrganizationMembershipModel(
        organization_id=clean_org_id,
        user_id=clean_user_id,
        role_key=clean_role,
        status=status,
    )
    try:
        with db.begin_nested():
            db.add(membership)
            db.flush()
    except IntegrityError as exc:
        raise FoundationConflictError("User is already a member of this organization.") from exc
    return membership


def create_project(
    db: Session,
    *,
    organization_id: str,
    name: str,
    slug: str,
    created_by_user_id: Optional[str] = None,
    status: str = "ACTIVE",
) -> ProjectModel:
    """Create and persist a project explicitly owned by an organization."""
    clean_org_id = _require_nonempty(organization_id, "organization_id")
    clean_name = _require_nonempty(name, "name")
    clean_slug = _require_nonempty(slug, "slug").lower()
    if status not in _VALID_PROJECT_STATUSES:
        raise FoundationValidationError(f"Invalid project status '{status}'.")
    if db.get(OrganizationModel, clean_org_id) is None:
        raise FoundationValidationError(f"Organization '{clean_org_id}' does not exist.")
    if created_by_user_id is not None and db.get(UserModel, created_by_user_id) is None:
        raise FoundationValidationError(f"Creator user '{created_by_user_id}' does not exist.")

    project = ProjectModel(
        organization_id=clean_org_id,
        name=clean_name,
        slug=clean_slug,
        status=status,
        created_by_user_id=created_by_user_id,
    )
    try:
        with db.begin_nested():
            db.add(project)
            db.flush()
    except IntegrityError as exc:
        raise FoundationConflictError(
            f"Project slug '{clean_slug}' already exists in organization '{clean_org_id}'."
        ) from exc
    return project


def add_project_membership(
    db: Session,
    *,
    organization_id: str,
    project_id: str,
    user_id: str,
    role_key: str,
    status: str = "ACTIVE",
) -> ProjectMembershipModel:
    """Persist a project membership, enforcing same-organization project & user integrity."""
    clean_org_id = _require_nonempty(organization_id, "organization_id")
    clean_project_id = _require_nonempty(project_id, "project_id")
    clean_user_id = _require_nonempty(user_id, "user_id")
    clean_role = _validate_role_key(role_key)
    if status not in _VALID_PROJECT_MEMBERSHIP_STATUSES:
        raise FoundationValidationError(f"Invalid project membership status '{status}'.")

    project = db.get(ProjectModel, clean_project_id)
    if project is None or project.organization_id != clean_org_id:
        raise FoundationValidationError(
            f"Project '{clean_project_id}' does not belong to organization '{clean_org_id}'."
        )

    org_membership = (
        db.query(OrganizationMembershipModel)
        .filter(
            OrganizationMembershipModel.organization_id == clean_org_id,
            OrganizationMembershipModel.user_id == clean_user_id,
        )
        .first()
    )
    if org_membership is None:
        raise FoundationValidationError(
            f"User '{clean_user_id}' is not a member of organization '{clean_org_id}'."
        )

    membership = ProjectMembershipModel(
        organization_id=clean_org_id,
        project_id=clean_project_id,
        user_id=clean_user_id,
        role_key=clean_role,
        status=status,
    )
    try:
        with db.begin_nested():
            db.add(membership)
            db.flush()
    except IntegrityError as exc:
        raise FoundationConflictError("User is already a member of this project.") from exc
    return membership


def get_project_with_owner(
    db: Session,
    *,
    organization_id: str,
    project_id: str,
) -> Optional[ProjectModel]:
    """Explicit ownership lookup ensuring the project belongs to the given organization."""
    return (
        db.query(ProjectModel)
        .filter(
            ProjectModel.id == project_id,
            ProjectModel.organization_id == organization_id,
        )
        .first()
    )
