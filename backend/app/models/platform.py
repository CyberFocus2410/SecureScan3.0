"""Multi-tenant platform foundation ORM models (Phase 02.1)."""
from datetime import datetime
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.core.db import Base
from app.models.models import generate_uuid


class UserModel(Base):
    """Internal platform user identity decoupled from external IdP claims."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "status IN ('ACTIVE', 'DISABLED', 'SUSPENDED', 'PENDING')",
            name="ck_users_status",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    status = Column(String(20), nullable=False, default="ACTIVE")
    display_name = Column(String(255), nullable=True)
    email = Column(String(320), nullable=True, index=True)
    email_verified = Column(Boolean, nullable=False, default=False)
    disabled_at = Column(DateTime, nullable=True)
    disabled_reason = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    external_identities = relationship(
        "ExternalIdentityModel",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    organization_memberships = relationship(
        "OrganizationMembershipModel",
        back_populates="user",
        cascade="all, delete-orphan",
    )


class ExternalIdentityModel(Base):
    """External identity provider link keyed by (issuer, subject)."""

    __tablename__ = "external_identities"
    __table_args__ = (
        UniqueConstraint("issuer", "subject", name="uq_external_identities_issuer_subject"),
        CheckConstraint(
            "issuer <> '' AND subject <> '' AND provider_name <> ''",
            name="ck_external_identities_nonempty",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    provider_name = Column(String(64), nullable=False)
    issuer = Column(String(512), nullable=False)
    subject = Column(String(255), nullable=False)
    email_at_provider = Column(String(320), nullable=True)
    email_verified_at_provider = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    user = relationship("UserModel", back_populates="external_identities")


class OrganizationModel(Base):
    """Tenant organization boundary."""

    __tablename__ = "organizations"
    __table_args__ = (
        CheckConstraint(
            "status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')",
            name="ck_organizations_status",
        ),
        CheckConstraint("slug <> '' AND name <> ''", name="ck_organizations_nonempty"),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    name = Column(String(255), nullable=False)
    slug = Column(String(100), nullable=False, unique=True, index=True)
    status = Column(String(20), nullable=False, default="ACTIVE")
    created_by_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    memberships = relationship(
        "OrganizationMembershipModel",
        back_populates="organization",
        cascade="all, delete-orphan",
    )
    projects = relationship(
        "ProjectModel",
        back_populates="organization",
        cascade="all, delete-orphan",
    )


class OrganizationMembershipModel(Base):
    """Explicit user membership and role assignment within an organization."""

    __tablename__ = "organization_memberships"
    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="uq_org_memberships_org_user"),
        CheckConstraint(
            "status IN ('ACTIVE', 'INVITED', 'SUSPENDED', 'REVOKED')",
            name="ck_org_memberships_status",
        ),
        CheckConstraint("role_key <> ''", name="ck_org_memberships_role_nonempty"),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id = Column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role_key = Column(String(64), nullable=False)
    status = Column(String(20), nullable=False, default="ACTIVE")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    organization = relationship("OrganizationModel", back_populates="memberships")
    user = relationship("UserModel", back_populates="organization_memberships")


class ProjectModel(Base):
    """Project owned by exactly one organization."""

    __tablename__ = "projects"
    __table_args__ = (
        UniqueConstraint("organization_id", "slug", name="uq_projects_org_slug"),
        UniqueConstraint("organization_id", "id", name="uq_projects_org_id"),
        CheckConstraint(
            "status IN ('ACTIVE', 'ARCHIVED', 'SUSPENDED')",
            name="ck_projects_status",
        ),
        CheckConstraint("slug <> '' AND name <> ''", name="ck_projects_nonempty"),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = Column(String(255), nullable=False)
    slug = Column(String(100), nullable=False)
    status = Column(String(20), nullable=False, default="ACTIVE")
    created_by_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    organization = relationship("OrganizationModel", back_populates="projects")
    memberships = relationship(
        "ProjectMembershipModel",
        back_populates="project",
        cascade="all, delete-orphan",
        overlaps="organization_membership",
    )


class ProjectMembershipModel(Base):
    """Project membership constrained to both owning organization and org membership."""

    __tablename__ = "project_memberships"
    __table_args__ = (
        UniqueConstraint("project_id", "user_id", name="uq_project_memberships_project_user"),
        ForeignKeyConstraint(
            ["organization_id", "project_id"],
            ["projects.organization_id", "projects.id"],
            ondelete="CASCADE",
            name="fk_project_memberships_org_project",
        ),
        ForeignKeyConstraint(
            ["organization_id", "user_id"],
            ["organization_memberships.organization_id", "organization_memberships.user_id"],
            ondelete="CASCADE",
            name="fk_project_memberships_org_user",
        ),
        CheckConstraint(
            "status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')",
            name="ck_project_memberships_status",
        ),
        CheckConstraint("role_key <> ''", name="ck_project_memberships_role_nonempty"),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    user_id = Column(String(36), nullable=False, index=True)
    role_key = Column(String(64), nullable=False)
    status = Column(String(20), nullable=False, default="ACTIVE")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    project = relationship(
        "ProjectModel",
        back_populates="memberships",
        overlaps="organization_membership",
    )
    organization_membership = relationship(
        "OrganizationMembershipModel",
        overlaps="memberships,project",
    )


class OidcAuthTransactionModel(Base):
    """Short-lived, single-use OIDC Authorization Code + PKCE transaction state."""

    __tablename__ = "oidc_auth_transactions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING', 'CONSUMED', 'EXPIRED', 'FAILED')",
            name="ck_oidc_auth_transactions_status",
        ),
        CheckConstraint(
            "state_hash <> '' AND nonce_hash <> '' AND pkce_verifier <> '' AND client_binding_hash <> ''",
            name="ck_oidc_auth_transactions_nonempty",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    state_hash = Column(String(64), nullable=False, unique=True, index=True)
    nonce_hash = Column(String(64), nullable=False)
    pkce_verifier = Column(String(128), nullable=False)
    client_binding_hash = Column(String(64), nullable=False)
    provider_name = Column(String(64), nullable=False)
    issuer = Column(String(512), nullable=False)
    redirect_uri = Column(String(512), nullable=False)
    return_to = Column(String(512), nullable=True)
    status = Column(String(20), nullable=False, default="PENDING")
    intent = Column(String(20), nullable=False, default="login")
    linking_user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    code_challenge_method = Column(String(16), nullable=False, default="S256")
    expires_at = Column(DateTime, nullable=False, index=True)
    consumed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class AuthenticatedSessionModel(Base):
    """Server-side opaque authenticated session with rotation and revocation metadata."""

    __tablename__ = "authenticated_sessions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('ACTIVE', 'REVOKED', 'EXPIRED')",
            name="ck_authenticated_sessions_status",
        ),
        CheckConstraint(
            "credential_hash <> '' AND csrf_token_hash <> ''",
            name="ck_authenticated_sessions_nonempty",
        ),
        CheckConstraint(
            "rotation_count >= 0",
            name="ck_authenticated_sessions_rotation_count",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    credential_hash = Column(String(64), nullable=False, unique=True, index=True)
    csrf_token_hash = Column(String(64), nullable=False)
    status = Column(String(20), nullable=False, default="ACTIVE")
    auth_provider = Column(String(64), nullable=False)
    issuer = Column(String(512), nullable=False)
    subject = Column(String(255), nullable=False)
    rotation_count = Column(Integer, nullable=False, default=0)
    last_rotated_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_activity_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    idle_expires_at = Column(DateTime, nullable=False, index=True)
    absolute_expires_at = Column(DateTime, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True)
    revocation_reason = Column(String(255), nullable=True)

    user = relationship("UserModel")
    audit_events = relationship(
        "SessionAuditEventModel",
        back_populates="session",
        cascade="all, delete-orphan",
    )


class SessionAuditEventModel(Base):
    """Security-sensitive session lifecycle audit events (never stores raw secrets)."""

    __tablename__ = "session_audit_events"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('ISSUED', 'RENEWED', 'EXPIRED', 'REVOKED', 'LOGOUT', 'REJECTED')",
            name="ck_session_audit_events_type",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    session_id = Column(
        String(36),
        ForeignKey("authenticated_sessions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type = Column(String(32), nullable=False)
    reason = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    session = relationship("AuthenticatedSessionModel", back_populates="audit_events")


class AuthorizationAuditEventModel(Base):
    """Security-sensitive authorization, role-change, and admin revocation audit log."""

    __tablename__ = "authorization_audit_events"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('ALLOW', 'DENY', 'ROLE_CHANGE', 'REVOCATION')",
            name="ck_authz_audit_events_decision",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    actor_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    principal_type = Column(String(32), nullable=False)
    organization_id = Column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    project_id = Column(
        String(36),
        ForeignKey("projects.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    permission = Column(String(64), nullable=False)
    resource_type = Column(String(64), nullable=True)
    resource_id = Column(String(64), nullable=True)
    decision = Column(String(16), nullable=False)
    reason_code = Column(String(64), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
