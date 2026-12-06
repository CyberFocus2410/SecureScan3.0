"""Tests for Phase 02.1 multi-tenant identity, organization, project, and migration foundation."""
import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.authorization.permissions import Permission, RoleKey, permissions_for_role
from app.core.db import Base
import app.models  # noqa: F401
from app.models.platform import (
    ExternalIdentityModel,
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
    create_project,
    create_user,
    get_project_with_owner,
    get_user_by_external_identity,
    link_external_identity,
)


def _sqlite_session(tmp_path):
    url = "sqlite:///" + (tmp_path / "foundation.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn, _record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, Session()


def test_identity_creation_external_linking_and_disabled_state(tmp_path):
    engine, db = _sqlite_session(tmp_path)
    try:
        user = create_user(
            db,
            display_name="Alice Engineer",
            email="  Alice@Example.COM ",
            email_verified=False,
        )
        assert user.id
        assert user.status == "ACTIVE"
        assert user.email == "alice@example.com"
        assert user.email_verified is False

        link = link_external_identity(
            db,
            user_id=user.id,
            provider_name="oidc",
            issuer="https://idp.example.com",
            subject="sub-123",
            email_at_provider="alice@example.com",
            email_verified_at_provider=False,
        )
        assert link.issuer == "https://idp.example.com"
        assert link.subject == "sub-123"
        assert get_user_by_external_identity(
            db, issuer="https://idp.example.com", subject="sub-123"
        ).id == user.id

        # Matching unverified email must NOT prevent separate internal user or auto-link
        user2 = create_user(db, display_name="Alice Two", email="alice@example.com", email_verified=False)
        link2 = link_external_identity(
            db,
            user_id=user2.id,
            provider_name="oidc",
            issuer="https://other-idp.example.com",
            subject="sub-123",
            email_at_provider="alice@example.com",
            email_verified_at_provider=False,
        )
        assert link2.user_id == user2.id
        assert link2.user_id != user.id

        # Duplicate (issuer, subject) rejected
        with pytest.raises(FoundationConflictError):
            link_external_identity(
                db,
                user_id=user2.id,
                provider_name="oidc",
                issuer="https://idp.example.com",
                subject="sub-123",
            )

        # Direct DB FK rejection for nonexistent user
        db.add(
            ExternalIdentityModel(
                user_id="missing-user-id",
                provider_name="oidc",
                issuer="https://idp.example.com",
                subject="sub-orphan",
            )
        )
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()

        # Disabled identity representation
        disabled = create_user(
            db,
            display_name="Disabled User",
            status="DISABLED",
            disabled_reason="Offboarded",
        )
        assert disabled.status == "DISABLED"
        assert disabled.disabled_at is not None
        assert disabled.disabled_reason == "Offboarded"
    finally:
        db.close()
        engine.dispose()


def test_organization_and_membership_constraints(tmp_path):
    engine, db = _sqlite_session(tmp_path)
    try:
        user = create_user(db, display_name="Org Owner")
        org = create_organization(db, name="Acme Security", slug="Acme-Sec", created_by_user_id=user.id)
        assert org.slug == "acme-sec"
        assert org.status == "ACTIVE"

        # Duplicate slug rejected
        with pytest.raises(FoundationConflictError):
            create_organization(db, name="Acme Duplicate", slug="acme-sec")

        membership = add_organization_membership(
            db,
            organization_id=org.id,
            user_id=user.id,
            role_key=RoleKey.ORG_OWNER.value,
            status="INVITED",
        )
        assert membership.status == "INVITED"

        # Duplicate membership rejected
        with pytest.raises(FoundationConflictError):
            add_organization_membership(
                db,
                organization_id=org.id,
                user_id=user.id,
                role_key=RoleKey.VIEWER.value,
            )

        # Invalid user reference rejected at DB level
        db.add(
            OrganizationMembershipModel(
                organization_id=org.id,
                user_id="nonexistent-user",
                role_key="viewer",
                status="ACTIVE",
            )
        )
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()
    finally:
        db.close()
        engine.dispose()


def test_project_and_cross_organization_integrity(tmp_path):
    engine, db = _sqlite_session(tmp_path)
    try:
        user_a = create_user(db, display_name="User A")
        user_b = create_user(db, display_name="User B")
        org_a = create_organization(db, name="Org A", slug="org-a")
        org_b = create_organization(db, name="Org B", slug="org-b")

        add_organization_membership(db, organization_id=org_a.id, user_id=user_a.id, role_key="org_owner")
        add_organization_membership(db, organization_id=org_b.id, user_id=user_b.id, role_key="org_owner")

        proj_a = create_project(db, organization_id=org_a.id, name="App A", slug="core-app", created_by_user_id=user_a.id)
        # Same slug in different org is allowed
        proj_b = create_project(db, organization_id=org_b.id, name="App B", slug="core-app", created_by_user_id=user_b.id)
        assert proj_a.organization_id == org_a.id
        assert proj_b.organization_id == org_b.id
        assert get_project_with_owner(db, organization_id=org_a.id, project_id=proj_a.id) is not None
        assert get_project_with_owner(db, organization_id=org_b.id, project_id=proj_a.id) is None
        db.commit()

        # Invalid organization rejected at DB level
        db.add(ProjectModel(organization_id="missing-org", name="Bad", slug="bad", status="ACTIVE"))
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()

        pm = add_project_membership(
            db,
            organization_id=org_a.id,
            project_id=proj_a.id,
            user_id=user_a.id,
            role_key="security_engineer",
        )
        assert pm.organization_id == org_a.id

        # Duplicate project membership rejected
        with pytest.raises(FoundationConflictError):
            add_project_membership(
                db,
                organization_id=org_a.id,
                project_id=proj_a.id,
                user_id=user_a.id,
                role_key="viewer",
            )

        # Service-level cross-org rejection
        with pytest.raises(FoundationValidationError):
            add_project_membership(
                db,
                organization_id=org_a.id,
                project_id=proj_a.id,
                user_id=user_b.id,
                role_key="developer",
            )

        # DB-level composite FK rejection: user_b is in org_b, proj_a is in org_a
        db.add(
            ProjectMembershipModel(
                organization_id=org_a.id,
                project_id=proj_a.id,
                user_id=user_b.id,
                role_key="developer",
                status="ACTIVE",
            )
        )
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()

        # DB-level composite FK rejection: org_b + proj_a + user_b
        db.add(
            ProjectMembershipModel(
                organization_id=org_b.id,
                project_id=proj_a.id,
                user_id=user_b.id,
                role_key="developer",
                status="ACTIVE",
            )
        )
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()
    finally:
        db.close()
        engine.dispose()


def test_permission_catalog_least_privilege_and_agent_separation():
    agent_perms = permissions_for_role(RoleKey.AGENT_RESTRICTED.value)
    assert Permission.EVIDENCE_READ in agent_perms
    assert Permission.REMEDIATION_PROPOSE in agent_perms
    assert Permission.ORG_ADMIN not in agent_perms
    assert Permission.MEMBERSHIP_MANAGE not in agent_perms
    assert Permission.CREDENTIAL_ADMIN not in agent_perms
    assert Permission.INTEGRATION_ADMIN not in agent_perms
    assert Permission.REMEDIATION_APPROVE not in agent_perms
    assert Permission.ASSESSMENT_EXECUTE not in agent_perms
    assert permissions_for_role("nonexistent_role") == frozenset()


def test_migration_009_to_010_legacy_preservation_and_safe_downgrade(tmp_path):
    backend = Path(__file__).resolve().parents[2]
    urls = ["sqlite:///" + (tmp_path / "phase02_1_mig.db").as_posix()]
    if pg_url := os.environ.get("SECURESCAN_PHASE021_DISPOSABLE_POSTGRES"):
        urls.append(pg_url)

    for url in urls:
        config = Config(str(backend / "alembic.ini"))
        config.set_main_option("script_location", str(backend / "migrations"))
        config.set_main_option("sqlalchemy.url", url)
        engine = create_engine(url)
        try:
            assert not inspect(engine).get_table_names(), "Expected empty disposable database"
            command.upgrade(config, "009_sbom_component_scope")

            # Seed historical Phase 01 session-scoped records
            with engine.begin() as conn:
                conn.execute(text(
                    "INSERT INTO repositories "
                    "(id, github_owner, github_repo, canonical_url, default_branch, created_at) "
                    "VALUES ('r-hist', 'legacy', 'app', 'https://github.com/legacy/app', 'main', CURRENT_TIMESTAMP)"
                ))
                conn.execute(text(
                    "INSERT INTO repository_access (repository_id, session_id) VALUES ('r-hist', 'sess-hist')"
                ))
                conn.execute(text(
                    "INSERT INTO targets (id, session_id, name, target_type, url, verified, created_at) "
                    "VALUES ('t-hist', 'sess-hist', 'Legacy App', 'REPOSITORY', 'https://github.com/legacy/app', false, CURRENT_TIMESTAMP)"
                ))
                conn.execute(text(
                    "INSERT INTO audits (id, repository_id, session_id, target_id, scopes, status, current_stage, created_at) "
                    "VALUES ('a-hist', 'r-hist', 'sess-hist', 't-hist', '[]', 'COMPLETED', 'COMPLETED', CURRENT_TIMESTAMP)"
                ))
                conn.execute(text(
                    "INSERT INTO sbom_components "
                    "(id, audit_id, name, version, ecosystem, is_direct, scope, depth, vulnerabilities_count, created_at) "
                    "VALUES ('c-hist', 'a-hist', 'lodash', '4.17.21', 'npm', true, 'prod', 1, 0, CURRENT_TIMESTAMP)"
                ))

            command.upgrade(config, "010_platform_foundation")
            inspector = inspect(engine)
            actual_tables = set(inspector.get_table_names()) - {"alembic_version"}
            assert {
                "users",
                "external_identities",
                "organizations",
                "organization_memberships",
                "projects",
                "project_memberships",
            } <= actual_tables
            assert actual_tables <= set(Base.metadata.tables)
            assert {item["name"] for item in inspector.get_indexes("evidence")} >= {
                "ix_evidence_finding_id",
                "ix_evidence_control_result_id",
            }

            # Verify historical rows preserved untouched and foundation tables empty (no arbitrary backfill)
            with engine.connect() as conn:
                assert conn.execute(text("SELECT session_id FROM audits WHERE id = 'a-hist'")).scalar_one() == "sess-hist"
                assert conn.execute(text("SELECT scope, depth FROM sbom_components WHERE id = 'c-hist'")).one() == ("prod", 1)
                assert conn.execute(text("SELECT COUNT(*) FROM users")).scalar_one() == 0
                assert conn.execute(text("SELECT COUNT(*) FROM organizations")).scalar_one() == 0
                assert conn.execute(text("SELECT COUNT(*) FROM projects")).scalar_one() == 0

            # Safe downgrade when foundation tables are empty
            command.downgrade(config, "009_sbom_component_scope")
            assert "users" not in inspect(engine).get_table_names()

            # Re-upgrade and populate foundation tables -> unsafe downgrade must be rejected atomically
            command.upgrade(config, "010_platform_foundation")
            with engine.begin() as conn:
                conn.execute(text(
                    "INSERT INTO users (id, status, email_verified, created_at, updated_at) "
                    "VALUES ('u-1', 'ACTIVE', false, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
                ))
            with pytest.raises(RuntimeError, match="Downgrade would discard populated platform foundation records"):
                command.downgrade(config, "009_sbom_component_scope")

            with engine.connect() as conn:
                assert conn.scalar(text("SELECT version_num FROM alembic_version")) == "010_platform_foundation"
                assert conn.execute(text("SELECT id FROM users")).scalar_one() == "u-1"
        finally:
            engine.dispose()
