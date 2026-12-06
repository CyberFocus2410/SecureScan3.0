"""Integration tests for Atlas persistence, graph queries, and tenant isolation (WO-05)."""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.atlas.graph import AtlasKnowledgeGraph
from app.atlas.indexer import index_repository
from app.atlas.queries import (
    affected_components,
    dependency_impact,
    list_graph_for_project,
    root_cause_paths,
)
from app.authorization.engine import AuthorizationDeniedError
from app.authorization.interfaces import AuthenticatedPrincipal, SessionReference
from app.authorization.permissions import Permission, PrincipalType, RoleKey
from app.core.db import Base
from app.evidence.schemas import sha256_hex
from app.models.atlas import AtlasEdge, AtlasNode
from app.models.models import RepositoryModel
from app.models.platform import AuthenticatedSessionModel
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)
import app.models  # noqa: F401

pytestmark = pytest.mark.atlas

FIXTURE_REPO = Path(__file__).resolve().parents[3] / "fixtures" / "atlas-ground-truth" / "repo"


def _make_sqlite_db(db_path: Path):
    url = "sqlite:///" + db_path.as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _setup_two_tenants(db):
    u_a_eng = create_user(db, display_name="Org A Engineer")
    u_a_viewer = create_user(db, display_name="Org A Viewer")
    u_a_org_admin_no_proj = create_user(db, display_name="Org A Admin No Project Membership")
    u_b_owner = create_user(db, display_name="Org B Owner")

    org_a = create_organization(db, name="Tenant A", slug="tenant-a", created_by_user_id=u_a_eng.id)
    proj_a = create_project(db, organization_id=org_a.id, name="Project A", slug="proj-a")
    add_organization_membership(db, organization_id=org_a.id, user_id=u_a_eng.id, role_key=RoleKey.DEVELOPER.value)
    add_project_membership(
        db,
        organization_id=org_a.id,
        project_id=proj_a.id,
        user_id=u_a_eng.id,
        role_key=RoleKey.SECURITY_ENGINEER.value,
    )
    add_organization_membership(db, organization_id=org_a.id, user_id=u_a_viewer.id, role_key=RoleKey.VIEWER.value)
    add_project_membership(
        db,
        organization_id=org_a.id,
        project_id=proj_a.id,
        user_id=u_a_viewer.id,
        role_key=RoleKey.VIEWER.value,
    )
    add_organization_membership(
        db,
        organization_id=org_a.id,
        user_id=u_a_org_admin_no_proj.id,
        role_key=RoleKey.ORG_ADMIN.value,
    )

    org_b = create_organization(db, name="Tenant B", slug="tenant-b", created_by_user_id=u_b_owner.id)
    proj_b = create_project(db, organization_id=org_b.id, name="Project B", slug="proj-b")
    add_organization_membership(db, organization_id=org_b.id, user_id=u_b_owner.id, role_key=RoleKey.ORG_OWNER.value)
    add_project_membership(
        db,
        organization_id=org_b.id,
        project_id=proj_b.id,
        user_id=u_b_owner.id,
        role_key=RoleKey.ORG_OWNER.value,
    )

    repo_a = RepositoryModel(
        id=str(uuid4()),
        organization_id=org_a.id,
        project_id=proj_a.id,
        github_owner="org-a",
        github_repo="service-a",
        canonical_url="https://github.com/org-a/service-a",
        default_branch="main",
    )
    repo_b = RepositoryModel(
        id=str(uuid4()),
        organization_id=org_b.id,
        project_id=proj_b.id,
        github_owner="org-b",
        github_repo="service-b",
        canonical_url="https://github.com/org-b/service-b",
        default_branch="main",
    )
    db.add(repo_a)
    db.add(repo_b)
    db.commit()
    return {
        "u_a_eng": u_a_eng,
        "u_a_viewer": u_a_viewer,
        "u_a_org_admin_no_proj": u_a_org_admin_no_proj,
        "u_b_owner": u_b_owner,
        "org_a": org_a,
        "proj_a": proj_a,
        "org_b": org_b,
        "proj_b": proj_b,
        "repo_a": repo_a,
        "repo_b": repo_b,
    }


def test_atlas_db_persistence_and_graph_queries_end_to_end(tmp_path: Path) -> None:
    """Persist indexed fixture graph to DB and exercise affected_components, dependency_impact, root_cause_paths."""
    engine, Session = _make_sqlite_db(tmp_path / "atlas_e2e.db")
    try:
        db = Session()
        ctx = _setup_two_tenants(db)
        org_a, proj_a, repo_a = ctx["org_a"], ctx["proj_a"], ctx["repo_a"]

        indexed = index_repository(
            FIXTURE_REPO,
            revision="abc123def456",
            organization_id=org_a.id,
            project_id=proj_a.id,
            repository_id=repo_a.id,
        )
        nodes_n, edges_n = indexed.graph.persist_to_db(
            db,
            organization_id=org_a.id,
            project_id=proj_a.id,
            repository_id=repo_a.id,
        )
        assert nodes_n > 0
        assert edges_n > 0

        principal_a = AuthenticatedPrincipal(
            user_id=ctx["u_a_eng"].id,
            principal_type=PrincipalType.HUMAN_USER,
            is_active=True,
        )

        # 1. list_graph_for_project preserves observed vs inferred vs contradicted
        full = list_graph_for_project(
            db,
            principal=principal_a,
            organization_id=org_a.id,
            project_id=proj_a.id,
        )
        assert full["summary"]["node_count"] == nodes_n
        assert full["summary"]["edge_count"] == edges_n
        assert full["summary"]["edge_labels"]["inferred"] > 0
        assert full["summary"]["edge_labels"]["observed"] > 0
        assert full["summary"]["edge_labels"]["contradicted"] > 0
        for e in full["edges"]:
            if e["label"] == "inferred":
                assert e["is_observed"] is False
                assert e["is_inferred"] is True

        # 2. affected_components for app/models.py must reach component:app/routes via imports + inferred uses_model
        aff = affected_components(
            db,
            principal=principal_a,
            organization_id=org_a.id,
            project_id=proj_a.id,
            target="file:app/models.py",
        )
        affected_keys = {n["node_key"] for n in aff["affected_nodes"]}
        assert "db_model:UserModel" in affected_keys
        assert "db_table:users" in affected_keys
        assert "file:app/routes/users.py" in affected_keys
        assert "component:app/routes" in affected_keys
        for p in aff["paths"]:
            if p["has_inferred_hop"]:
                assert p["is_observed"] is False
                assert p["path_label"] != "observed"

        # 3. dependency_impact for stripe & fastapi
        dep_res = dependency_impact(
            db,
            principal=principal_a,
            organization_id=org_a.id,
            project_id=proj_a.id,
            dependency="stripe",
        )
        assert "dep:pypi:stripe" in dep_res["matched_nodes"]
        assert any(n["node_key"] == "file:requirements.txt" for n in dep_res["impacted_nodes"])

        # 4. root_cause_paths for POST /api/orders surfaces contradicted OpenAPI auth + source file + component
        rc = root_cause_paths(
            db,
            principal=principal_a,
            organization_id=org_a.id,
            project_id=proj_a.id,
            symptom_node="route:POST:/api/orders",
        )
        assert "route:POST:/api/orders" in rc["matched_nodes"]
        assert any(p["root_node_key"] == "file:app/routes/orders.py" for p in rc["paths"])
        assert any(
            p["root_node_key"] == "auth:openapi_security_contract" and p["path_label"] == "contradicted"
            for p in rc["paths"]
        )

        # 5. Viewer can read, cannot get cross-tenant data
        principal_viewer = AuthenticatedPrincipal(
            user_id=ctx["u_a_viewer"].id,
            principal_type=PrincipalType.HUMAN_USER,
            is_active=True,
        )
        viewer_graph = list_graph_for_project(
            db,
            principal=principal_viewer,
            organization_id=org_a.id,
            project_id=proj_a.id,
            include_inferred=False,
        )
        assert viewer_graph["summary"]["edge_labels"]["inferred"] == 0

        db.close()
    finally:
        engine.dispose()


def test_cross_tenant_and_unauthorized_graph_queries_denied(tmp_path: Path) -> None:
    """Cross-tenant, anonymous, revoked-session, and unauthorized queries return 404/403 and zero leakage."""
    engine, Session = _make_sqlite_db(tmp_path / "atlas_isolation.db")
    try:
        db = Session()
        ctx = _setup_two_tenants(db)
        org_a, proj_a, repo_a = ctx["org_a"], ctx["proj_a"], ctx["repo_a"]
        org_b, proj_b, repo_b = ctx["org_b"], ctx["proj_b"], ctx["repo_b"]

        # Persist distinct graphs for Tenant A and Tenant B
        graph_a = index_repository(
            FIXTURE_REPO,
            revision="rev-tenant-a",
            organization_id=org_a.id,
            project_id=proj_a.id,
            repository_id=repo_a.id,
        ).graph
        graph_a.persist_to_db(db, organization_id=org_a.id, project_id=proj_a.id, repository_id=repo_a.id)

        # Tenant B has its own isolated repo
        b_dir = tmp_path / "repo_b"
        b_dir.mkdir()
        (b_dir / "secret_service_b.py").write_text("def tenant_b_only():\n    return 42\n", encoding="utf-8")
        graph_b = index_repository(
            b_dir,
            revision="rev-tenant-b",
            organization_id=org_b.id,
            project_id=proj_b.id,
            repository_id=repo_b.id,
        ).graph
        graph_b.persist_to_db(db, organization_id=org_b.id, project_id=proj_b.id, repository_id=repo_b.id)

        p_a_eng = AuthenticatedPrincipal(user_id=ctx["u_a_eng"].id, principal_type=PrincipalType.HUMAN_USER, is_active=True)
        p_b_owner = AuthenticatedPrincipal(user_id=ctx["u_b_owner"].id, principal_type=PrincipalType.HUMAN_USER, is_active=True)
        p_a_org_admin_no_proj = AuthenticatedPrincipal(
            user_id=ctx["u_a_org_admin_no_proj"].id,
            principal_type=PrincipalType.HUMAN_USER,
            is_active=True,
        )

        # Tenant A graph NEVER contains Tenant B nodes
        res_a = list_graph_for_project(db, principal=p_a_eng, organization_id=org_a.id, project_id=proj_a.id)
        node_keys_a = {n["node_key"] for n in res_a["nodes"]}
        assert "file:secret_service_b.py" not in node_keys_a

        # Cross-tenant Org B owner querying Org A project is denied (404 by default, 403 when not_found_on_deny=False)
        for fn, extra in (
            (list_graph_for_project, {}),
            (affected_components, {"target": "file:app/models.py"}),
            (dependency_impact, {"dependency": "fastapi"}),
            (root_cause_paths, {"symptom_node": "route:GET:/api/users/{user_id}"}),
        ):
            with pytest.raises(AuthorizationDeniedError) as exc404:
                fn(db, principal=p_b_owner, organization_id=org_a.id, project_id=proj_a.id, **extra)
            assert exc404.value.status_code == 404

            with pytest.raises(AuthorizationDeniedError) as exc403:
                fn(
                    db,
                    principal=p_b_owner,
                    organization_id=org_a.id,
                    project_id=proj_a.id,
                    not_found_on_deny=False,
                    **extra,
                )
            assert exc403.value.status_code == 403

            # Anonymous principal denied
            with pytest.raises(AuthorizationDeniedError) as exc_anon:
                fn(db, principal=None, organization_id=org_a.id, project_id=proj_a.id, **extra)
            assert exc_anon.value.status_code == 404

        # Org admin without explicit ProjectMembership denied operational Atlas read
        with pytest.raises(AuthorizationDeniedError) as exc_noproj:
            list_graph_for_project(
                db,
                principal=p_a_org_admin_no_proj,
                organization_id=org_a.id,
                project_id=proj_a.id,
            )
        assert exc_noproj.value.status_code == 404

        # Revoked session denied
        revoked_sess = AuthenticatedSessionModel(
            id=str(uuid4()),
            user_id=ctx["u_a_eng"].id,
            status="REVOKED",
            auth_provider="oidc",
            issuer="https://idp.example.com",
            subject="sub-u-a",
            credential_hash=sha256_hex("revoked-cred"),
            csrf_token_hash=sha256_hex("csrf"),
            idle_expires_at=datetime.utcnow() + timedelta(hours=1),
            absolute_expires_at=datetime.utcnow() + timedelta(hours=4),
        )
        db.add(revoked_sess)
        db.commit()
        p_revoked = AuthenticatedPrincipal(
            user_id=ctx["u_a_eng"].id,
            principal_type=PrincipalType.HUMAN_USER,
            session=SessionReference(session_id=revoked_sess.id),
            is_active=True,
        )
        with pytest.raises(AuthorizationDeniedError):
            list_graph_for_project(db, principal=p_revoked, organization_id=org_a.id, project_id=proj_a.id)

        # Delegated AGENT_PRINCIPAL succeeds only with explicit REPOSITORY_READ delegation and active delegator
        agent_ok = AuthenticatedPrincipal(
            user_id="agent-atlas-1",
            principal_type=PrincipalType.AGENT_PRINCIPAL,
            is_active=True,
        )
        agent_res = list_graph_for_project(
            db,
            principal=agent_ok,
            organization_id=org_a.id,
            project_id=proj_a.id,
            delegated_permissions=frozenset({Permission.REPOSITORY_READ}),
            delegator_user_id=ctx["u_a_eng"].id,
        )
        assert agent_res["summary"]["node_count"] > 0

        # Agent without delegation denied
        with pytest.raises(AuthorizationDeniedError):
            list_graph_for_project(
                db,
                principal=agent_ok,
                organization_id=org_a.id,
                project_id=proj_a.id,
                delegated_permissions=frozenset(),
                delegator_user_id=ctx["u_a_eng"].id,
            )

        db.close()
    finally:
        engine.dispose()


def test_atlas_db_check_constraints_reject_invalid_label_and_empty_provenance(tmp_path: Path) -> None:
    """SQLAlchemy / SQLite CHECK constraints enforce valid edge labels and non-empty provenance."""
    engine, Session = _make_sqlite_db(tmp_path / "atlas_constraints.db")
    try:
        db = Session()
        ctx = _setup_two_tenants(db)
        org_a, proj_a = ctx["org_a"], ctx["proj_a"]

        n1 = AtlasNode(
            id=str(uuid4()),
            organization_id=org_a.id,
            project_id=proj_a.id,
            node_key="file:a.py",
            node_type="source_file",
            name="a.py",
            revision="rev1",
            source_file="a.py",
            line_range="1-1",
            extractor="python_ast",
            digest=sha256_hex("a"),
            metadata_json={},
        )
        n2 = AtlasNode(
            id=str(uuid4()),
            organization_id=org_a.id,
            project_id=proj_a.id,
            node_key="component:a",
            node_type="component",
            name="a",
            revision="rev1",
            source_file="a.py",
            line_range="1-1",
            extractor="tree_layout",
            digest=sha256_hex("a"),
            metadata_json={},
        )
        db.add_all([n1, n2])
        db.commit()

        # Invalid label rejected by ck_atlas_edges_label
        bad_label_edge = AtlasEdge(
            id=str(uuid4()),
            organization_id=org_a.id,
            project_id=proj_a.id,
            source_node_id=n1.id,
            target_node_id=n2.id,
            relation_type="implements",
            label="guessed",
            source_file="a.py",
            line_range="1-1",
            extractor="python_ast",
            revision="rev1",
            digest=sha256_hex("a"),
            confidence="LOW",
            metadata_json={},
        )
        db.add(bad_label_edge)
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        # Empty provenance rejected by ck_atlas_edges_provenance_nonempty
        empty_prov_edge = AtlasEdge(
            id=str(uuid4()),
            organization_id=org_a.id,
            project_id=proj_a.id,
            source_node_id=n1.id,
            target_node_id=n2.id,
            relation_type="implements",
            label="observed",
            source_file="",
            line_range="1-1",
            extractor="python_ast",
            revision="rev1",
            digest=sha256_hex("a"),
            confidence="HIGH",
            metadata_json={},
        )
        db.add(empty_prov_edge)
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
        db.close()
    finally:
        engine.dispose()
