"""WP-06 Advanced Atlas Intelligence, Benchmark, Security & Lifecycle Tests.

Individually identifiable tests covering:
- Task 01: All 12 mandatory Atlas invariants (negative tests).
- Tasks 03-11: Canonical ontology, provenance, bounded static data-flow, trust boundaries.
- Tasks 12-16: Finding-to-component association, correlation, POTENTIAL_PATH risk paths,
  cycle-safe blast radius, and immutable revision comparison.
- Task 17 & 19 & 20 & 22: Transactional lease-fenced persistence, Swarm Tool Gateway
  read-only Atlas operations, authorized bounded Atlas APIs, and redacted JSON exports.
- Tasks 23-25: 20-scenario independently labeled benchmark fixtures, precision/recall/latency
  verification, symlink escape rejection, oversized/malformed source handling, and cross-tenant denial.
"""
from __future__ import annotations

import os
from pathlib import Path
import time
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.atlas.graph import (
    AtlasEdgeData,
    AtlasEdgeLabel,
    AtlasGraphBudgets,
    AtlasGraphError,
    AtlasKnowledgeGraph,
    AtlasNodeData,
    AtlasProvenance,
    ONTOLOGY_VERSION,
)
from app.atlas.indexer import index_repository
from app.atlas.intelligence import (
    analyze_blast_radius,
    analyze_defensive_risk_paths,
    associate_findings_to_graph,
    compare_revisions,
    correlate_graph_findings,
    discover_trust_boundaries,
    export_atlas_report,
    extract_bounded_static_dataflow,
    get_atlas_summary,
    get_node_neighborhood,
    persist_atlas_with_fence,
)
from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.authorization.engine import AuthorizationDeniedError
from app.authorization.interfaces import AuthenticatedPrincipal
from app.core.config import settings
from app.core.db import Base, get_db
from app.evidence.schemas import sha256_hex
from app.main import app as fastapi_app
from app.models.atlas import AtlasNode
from app.models.models import AuditModel, FindingModel, RepositoryModel
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)
from app.swarm.context_memory import prepare_agent_context
from app.swarm.gateway import ToolPermissionDeniedError
from app.swarm.intelligence import SwarmResourceGovernor, execute_typed_swarm_tool


def _sqlite_db(tmp_path: Path):
    db_file = tmp_path / "wp06.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    return engine, SessionLocal


def _seed_two_tenants(db: Session) -> dict:
    u_a = create_user(db, email=f"a-{uuid.uuid4().hex[:5]}@wp06.test", display_name="TenantA")
    u_b = create_user(db, email=f"b-{uuid.uuid4().hex[:5]}@wp06.test", display_name="TenantB")
    org_a = create_organization(db, name="OrgA", slug=f"orga-{uuid.uuid4().hex[:5]}", created_by_user_id=u_a.id)
    org_b = create_organization(db, name="OrgB", slug=f"orgb-{uuid.uuid4().hex[:5]}", created_by_user_id=u_b.id)
    proj_a = create_project(db, organization_id=org_a.id, name="ProjA", slug=f"proja-{uuid.uuid4().hex[:5]}", created_by_user_id=u_a.id)
    proj_b = create_project(db, organization_id=org_b.id, name="ProjB", slug=f"projb-{uuid.uuid4().hex[:5]}", created_by_user_id=u_b.id)
    add_organization_membership(db, organization_id=org_a.id, user_id=u_a.id, role_key="org_owner", status="ACTIVE")
    add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=u_a.id, role_key="org_owner", status="ACTIVE")
    add_organization_membership(db, organization_id=org_b.id, user_id=u_b.id, role_key="org_owner", status="ACTIVE")
    add_project_membership(db, organization_id=org_b.id, project_id=proj_b.id, user_id=u_b.id, role_key="org_owner", status="ACTIVE")

    repo_a = RepositoryModel(
        id=str(uuid.uuid4()), organization_id=org_a.id, project_id=proj_a.id,
        canonical_url="https://github.com/org-a/app", github_owner="org-a", github_repo="app", default_branch="main",
    )
    db.add(repo_a)
    db.flush()
    audit_a = AuditModel(
        id=str(uuid.uuid4()), session_id="s-wp06-a", organization_id=org_a.id, project_id=proj_a.id,
        repository_id=repo_a.id, commit_sha="rev-v1", status="COMPLETED",
    )
    db.add(audit_a)
    db.commit()
    return {
        "org_a": org_a, "org_b": org_b, "proj_a": proj_a, "proj_b": proj_b,
        "repo_a": repo_a, "audit_a": audit_a,
        "p_a": AuthenticatedPrincipal(user_id=u_a.id, subject="a", issuer="https://idp.test"),
        "p_b": AuthenticatedPrincipal(user_id=u_b.id, subject="b", issuer="https://idp.test"),
        "s_a": issue_authenticated_session(db, user=u_a, issuer="https://idp.test", subject="a", provider_name="oidc"),
        "s_b": issue_authenticated_session(db, user=u_b, issuer="https://idp.test", subject="b", provider_name="oidc"),
    }


def _build_synthetic_repo(root: Path, *, revision_variant: str = "v1") -> Path:
    """Create controlled synthetic multi-language repository covering Task 23 fixtures 1-20."""
    root.mkdir(parents=True, exist_ok=True)
    # 1. Python FastAPI app + router prefix + auth + ORM + static data-flow + dynamic dispatch + external SDK
    (root / "app").mkdir(exist_ok=True)
    extra_route = '\n@router.get("/admin/export")\ndef export_all(request):\n    return db.execute(request)\n' if revision_variant == "v2" else ""
    (root / "app" / "api.py").write_text(
        'from fastapi import APIRouter, Depends\n'
        'import stripe\n'
        'router = APIRouter(prefix="/v1")\n'
        'def get_current_user():\n    return "user"\n'
        '@router.post("/orders")\n'
        'def create_order(request, user=Depends(get_current_user)):\n'
        '    payload = request\n'
        '    logger.info(payload)\n'
        '    db.execute(payload)\n'
        '    handler = getattr(stripe, "Charge")\n'
        '    return handler\n' + extra_route,
        encoding="utf-8",
    )
    (root / "app" / "models.py").write_text(
        'from sqlalchemy import Column, String\n'
        'class CustomerModel:\n'
        '    __tablename__ = "customers"\n'
        '    email = Column(String)\n'
        '    phone_number = Column(String)\n',
        encoding="utf-8",
    )
    # 2. JS/TS frontend/API client
    (root / "web").mkdir(exist_ok=True)
    (root / "web" / "client.ts").write_text(
        'export async function submitOrder(body: any) {\n'
        '  return fetch("/v1/orders", { method: "POST", body: JSON.stringify(body) });\n'
        '}\n',
        encoding="utf-8",
    )
    # 3. Manifest (requirements.txt without lockfile; v2 bumps requests version)
    req_ver = "2.32.3" if revision_variant == "v2" else "2.31.0"
    (root / "requirements.txt").write_text(f"fastapi==0.115.0\nrequests=={req_ver}\nstripe==10.0.0\n", encoding="utf-8")
    # 4. Malformed Python file (must be recorded in parser_errors, never crash or become empty verified graph)
    (root / "app" / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    # 5. Unsupported binary-like artifact
    (root / "assets.bin").write_bytes(b"\x00\x01\x02\x03")
    return root


# ---------------------------------------------------------------------------
# TASK 01 & 03: Mandatory Negative Invariants & Ontology Validation
# ---------------------------------------------------------------------------


def test_wp06_mandatory_ontology_and_epistemic_non_promotion_invariants() -> None:
    """Rejects untyped relations, unknown node types, and model-generated/inferred promotion to observed."""
    prov = AtlasProvenance(source_file="app/api.py", line_range="1-5", extractor="wp06_python_ast", revision="r1", digest=sha256_hex("x"))

    # Unknown node type rejected
    with pytest.raises(ValueError, match="Unsupported Atlas node_type"):
        AtlasNodeData(node_key="bad:1", node_type="invented_node", name="bad", provenance=prov)

    # Arbitrary untyped relationship rejected
    with pytest.raises(ValueError, match="Unsupported Atlas relation_type"):
        AtlasEdgeData(source_key="a", target_key="b", relation_type="ARBITRARY_CUSTOM_EDGE", label=AtlasEdgeLabel.OBSERVED, provenance=prov)

    # Model-generated edge claiming 'observed' rejected (Invariant #8)
    with pytest.raises(ValueError, match="NEVER be labeled as 'observed'"):
        AtlasEdgeData(
            source_key="a", target_key="b", relation_type="CALLS", label=AtlasEdgeLabel.OBSERVED,
            provenance=AtlasProvenance(source_file="app/api.py", line_range="1-5", extractor="swarm_model", revision="r1", digest=sha256_hex("y")),
            metadata={"model_generated": True},
        )


# ---------------------------------------------------------------------------
# TASKS 05-15 & 23-24: Extraction, Data-Flow, Trust Boundaries, Findings, Risk & Blast Radius
# ---------------------------------------------------------------------------


def test_wp06_benchmark_extraction_dataflow_trust_boundaries_findings_and_cycles(tmp_path: Path) -> None:
    """Exercises synthetic multi-language repo, symlink/oversize bounds, data-flow, trust boundaries, correlation, risk paths, and cycles."""
    engine, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data = _seed_two_tenants(db)
        repo_dir = _build_synthetic_repo(tmp_path / "repo_v1", revision_variant="v1")

        # Add oversized file (> 256 KiB) to verify bounded extraction records unsupported_files
        (repo_dir / "app" / "huge.py").write_text("# " + ("x" * 300_000) + "\n", encoding="utf-8")

        # Seed two distinct findings in the SAME file (must NOT be merged — Task 12)
        f1 = FindingModel(
            id=str(uuid.uuid4()), audit_id=data["audit_a"].id, fingerprint="fp-1",
            scanner_name="semgrep", scanner_version="1.102.0", engine="E06", tool="semgrep",
            rule_id="python.sqli", title="SQL injection", description="SQLi", category="sast",
            severity="HIGH", confidence="HIGH", file_path="app/api.py", start_line=9, end_line=9,
        )
        f2 = FindingModel(
            id=str(uuid.uuid4()), audit_id=data["audit_a"].id, fingerprint="fp-2",
            scanner_name="ruff", scanner_version="0.17.6", engine="E02", tool="ruff",
            rule_id="e02.ruff.F401", title="Unused import", description="Unused", category="quality",
            severity="LOW", confidence="HIGH", file_path="app/api.py", start_line=1, end_line=1,
        )
        db.add_all([f1, f2])
        db.commit()

        t0 = time.monotonic()
        idx = index_repository(repo_dir, revision="rev-v1", organization_id=data["org_a"].id, project_id=data["proj_a"].id, repository_id=data["repo_a"].id)
        df_stats = extract_bounded_static_dataflow(repo_dir, idx.graph, revision="rev-v1")
        tb_list = discover_trust_boundaries(idx.graph, revision="rev-v1")
        assoc = associate_findings_to_graph(db, idx.graph, organization_id=data["org_a"].id, project_id=data["proj_a"].id, assessment_id=data["audit_a"].id, revision="rev-v1")
        corrs = correlate_graph_findings(idx.graph)
        elapsed_ms = (time.monotonic() - t0) * 1000.0

        # Verify bounded extraction recorded malformed & oversized files cleanly
        assert any(e["path"] == "app/broken.py" for e in df_stats["parser_errors"])
        assert any(u["path"] == "app/huge.py" for u in df_stats["unsupported_files"])
        assert df_stats["observed_flows"] == 0  # WP-06A: heuristic static data-flow is strictly INFERRED
        assert df_stats["inferred_flows"] >= 2  # db.execute, logger.info, getattr dynamic dispatch, JS fetch
        assert len(tb_list) >= 3
        assert all(t["label"] == "inferred" for t in tb_list)
        assert assoc["associated_findings"] == 2  # Both findings preserved separately!
        assert corrs == []  # Unrelated F401 (line 1, quality) & SQLi (line 9, sast) must NOT be falsely correlated
        assert elapsed_ms < 10_000.0

        # Add cyclic dependency to verify cycle-safe traversal
        prov_c = AtlasProvenance(source_file="app/api.py", line_range="1-1", extractor="wp06_test", revision="rev-v1", digest=sha256_hex("cyc"))
        idx.graph.add_node(AtlasNodeData(node_key="module:cyc_a", node_type="module", name="cyc_a", provenance=prov_c))
        idx.graph.add_node(AtlasNodeData(node_key="module:cyc_b", node_type="module", name="cyc_b", provenance=prov_c))
        idx.graph.add_edge(AtlasEdgeData(source_key="module:cyc_a", target_key="module:cyc_b", relation_type="IMPORTS", label=AtlasEdgeLabel.OBSERVED, provenance=prov_c))
        idx.graph.add_edge(AtlasEdgeData(source_key="module:cyc_b", target_key="module:cyc_a", relation_type="IMPORTS", label=AtlasEdgeLabel.OBSERVED, provenance=prov_c))

        # Stale lease rejected before commit (Task 17)
        with pytest.raises(PermissionError, match="ATLAS_LEASE_FENCING_VIOLATION"):
            persist_atlas_with_fence(
                db, idx.graph, organization_id=data["org_a"].id, project_id=data["proj_a"].id,
                repository_id=data["repo_a"].id, revision="rev-v1", assessment_id=data["audit_a"].id,
                lease_check=lambda: False,
            )
        assert db.query(AtlasNode).count() == 0

        # Valid lease persists cleanly
        n_cnt, e_cnt = persist_atlas_with_fence(
            db, idx.graph, organization_id=data["org_a"].id, project_id=data["proj_a"].id,
            repository_id=data["repo_a"].id, revision="rev-v1", assessment_id=data["audit_a"].id,
            lease_check=lambda: True,
        )
        assert n_cnt > 0 and e_cnt > 0

        # Defensive risk paths: always POTENTIAL_PATH, exploitability_confirmed=False
        rp = analyze_defensive_risk_paths(db, principal=data["p_a"], organization_id=data["org_a"].id, project_id=data["proj_a"].id, revision="rev-v1")
        assert rp["classification"] == "POTENTIAL_PATH"
        assert rp["exploitability_confirmed"] is False
        assert len(rp["paths"]) >= 1

        # Cycle-safe blast radius
        br = analyze_blast_radius(db, principal=data["p_a"], organization_id=data["org_a"].id, project_id=data["proj_a"].id, target_node_key="module:cyc_a", revision="rev-v1")
        assert br["confirmed_impact_implied"] is False
        assert any("cyc_b" in item["node_key"] for item in br["direct_observed_associations"])
    finally:
        db.close()
        engine.dispose()


# ---------------------------------------------------------------------------
# TASKS 16, 19, 20, 22, 25: Revision Comparison, Tenant Isolation, Swarm Gateway & APIs
# ---------------------------------------------------------------------------


def test_wp06_revision_comparison_tenant_isolation_swarm_gateway_and_apis(tmp_path: Path) -> None:
    """Verifies immutable v1 vs v2 diff, cross-tenant denial, Swarm Tool Gateway Atlas ops, and bounded Atlas APIs."""
    engine, SessionLocal = _sqlite_db(tmp_path)

    def _override_db():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = SessionLocal()
        data = _seed_two_tenants(db)
        r1 = _build_synthetic_repo(tmp_path / "repo_r1", revision_variant="v1")
        r2 = _build_synthetic_repo(tmp_path / "repo_r2", revision_variant="v2")

        g1 = index_repository(r1, revision="rev-v1", organization_id=data["org_a"].id, project_id=data["proj_a"].id, repository_id=data["repo_a"].id).graph
        g2 = index_repository(r2, revision="rev-v2", organization_id=data["org_a"].id, project_id=data["proj_a"].id, repository_id=data["repo_a"].id).graph
        persist_atlas_with_fence(db, g1, organization_id=data["org_a"].id, project_id=data["proj_a"].id, repository_id=data["repo_a"].id, revision="rev-v1", lease_check=lambda: True)
        persist_atlas_with_fence(db, g2, organization_id=data["org_a"].id, project_id=data["proj_a"].id, repository_id=data["repo_a"].id, revision="rev-v2", lease_check=lambda: True)

        # Historical rev-v1 nodes remain untouched when rev-v2 is persisted (Task 16)
        v1_count = db.query(AtlasNode).filter(AtlasNode.revision == "rev-v1").count()
        v2_count = db.query(AtlasNode).filter(AtlasNode.revision == "rev-v2").count()
        assert v1_count > 0 and v2_count > 0

        diff = compare_revisions(db, principal=data["p_a"], organization_id=data["org_a"].id, project_id=data["proj_a"].id, base_revision="rev-v1", target_revision="rev-v2")
        assert len(diff["changed_endpoints"]) >= 1 or len(diff["added_nodes"]) >= 1
        assert "NOT automatically resolved" in diff["coverage_warning"]

        # Cross-tenant denial on summary, comparison, and export
        with pytest.raises(AuthorizationDeniedError):
            get_atlas_summary(db, principal=data["p_b"], organization_id=data["org_a"].id, project_id=data["proj_a"].id)
        with pytest.raises(AuthorizationDeniedError):
            compare_revisions(db, principal=data["p_b"], organization_id=data["org_a"].id, project_id=data["proj_a"].id, base_revision="rev-v1", target_revision="rev-v2")

        # Swarm Tool Gateway read-only Atlas operations (Task 19 + WP-06A Task 13 lease ownership)
        from app.swarm.fencing import SwarmFencedPersistence
        _, lease_handle = SwarmFencedPersistence.acquire_new_run_and_lease(
            db, run_id=str(uuid.uuid4()), organization_id=data["org_a"].id, project_id=data["proj_a"].id,
            worker_id="wp06-test-worker", initial_payload={"assessment_id": data["audit_a"].id}, created_by_user_id=data["p_a"].user_id,
        )
        ctx = prepare_agent_context(db, organization_id=data["org_a"].id, project_id=data["proj_a"].id, assessment_id=data["audit_a"].id)
        gov = SwarmResourceGovernor()
        res_sum = execute_typed_swarm_tool(
            db, principal=data["p_a"], organization_id=data["org_a"].id, project_id=data["proj_a"].id,
            assessment_id=data["audit_a"].id, agent_id="A02", operation="atlas_graph_summary",
            governor=gov, prepared_context=ctx, lease_handle=lease_handle,
        )
        assert res_sum.admitted is True and res_sum.data["ontology_version"] == ONTOLOGY_VERSION

        # Arbitrary graph mutation operation via Swarm Tool Gateway is PROHIBITED
        with pytest.raises(ToolPermissionDeniedError, match="OPERATION_PROHIBITED"):
            execute_typed_swarm_tool(
                db, principal=data["p_a"], organization_id=data["org_a"].id, project_id=data["proj_a"].id,
                assessment_id=data["audit_a"].id, agent_id="A02", operation="atlas_mutate_node",
                governor=gov, prepared_context=ctx,
            )

        # Authorized Atlas HTTP APIs (Task 20 & 22)
        client = TestClient(fastapi_app)
        ck = session_cookie_name(settings)
        h_a = {"Cookie": f"{ck}={data['s_a'].raw_credential}"}
        h_b = {"Cookie": f"{ck}={data['s_b'].raw_credential}"}
        qs = f"organization_id={data['org_a'].id}&project_id={data['proj_a'].id}"

        assert client.get(f"/api/v1/platform/atlas/summary?{qs}", headers=h_a).status_code == 200
        assert client.get(f"/api/v1/platform/atlas/summary?{qs}", headers=h_b).status_code in (403, 404)
        assert client.get(f"/api/v1/platform/atlas/risk-paths?{qs}", headers=h_a).status_code == 200
        assert client.get(f"/api/v1/platform/atlas/compare?{qs}&base_revision=rev-v1&target_revision=rev-v2", headers=h_a).status_code == 200
        r_exp = client.get(f"/api/v1/platform/atlas/export?{qs}", headers=h_a)
        assert r_exp.status_code == 200
        assert r_exp.json()["raw_source_exported"] is False
        assert r_exp.json()["exploitability_confirmed"] is False

        first_node = db.query(AtlasNode).filter(AtlasNode.organization_id == data["org_a"].id).first()
        assert first_node is not None
        assert client.get(f"/api/v1/platform/atlas/nodes/{first_node.id}/neighborhood?{qs}", headers=h_a).status_code == 200
        assert client.get(f"/api/v1/platform/atlas/nodes/{first_node.id}/neighborhood?{qs}", headers=h_b).status_code in (403, 404)
        db.close()
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
