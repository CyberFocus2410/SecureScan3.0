"""WP-06A Consolidated Atlas Integrity, Persistence & Security Remediation Tests.

Individually identifiable tests verifying closure of all 4 WP-06R blockers and 2 majors:
- BLOCKER-01: Immutable revision-scoped production synthesis & mandatory lease fencing.
- BLOCKER-02: Epistemic non-promotion (inferred_static modality, heuristic dataflow, receiver & statement ordering).
- BLOCKER-03: Factual finding corroboration & structured SCA dependency matching (no substring dep:re).
- BLOCKER-04: Populated GET /api/v1/platform/atlas HTTP 200 serialization (n.id, e.id, e.relation_type).
- MAJOR-01: Strictly directional blast-radius analysis & validated revision identifiers (404 on nonexistent).
- MAJOR-02: Swarm Tool Gateway agent-specific allowlists (A24 denied) & active persisted Swarm execution lease.
"""
from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.atlas.graph import (
    AtlasEdgeData,
    AtlasEdgeLabel,
    AtlasKnowledgeGraph,
    AtlasNodeData,
    AtlasObservationModality,
    AtlasProvenance,
)
from app.atlas.intelligence import (
    analyze_blast_radius,
    associate_findings_to_graph,
    compare_revisions,
    correlate_graph_findings,
    extract_bounded_static_dataflow,
    persist_atlas_with_fence,
)
from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.authorization.interfaces import AuthenticatedPrincipal
from app.core.config import settings
from app.core.db import Base, get_db
from app.evidence.schemas import sha256_hex
from app.main import app as fastapi_app
from app.models.atlas import AtlasEdge, AtlasNode
from app.models.models import AuditModel, FindingModel, RepositoryModel
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)
from app.swarm.context_memory import prepare_agent_context
from app.swarm.fencing import SwarmFencedPersistence
from app.swarm.gateway import ToolPermissionDeniedError
from app.swarm.intelligence import SwarmResourceGovernor, execute_typed_swarm_tool
from app.workers.platform_synthesis import materialize_platform_3_0_artifacts


def _sqlite_db(tmp_path: Path):
    eng = create_engine(f"sqlite:///{tmp_path / 'wp06a.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    return eng, sessionmaker(bind=eng, autoflush=False, autocommit=False)


def _seed_tenant(db: Session, suffix: str = "a") -> dict:
    u = create_user(db, email=f"wp06a-{suffix}-{uuid.uuid4().hex[:5]}@test.local", display_name=f"User {suffix}")
    org = create_organization(db, name=f"Org {suffix}", slug=f"org-{suffix}-{uuid.uuid4().hex[:5]}", created_by_user_id=u.id)
    proj = create_project(db, organization_id=org.id, name=f"Proj {suffix}", slug=f"proj-{suffix}-{uuid.uuid4().hex[:5]}", created_by_user_id=u.id)
    add_organization_membership(db, organization_id=org.id, user_id=u.id, role_key="org_owner", status="ACTIVE")
    add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=u.id, role_key="org_owner", status="ACTIVE")
    repo = RepositoryModel(
        id=str(uuid.uuid4()), organization_id=org.id, project_id=proj.id,
        canonical_url=f"https://github.com/org-{suffix}/app", github_owner=f"org-{suffix}", github_repo="app", default_branch="main",
    )
    db.add(repo)
    db.commit()
    return {
        "user": u, "org": org, "proj": proj, "repo": repo,
        "principal": AuthenticatedPrincipal(user_id=u.id, subject=suffix, issuer="https://idp.test"),
        "session": issue_authenticated_session(db, user=u, issuer="https://idp.test", subject=suffix, provider_name="oidc"),
    }


def test_wp06a_blocker01_production_synthesis_preserves_historical_revisions_and_enforces_fencing(tmp_path: Path) -> None:
    """BLOCKER-01: materialize_platform_3_0_artifacts preserves rev-1 when rev-2 runs and rejects stale/missing leases."""
    eng, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        t = _seed_tenant(db, "b1")
        r1 = tmp_path / "r1"
        r1.mkdir()
        (r1 / "app.py").write_text(
            'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/v1/items")\ndef list_items():\n    return []\n',
            encoding="utf-8",
        )
        a1 = AuditModel(
            id=str(uuid.uuid4()), session_id="s-r1", organization_id=t["org"].id,
            project_id=t["proj"].id, repository_id=t["repo"].id, commit_sha="rev-1", status="RUNNING",
        )
        db.add(a1)
        db.commit()
        materialize_platform_3_0_artifacts(db, audit=a1, repo=t["repo"], target_dir=r1, lease_check=lambda: True)
        db.commit()
        v1_before = db.query(AtlasNode).filter(AtlasNode.organization_id == t["org"].id, AtlasNode.revision == "rev-1").count()
        assert v1_before > 0

        r2 = tmp_path / "r2"
        r2.mkdir()
        (r2 / "app.py").write_text(
            'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/v2/orders")\ndef list_orders():\n    return []\n',
            encoding="utf-8",
        )
        a2 = AuditModel(
            id=str(uuid.uuid4()), session_id="s-r2", organization_id=t["org"].id,
            project_id=t["proj"].id, repository_id=t["repo"].id, commit_sha="rev-2", status="RUNNING",
        )
        db.add(a2)
        db.commit()
        materialize_platform_3_0_artifacts(db, audit=a2, repo=t["repo"], target_dir=r2, lease_check=lambda: True)
        db.commit()

        v1_after = db.query(AtlasNode).filter(AtlasNode.organization_id == t["org"].id, AtlasNode.revision == "rev-1").count()
        v2_after = db.query(AtlasNode).filter(AtlasNode.organization_id == t["org"].id, AtlasNode.revision == "rev-2").count()
        assert v1_after == v1_before  # Historical rev-1 preserved intact!
        assert v2_after > 0

        # Stale lease rejected in production synthesis
        a3 = AuditModel(
            id=str(uuid.uuid4()), session_id="s-r3", organization_id=t["org"].id,
            project_id=t["proj"].id, repository_id=t["repo"].id, commit_sha="rev-3", status="RUNNING",
        )
        db.add(a3)
        db.commit()
        with pytest.raises(PermissionError, match="ATLAS_LEASE_FENCING_VIOLATION"):
            materialize_platform_3_0_artifacts(db, audit=a3, repo=t["repo"], target_dir=r2, lease_check=lambda: False)
        db.rollback()
        assert db.query(AtlasNode).filter(AtlasNode.revision == "rev-3").count() == 0

        # Omitted lease_check rejected directly on persist_atlas_with_fence
        g = AtlasKnowledgeGraph(organization_id=t["org"].id, project_id=t["proj"].id, repository_id=t["repo"].id)
        prov = AtlasProvenance(source_file="x.py", line_range="1-1", extractor="wp06_python_ast", revision="rev-x", digest=sha256_hex("x"))
        g.add_node(AtlasNodeData(node_key="file:x.py", node_type="source_file", name="x.py", provenance=prov))
        with pytest.raises(PermissionError, match="ATLAS_LEASE_FENCING_VIOLATION"):
            persist_atlas_with_fence(
                db, g, organization_id=t["org"].id, project_id=t["proj"].id, repository_id=t["repo"].id, revision="rev-x",
            )
    finally:
        db.close()
        eng.dispose()


def test_wp06a_blocker02_epistemic_non_promotion_and_static_dataflow_semantics(tmp_path: Path) -> None:
    """BLOCKER-02: set.add(user_id)/print(user_id) produce zero OBSERVED DB/log edges; inferred_static modality rejected as OBSERVED."""
    # 1. Original WP-06R repro6: modality=inferred_static + custom_heuristic_v2 rejected as OBSERVED
    prov_custom = AtlasProvenance(source_file="app/api.py", line_range="1-1", extractor="custom_heuristic_v2", revision="r1", digest=sha256_hex("ch"))
    with pytest.raises(ValueError, match="NEVER be labeled as 'observed'"):
        AtlasEdgeData(
            source_key="a", target_key="b", relation_type="CALLS",
            label=AtlasEdgeLabel.OBSERVED, provenance=prov_custom,
            metadata={"modality": AtlasObservationModality.INFERRED_STATIC.value},
        )

    # 2. Original WP-06R repro2: pure in-memory set.add(user_id) and print(user_id)
    benign = tmp_path / "benign"
    benign.mkdir()
    (benign / "pure.py").write_text(
        "def collect_users(user_id):\n"
        "    seen = set()\n"
        "    seen.add(user_id)\n"
        "    print(user_id)\n"
        "    return list(seen)\n"
        "def sink_before_assign(request):\n"
        "    db.execute(q)\n"
        "    q = request\n",
        encoding="utf-8",
    )
    g = AtlasKnowledgeGraph()
    stats = extract_bounded_static_dataflow(benign, g, revision="r1")
    assert stats["observed_flows"] == 0
    assert not any(e.target_key.startswith("database:") for e in g.edges)
    assert not any(e.target_key.startswith("data_asset:log_sink:") for e in g.edges)

    # 3. Valid recognized receiver (db.execute(payload)) produces strictly INFERRED edge
    valid_df = tmp_path / "valid_df"
    valid_df.mkdir()
    (valid_df / "svc.py").write_text(
        "def save_order(request):\n"
        "    payload = request\n"
        "    db.execute(payload)\n"
        "    logger.info(payload)\n",
        encoding="utf-8",
    )
    g2 = AtlasKnowledgeGraph()
    stats2 = extract_bounded_static_dataflow(valid_df, g2, revision="r1")
    assert stats2["observed_flows"] == 0
    assert stats2["inferred_flows"] == 2
    df_edges = [e for e in g2.edges if e.relation_type in ("WRITES_TO", "PROCESSES_DATA")]
    assert len(df_edges) == 2
    assert all(e.label == AtlasEdgeLabel.INFERRED for e in df_edges)


def test_wp06a_blocker03_factual_corroboration_and_structured_sca_dependency_matching(tmp_path: Path) -> None:
    """BLOCKER-03: Unrelated same-file findings are NOT corroborated; dep:re does NOT match 'open-redirect'."""
    eng, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        t = _seed_tenant(db, "b3")
        audit = AuditModel(
            id=str(uuid.uuid4()), session_id="s-b3", organization_id=t["org"].id,
            project_id=t["proj"].id, repository_id=t["repo"].id, commit_sha="rev-b3", status="COMPLETED",
        )
        db.add(audit)
        db.flush()

        # Unrelated same-file findings (line 1 quality vs line 450 secrets)
        f1 = FindingModel(
            id=str(uuid.uuid4()), audit_id=audit.id, fingerprint="fp-1",
            scanner_name="ruff", scanner_version="0.17.6", engine="E02", tool="ruff",
            rule_id="F401", title="Unused import json", description="Unused", category="quality",
            severity="LOW", confidence="HIGH", file_path="app/big.py", start_line=1, end_line=1,
        )
        f2 = FindingModel(
            id=str(uuid.uuid4()), audit_id=audit.id, fingerprint="fp-2",
            scanner_name="gitleaks", scanner_version="8.21.2", engine="E08", tool="gitleaks",
            rule_id="generic-api-key", title="Hardcoded secret", description="Secret", category="secrets",
            severity="CRITICAL", confidence="HIGH", file_path="app/big.py", start_line=450, end_line=450,
        )
        # Non-SCA open-redirect finding (must NOT match dep:re)
        f_sub = FindingModel(
            id=str(uuid.uuid4()), audit_id=audit.id, fingerprint="fp-sub",
            scanner_name="semgrep", scanner_version="1.102.0", engine="E06", tool="semgrep",
            rule_id="open-redirect", title="Unvalidated redirect vulnerability", description="Redirect", category="sast",
            severity="MEDIUM", confidence="HIGH", file_path="app/other.py", start_line=12, end_line=12,
        )
        # Legitimate multi-engine corroboration (same file, same line 20, same category sast)
        f_c1 = FindingModel(
            id=str(uuid.uuid4()), audit_id=audit.id, fingerprint="fp-c1",
            scanner_name="semgrep", scanner_version="1.102.0", engine="E06", tool="semgrep",
            rule_id="python.sqli", title="SQL injection", description="SQLi", category="sast",
            severity="HIGH", confidence="HIGH", file_path="app/sql.py", start_line=20, end_line=20,
        )
        f_c2 = FindingModel(
            id=str(uuid.uuid4()), audit_id=audit.id, fingerprint="fp-c2",
            scanner_name="bandit", scanner_version="1.8.0", engine="E06", tool="bandit",
            rule_id="B608", title="Hardcoded SQL expression", description="SQLi", category="sast",
            severity="HIGH", confidence="HIGH", file_path="app/sql.py", start_line=21, end_line=21,
        )
        # Legitimate SCA finding for package 'requests'
        f_sca = FindingModel(
            id=str(uuid.uuid4()), audit_id=audit.id, fingerprint="fp-sca",
            scanner_name="osv-scanner", scanner_version="1.9.0", engine="E07", tool="osv-scanner",
            rule_id="GHSA-1234", title="Vulnerability in requests 2.31.0", description="CVE", category="sca",
            severity="HIGH", confidence="HIGH", file_path="requirements.txt", start_line=1, end_line=1,
        )
        db.add_all([f1, f2, f_sub, f_c1, f_c2, f_sca])
        db.commit()

        g = AtlasKnowledgeGraph()
        prov = AtlasProvenance(source_file="app/big.py", line_range="1-1", extractor="wp06_python_ast", revision="rev-b3", digest=sha256_hex("b3"))
        g.add_node(AtlasNodeData(node_key="file:app/big.py", node_type="source_file", name="app/big.py", provenance=prov))
        g.add_node(AtlasNodeData(node_key="file:app/sql.py", node_type="source_file", name="app/sql.py", provenance=prov))
        g.add_node(AtlasNodeData(node_key="dep:re", node_type="dependency", name="re", provenance=prov))
        g.add_node(AtlasNodeData(node_key="dep:requests", node_type="dependency", name="requests", provenance=prov))

        assoc = associate_findings_to_graph(db, g, organization_id=t["org"].id, project_id=t["proj"].id, assessment_id=audit.id, revision="rev-b3")
        corrs = correlate_graph_findings(g)

        sub_assoc = [a for a in assoc["associations"] if a["finding_id"] == f_sub.id]
        assert sub_assoc and sub_assoc[0]["target_node_key"] != "dep:re"
        sca_assoc = [a for a in assoc["associations"] if a["finding_id"] == f_sca.id]
        assert sca_assoc and sca_assoc[0]["target_node_key"] == "dep:requests"

        # Unrelated app/big.py findings NOT correlated; legitimate app/sql.py pair IS correlated
        assert not any(c["component_key"] == "file:app/big.py" for c in corrs)
        assert any(c["component_key"] == "file:app/sql.py" and c["finding_count"] == 2 for c in corrs)
    finally:
        db.close()
        eng.dispose()


def test_wp06a_blocker04_major01_major02_populated_api_directional_blast_revisions_and_swarm(tmp_path: Path) -> None:
    """BLOCKER-04, MAJOR-01 & MAJOR-02: GET /atlas HTTP 200, directional blast radius, 404 nonexistent rev, A24 denied & lease required."""
    eng, SessionLocal = _sqlite_db(tmp_path)

    def _override_db():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = SessionLocal()
        t = _seed_tenant(db, "b4")
        audit = AuditModel(
            id=str(uuid.uuid4()), session_id="s-b4", organization_id=t["org"].id,
            project_id=t["proj"].id, repository_id=t["repo"].id, commit_sha="rev-dir", status="COMPLETED",
        )
        db.add(audit)
        db.commit()

        g = AtlasKnowledgeGraph(organization_id=t["org"].id, project_id=t["proj"].id, repository_id=t["repo"].id)
        prov = AtlasProvenance(source_file="app/routes.py", line_range="1-1", extractor="wp06_python_ast", revision="rev-dir", digest=sha256_hex("dir"))
        g.add_node(AtlasNodeData(node_key="route:A", node_type="route", name="GET /a", provenance=prov))
        g.add_node(AtlasNodeData(node_key="route:B", node_type="route", name="GET /b", provenance=prov))
        g.add_node(AtlasNodeData(node_key="file:shared.py", node_type="source_file", name="shared.py", provenance=prov))
        g.add_edge(AtlasEdgeData(source_key="route:A", target_key="file:shared.py", relation_type="ROUTES_TO", label=AtlasEdgeLabel.OBSERVED, provenance=prov))
        g.add_edge(AtlasEdgeData(source_key="route:B", target_key="file:shared.py", relation_type="ROUTES_TO", label=AtlasEdgeLabel.OBSERVED, provenance=prov))
        persist_atlas_with_fence(db, g, organization_id=t["org"].id, project_id=t["proj"].id, repository_id=t["repo"].id, revision="rev-dir", lease_check=lambda: True)

        # BLOCKER-04: Populated GET /api/v1/platform/atlas returns HTTP 200 with real IDs and relation_type
        client = TestClient(fastapi_app)
        ck = session_cookie_name(settings)
        headers = {"Cookie": f"{ck}={t['session'].raw_credential}"}
        qs = f"organization_id={t['org'].id}&project_id={t['proj'].id}"
        resp = client.get(f"/api/v1/platform/atlas?{qs}", headers=headers)
        assert resp.status_code == 200
        body = resp.json()
        assert len(body["nodes"]) == 3
        assert len(body["edges"]) == 2
        assert all(n["node_id"] for n in body["nodes"])
        assert all(e["edge_id"] and e["relationship"] == "ROUTES_TO" for e in body["edges"])

        # MAJOR-01a: Directional blast radius from route:A does NOT leak sibling route:B
        br = analyze_blast_radius(db, principal=t["principal"], organization_id=t["org"].id, project_id=t["proj"].id, target_node_key="route:A", revision="rev-dir")
        assert not any("route:B" in x["node_key"] for x in br["potential_downstream_impact"])
        assert not any("route:B" in x["node_key"] for x in br["direct_observed_associations"])

        # MAJOR-01b: Nonexistent revision rejected with KeyError / HTTP 404
        with pytest.raises(KeyError, match="ATLAS_REVISION_NOT_FOUND"):
            compare_revisions(db, principal=t["principal"], organization_id=t["org"].id, project_id=t["proj"].id, base_revision="nonexistent-999", target_revision="also-888")
        r_cmp = client.get(f"/api/v1/platform/atlas/compare?{qs}&base_revision=nonexistent-999&target_revision=also-888", headers=headers)
        assert r_cmp.status_code == 404

        # MAJOR-02: Swarm Tool Gateway denies A24 and denies missing/revoked Swarm lease
        ctx = prepare_agent_context(db, organization_id=t["org"].id, project_id=t["proj"].id, assessment_id=audit.id)
        gov = SwarmResourceGovernor()
        _, lease_handle = SwarmFencedPersistence.acquire_new_run_and_lease(
            db, run_id=str(uuid.uuid4()), organization_id=t["org"].id, project_id=t["proj"].id,
            worker_id="wp06a-worker", initial_payload={"assessment_id": audit.id}, created_by_user_id=t["user"].id,
        )
        # A24 denied by AGENT_PERMISSION_MATRIX even with a valid lease
        with pytest.raises(ToolPermissionDeniedError, match="AGENT_ALLOWLIST_DENIED"):
            execute_typed_swarm_tool(
                db, principal=t["principal"], organization_id=t["org"].id, project_id=t["proj"].id,
                assessment_id=audit.id, agent_id="A24", operation="atlas_graph_summary",
                governor=gov, prepared_context=ctx, lease_handle=lease_handle,
            )
        # A02 denied when lease is missing
        with pytest.raises(ToolPermissionDeniedError, match="SWARM_LEASE_REQUIRED"):
            execute_typed_swarm_tool(
                db, principal=t["principal"], organization_id=t["org"].id, project_id=t["proj"].id,
                assessment_id=audit.id, agent_id="A02", operation="atlas_graph_summary",
                governor=gov, prepared_context=ctx,
            )
        # A02 succeeds with active lease
        ok = execute_typed_swarm_tool(
            db, principal=t["principal"], organization_id=t["org"].id, project_id=t["proj"].id,
            assessment_id=audit.id, agent_id="A02", operation="atlas_graph_summary",
            governor=gov, prepared_context=ctx, lease_handle=lease_handle,
        )
        assert ok.admitted is True

        # Revoke lease via atomic_cancel_run -> A02 is immediately denied
        SwarmFencedPersistence.atomic_cancel_run(
            db, run_id=lease_handle.run_id, organization_id=t["org"].id, project_id=t["proj"].id,
        )
        with pytest.raises(ToolPermissionDeniedError, match="SWARM_LEASE_REVOKED"):
            execute_typed_swarm_tool(
                db, principal=t["principal"], organization_id=t["org"].id, project_id=t["proj"].id,
                assessment_id=audit.id, agent_id="A02", operation="atlas_graph_summary",
                governor=gov, prepared_context=ctx, lease_handle=lease_handle,
            )
        db.close()
    finally:
        fastapi_app.dependency_overrides.clear()
        eng.dispose()
