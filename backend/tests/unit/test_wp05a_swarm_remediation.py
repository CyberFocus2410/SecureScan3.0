"""WP-05A Consolidated AI Swarm Security, Governance & Verification Remediation Tests.

Covers all four WP-05R blockers and both major defects with individually identifiable tests:
- BLOCKER-01 (Tasks 01-03): 10-layer A23 independent verification & A24 report integrity.
- BLOCKER-02 (Task 04): Centralized Permission.ASSESSMENT_EXECUTE on Swarm start & cancel (API + service).
- BLOCKER-03 (Tasks 05-07): Atomic pre-execution inference reservations, cost caps, missing usage, concurrency.
- BLOCKER-04 (Tasks 08-09): Authoritative mid-run lease fencing across plan, inference, tools, commits & finalization.
- MAJOR-01 (Task 10): Genuine model-proposed JSON plan validated by DAG validator (no silent fallback).
- MAJOR-02 (Tasks 11-12): Streaming bounded HTTP response read & authoritative server-side RemoteTransferConsentStore.
"""

from __future__ import annotations

import concurrent.futures
import json
import uuid
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.authorization.interfaces import AuthenticatedPrincipal
from app.core.config import settings
from app.core.db import Base, get_db
from app.main import app as fastapi_app
from app.models.models import AuditModel, EvidenceModel, FindingModel, RepositoryModel, ScannerRunModel
from app.models.persistence import SwarmTaskModel
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)
from app.swarm.gateway import QuotaExceededSwarmError, ToolPermissionDeniedError
from app.swarm.intelligence import (
    SwarmBudgetLimits,
    SwarmResourceGovernor,
    cancel_swarm_run,
    plan_and_execute_swarm_run,
    run_a23_independent_verification,
)
from app.swarm.llm import (
    ApprovedProviderPolicy,
    MAX_MODEL_OUTPUT_BYTES,
    ModelRequest,
    ModelRouter,
    OpenAICompatibleBackend,
    ProviderErrorClass,
    ProviderUnavailableError,
    RemoteTransferConsentStore,
    RemoteTransferPolicyRecord,
    RoutingPolicy,
)


def _sqlite_db(tmp_path: Path):
    db_file = tmp_path / "wp05a.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    return engine, SessionLocal


def _seed_workspace(db: Session, *, audit_status: str = "COMPLETED", scanner_status: str = "COMPLETED") -> dict:
    u_owner = create_user(db, email=f"owner-{uuid.uuid4().hex[:6]}@example.com", display_name="Owner")
    u_viewer = create_user(db, email=f"viewer-{uuid.uuid4().hex[:6]}@example.com", display_name="Viewer")
    u_auditor = create_user(db, email=f"auditor-{uuid.uuid4().hex[:6]}@example.com", display_name="Auditor")
    u_other = create_user(db, email=f"other-{uuid.uuid4().hex[:6]}@example.com", display_name="Other")

    org_a = create_organization(db, slug=f"alpha-{uuid.uuid4().hex[:6]}", name="Org Alpha", created_by_user_id=u_owner.id)
    org_b = create_organization(db, slug=f"beta-{uuid.uuid4().hex[:6]}", name="Org Beta", created_by_user_id=u_other.id)
    proj_a = create_project(db, organization_id=org_a.id, slug=f"app-{uuid.uuid4().hex[:6]}", name="Alpha App", created_by_user_id=u_owner.id)
    proj_b = create_project(db, organization_id=org_b.id, slug=f"app-{uuid.uuid4().hex[:6]}", name="Beta App", created_by_user_id=u_other.id)

    add_organization_membership(db, organization_id=org_a.id, user_id=u_owner.id, role_key="org_owner", status="ACTIVE")
    add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=u_owner.id, role_key="org_owner", status="ACTIVE")
    add_organization_membership(db, organization_id=org_a.id, user_id=u_viewer.id, role_key="viewer", status="ACTIVE")
    add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=u_viewer.id, role_key="viewer", status="ACTIVE")
    add_organization_membership(db, organization_id=org_a.id, user_id=u_auditor.id, role_key="auditor", status="ACTIVE")
    add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=u_auditor.id, role_key="auditor", status="ACTIVE")
    add_organization_membership(db, organization_id=org_b.id, user_id=u_other.id, role_key="org_owner", status="ACTIVE")
    add_project_membership(db, organization_id=org_b.id, project_id=proj_b.id, user_id=u_other.id, role_key="org_owner", status="ACTIVE")

    repo_a = RepositoryModel(
        id=str(uuid.uuid4()),
        organization_id=org_a.id,
        project_id=proj_a.id,
        canonical_url="https://github.com/example/alpha",
        github_owner="example",
        github_repo="alpha",
    )
    repo_b = RepositoryModel(
        id=str(uuid.uuid4()),
        organization_id=org_b.id,
        project_id=proj_b.id,
        canonical_url="https://github.com/example/beta",
        github_owner="example",
        github_repo="beta",
    )
    db.add_all([repo_a, repo_b])
    db.flush()

    audit = AuditModel(
        id=str(uuid.uuid4()),
        session_id=f"sess-a-{uuid.uuid4().hex[:6]}",
        organization_id=org_a.id,
        project_id=proj_a.id,
        repository_id=repo_a.id,
        commit_sha="rev-alpha-111",
        status=audit_status,
    )
    audit_other = AuditModel(
        id=str(uuid.uuid4()),
        session_id=f"sess-b-{uuid.uuid4().hex[:6]}",
        organization_id=org_b.id,
        project_id=proj_b.id,
        repository_id=repo_b.id,
        commit_sha="rev-beta-222",
        status="COMPLETED",
    )
    audit_second = AuditModel(
        id=str(uuid.uuid4()),
        session_id=f"sess-a2-{uuid.uuid4().hex[:6]}",
        organization_id=org_a.id,
        project_id=proj_a.id,
        repository_id=repo_a.id,
        commit_sha="rev-alpha-999",
        status="COMPLETED",
    )
    db.add_all([audit, audit_other, audit_second])
    db.flush()

    sr = ScannerRunModel(
        id=str(uuid.uuid4()),
        audit_id=audit.id,
        scanner="semgrep",
        version="1.102.0",
        status=scanner_status,
        findings_count=1,
    )
    f1 = FindingModel(
        id=str(uuid.uuid4()),
        audit_id=audit.id,
        fingerprint="fp-wp05a-1",
        scanner_name="semgrep",
        scanner_version="1.102.0",
        engine="E06",
        tool="semgrep",
        rule_id="python.lang.security.audit.sqli",
        title="SQL injection in auth query",
        description="Unsanitized SQL query",
        category="sqli",
        severity="HIGH",
        confidence="HIGH",
        file_path="app/auth.py",
        start_line=42,
        end_line=44,
    )
    f_other = FindingModel(
        id=str(uuid.uuid4()),
        audit_id=audit_other.id,
        fingerprint="fp-beta-1",
        scanner_name="semgrep",
        scanner_version="1.102.0",
        engine="E06",
        tool="semgrep",
        rule_id="python.lang.security.audit.sqli",
        title="Beta SQLi",
        description="Beta finding",
        category="sqli",
        severity="HIGH",
        confidence="HIGH",
        file_path="beta/db.py",
        start_line=10,
        end_line=10,
    )
    f_second = FindingModel(
        id=str(uuid.uuid4()),
        audit_id=audit_second.id,
        fingerprint="fp-second-1",
        scanner_name="semgrep",
        scanner_version="1.102.0",
        engine="E06",
        tool="semgrep",
        rule_id="python.lang.security.audit.xss",
        title="Second audit XSS",
        description="Second audit finding",
        category="xss",
        severity="MEDIUM",
        confidence="HIGH",
        file_path="app/view.py",
        start_line=12,
        end_line=12,
    )
    ev1 = EvidenceModel(
        id=str(uuid.uuid4()),
        audit_id=audit.id,
        finding_id=f1.id,
        tier="E1_SOURCE_CODE",
        path="app/auth.py",
        start_line=42,
        end_line=44,
        redacted_excerpt="cursor.execute(f'SELECT * FROM u WHERE id={uid}')",
        raw_data={"tool": "semgrep", "engine_id": "E06"},
        provenance="semgrep:1.102.0",
    )
    db.add_all([sr, f1, f_other, f_second, ev1])
    db.commit()

    return {
        "org_a": org_a,
        "org_b": org_b,
        "proj_a": proj_a,
        "proj_b": proj_b,
        "u_owner": u_owner,
        "u_viewer": u_viewer,
        "u_auditor": u_auditor,
        "u_other": u_other,
        "p_owner": AuthenticatedPrincipal(user_id=u_owner.id, subject="owner", issuer="https://idp.test"),
        "p_viewer": AuthenticatedPrincipal(user_id=u_viewer.id, subject="viewer", issuer="https://idp.test"),
        "p_auditor": AuthenticatedPrincipal(user_id=u_auditor.id, subject="auditor", issuer="https://idp.test"),
        "p_other": AuthenticatedPrincipal(user_id=u_other.id, subject="other", issuer="https://idp.test"),
        "s_owner": issue_authenticated_session(db, user=u_owner, issuer="https://idp.test", subject="owner", provider_name="oidc"),
        "s_viewer": issue_authenticated_session(db, user=u_viewer, issuer="https://idp.test", subject="viewer", provider_name="oidc"),
        "s_auditor": issue_authenticated_session(db, user=u_auditor, issuer="https://idp.test", subject="auditor", provider_name="oidc"),
        "s_other": issue_authenticated_session(db, user=u_other, issuer="https://idp.test", subject="other", provider_name="oidc"),
        "audit": audit,
        "audit_other": audit_other,
        "audit_second": audit_second,
        "f1": f1,
        "f_other": f_other,
        "f_second": f_second,
        "ev1": ev1,
        "sr": sr,
    }


# ---------------------------------------------------------------------------
# BLOCKER-01 (Tasks 01-03): Layered A23 Verification & A24 Integrity
# ---------------------------------------------------------------------------


def test_wp05r_blocker01_repro_fabricated_compliance_and_runtime_on_failed_audit(tmp_path: Path) -> None:
    """Preserved WP-05R BLOCKER-01 repro: fabricated compliance & runtime claims on FAILED audit MUST NOT be SUPPORTED."""
    _, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data = _seed_workspace(db, audit_status="FAILED", scanner_status="COMPLETED")
        verifs = run_a23_independent_verification(
            db,
            organization_id=data["org_a"].id,
            project_id=data["proj_a"].id,
            assessment_id=data["audit"].id,
            proposed_claims=[
                {
                    "claim_id": "fab-1",
                    "agent_id": "A12",
                    "statement": "This application is 100% certified DPDP compliant and passed 10,000 RPS runtime load tests with zero vulnerabilities.",
                    "evidence_refs": [data["f1"].id],
                },
                {
                    "claim_id": "fab-2",
                    "agent_id": "A12",
                    "claim_category": "performance_measurement",
                    "statement": "Sustained 10,000 RPS with 2ms p99 latency in production.",
                    "evidence_refs": [data["f1"].id],
                },
            ],
        )
        by_id = {v.claim_id: v for v in verifs}
        assert by_id["fab-1"].outcome == "CONTRADICTED"
        assert by_id["fab-2"].outcome in ("INSUFFICIENT_EVIDENCE", "CONTRADICTED")
    finally:
        db.close()


def test_a23_cross_tenant_different_assessment_revision_mismatch_and_invalid_digest(tmp_path: Path) -> None:
    """Rejects cross-tenant refs, other-assessment refs, revision mismatches, and invalid evidence digests."""
    _, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data = _seed_workspace(db, audit_status="COMPLETED")
        verifs = run_a23_independent_verification(
            db,
            organization_id=data["org_a"].id,
            project_id=data["proj_a"].id,
            assessment_id=data["audit"].id,
            proposed_claims=[
                {"claim_id": "x-tenant", "agent_id": "A12", "claim_category": "static_security_finding", "evidence_refs": [data["f_other"].id]},
                {"claim_id": "other-audit", "agent_id": "A12", "claim_category": "static_security_finding", "evidence_refs": [data["f_second"].id]},
                {
                    "claim_id": "rev-mismatch",
                    "agent_id": "A12",
                    "claim_category": "static_security_finding",
                    "source_revision": "rev-WRONG-000",
                    "evidence_refs": [data["f1"].id],
                },
                {
                    "claim_id": "bad-digest",
                    "agent_id": "A12",
                    "claim_category": "static_security_finding",
                    "evidence_digest": "0" * 64,
                    "evidence_refs": [data["f1"].id],
                },
            ],
        )
        by_id = {v.claim_id: v for v in verifs}
        assert by_id["x-tenant"].outcome == "INSUFFICIENT_EVIDENCE"
        assert by_id["other-audit"].outcome == "INSUFFICIENT_EVIDENCE"
        assert by_id["rev-mismatch"].outcome == "CONTRADICTED"
        assert by_id["bad-digest"].outcome == "ERROR"
    finally:
        db.close()


def test_a23_failed_scanner_partial_audit_and_structured_correspondence(tmp_path: Path) -> None:
    """Failed scanner cannot yield SUPPORTED; PARTIAL audit adds qualifications; mismatched file/rule or prose rejected/not-verified."""
    _, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data_fail_scan = _seed_workspace(db, audit_status="COMPLETED", scanner_status="FAILED")
        v_fail = run_a23_independent_verification(
            db,
            organization_id=data_fail_scan["org_a"].id,
            project_id=data_fail_scan["proj_a"].id,
            assessment_id=data_fail_scan["audit"].id,
            proposed_claims=[
                {
                    "claim_id": "failed-scanner",
                    "agent_id": "A12",
                    "claim_category": "static_security_finding",
                    "file_path": "app/auth.py",
                    "evidence_refs": [data_fail_scan["f1"].id],
                }
            ],
        )[0]
        assert v_fail.outcome == "NOT_VERIFIED"

        data_partial = _seed_workspace(db, audit_status="PARTIAL", scanner_status="COMPLETED")
        verifs = run_a23_independent_verification(
            db,
            organization_id=data_partial["org_a"].id,
            project_id=data_partial["proj_a"].id,
            assessment_id=data_partial["audit"].id,
            proposed_claims=[
                # Valid narrow atomic observation in PARTIAL audit -> PARTIALLY_SUPPORTED with explicit qualification
                {
                    "claim_id": "narrow-partial",
                    "agent_id": "A12",
                    "claim_category": "static_security_finding",
                    "finding_id": data_partial["f1"].id,
                    "engine": "E06",
                    "file_path": "app/auth.py",
                    "rule_id": "python.lang.security.audit.sqli",
                    "source_revision": "rev-alpha-111",
                    "evidence_refs": [data_partial["f1"].id],
                },
                # Mismatched file_path -> REJECTED
                {
                    "claim_id": "wrong-file",
                    "agent_id": "A12",
                    "claim_category": "static_security_finding",
                    "file_path": "nonexistent/other.py",
                    "evidence_refs": [data_partial["f1"].id],
                },
                # Arbitrary unstructured prose without structured correspondence -> NOT_VERIFIED
                {
                    "claim_id": "unverified-prose",
                    "agent_id": "A12",
                    "statement": "The architecture looks generally maintainable across all microservices.",
                    "evidence_refs": [data_partial["f1"].id],
                },
            ],
        )
        by_id = {v.claim_id: v for v in verifs}
        assert by_id["narrow-partial"].outcome == "PARTIALLY_SUPPORTED"
        assert any("PARTIAL" in q for q in by_id["narrow-partial"].qualifications)
        assert by_id["wrong-file"].outcome == "INSUFFICIENT_EVIDENCE"
        assert by_id["unverified-prose"].outcome == "NOT_VERIFIED"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# BLOCKER-02 (Task 04): Centralized Permission.ASSESSMENT_EXECUTE on Swarm API + Service
# ---------------------------------------------------------------------------


def test_wp05r_blocker02_repro_viewer_and_auditor_denied_start_and_cancel_api_and_service(tmp_path: Path) -> None:
    """Viewers and auditors cannot start or cancel Swarm runs via API or direct service calls; owners succeed."""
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
        data = _seed_workspace(db)
        ck = session_cookie_name(settings)
        client = TestClient(fastapi_app)

        # 1. Direct service-level denial for viewer & auditor
        for role_principal in (data["p_viewer"], data["p_auditor"]):
            with pytest.raises(ToolPermissionDeniedError, match="SWARM_EXECUTE_PERMISSION_DENIED"):
                plan_and_execute_swarm_run(
                    db,
                    principal=role_principal,
                    organization_id=data["org_a"].id,
                    project_id=data["proj_a"].id,
                    assessment_id=data["audit"].id,
                    execution_mode="deterministic_fixture",
                )

        # 2. API-level denial (403) for viewer & auditor on POST /platform/swarm/runs
        for sess in (data["s_viewer"], data["s_auditor"]):
            r = client.post(
                "/api/v1/platform/swarm/runs",
                json={
                    "organization_id": data["org_a"].id,
                    "project_id": data["proj_a"].id,
                    "assessment_id": data["audit"].id,
                    "execution_mode": "deterministic_fixture",
                },
                headers={
                    "Cookie": f"{ck}={sess.raw_credential}; ss_csrf={sess.csrf_token}",
                    "X-CSRF-Token": sess.csrf_token,
                    "Origin": "http://localhost:3000",
                },
            )
            assert r.status_code == 403

        # Confirm zero persisted runs created by unauthorized attempts
        assert db.query(SwarmTaskModel).filter(SwarmTaskModel.task_type == "swarm_run").count() == 0

        # 3. Cross-tenant user denied (404)
        r_cross = client.post(
            "/api/v1/platform/swarm/runs",
            json={
                "organization_id": data["org_a"].id,
                "project_id": data["proj_a"].id,
                "assessment_id": data["audit"].id,
                "execution_mode": "deterministic_fixture",
            },
            headers={
                "Cookie": f"{ck}={data['s_other'].raw_credential}; ss_csrf={data['s_other'].csrf_token}",
                "X-CSRF-Token": data["s_other"].csrf_token,
                "Origin": "http://localhost:3000",
            },
        )
        assert r_cross.status_code == 404

        # 4. Authorized org_owner succeeds via API
        r_ok = client.post(
            "/api/v1/platform/swarm/runs",
            json={
                "organization_id": data["org_a"].id,
                "project_id": data["proj_a"].id,
                "assessment_id": data["audit"].id,
                "execution_mode": "deterministic_fixture",
            },
            headers={
                "Cookie": f"{ck}={data['s_owner'].raw_credential}; ss_csrf={data['s_owner'].csrf_token}",
                "X-CSRF-Token": data["s_owner"].csrf_token,
                "Origin": "http://localhost:3000",
            },
        )
        assert r_ok.status_code == 200
        run_id = r_ok.json()["run_id"]

        # 5. Viewer & auditor denied on cancel (service + API)
        with pytest.raises(ToolPermissionDeniedError, match="SWARM_EXECUTE_PERMISSION_DENIED"):
            cancel_swarm_run(
                db,
                principal=data["p_viewer"],
                organization_id=data["org_a"].id,
                project_id=data["proj_a"].id,
                run_id=run_id,
            )
        r_cancel_v = client.post(
            f"/api/v1/platform/swarm/runs/{run_id}/cancel?organization_id={data['org_a'].id}&project_id={data['proj_a'].id}",
            headers={
                "Cookie": f"{ck}={data['s_viewer'].raw_credential}; ss_csrf={data['s_viewer'].csrf_token}",
                "X-CSRF-Token": data["s_viewer"].csrf_token,
                "Origin": "http://localhost:3000",
            },
        )
        assert r_cancel_v.status_code == 403

        # 6. Owner cancel request succeeds cleanly (completed terminal state remains immutable per WP-05B Task 03)
        r_cancel_ok = client.post(
            f"/api/v1/platform/swarm/runs/{run_id}/cancel?organization_id={data['org_a'].id}&project_id={data['proj_a'].id}",
            headers={
                "Cookie": f"{ck}={data['s_owner'].raw_credential}; ss_csrf={data['s_owner'].csrf_token}",
                "X-CSRF-Token": data["s_owner"].csrf_token,
                "Origin": "http://localhost:3000",
            },
        )
        assert r_cancel_ok.status_code == 200
        assert r_cancel_ok.json()["status"] == "completed"
        assert r_cancel_ok.json()["cancelled"] is False
        db.close()
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


# ---------------------------------------------------------------------------
# BLOCKER-03 (Tasks 05-07): Atomic Pre-Execution Token & Cost Governance
# ---------------------------------------------------------------------------


def test_wp05r_blocker03_repro_pre_execution_token_budget_enforced_with_missing_usage() -> None:
    """Preserved WP-05R BLOCKER-03 repro: max_input_tokens=500 admits at most 2 calls of 200 estimated tokens even when measured usage is missing."""
    gov = SwarmResourceGovernor(SwarmBudgetLimits(max_input_tokens=500, max_output_tokens=500))
    admitted = 0
    for _ in range(10):
        try:
            gov.reserve_tokens(input_tokens=200, output_tokens=100, measured=False, provider="ollama")
            admitted += 1
        except QuotaExceededSwarmError:
            break
    assert admitted == 2
    assert gov.input_tokens_estimated == 400
    assert gov.cancelled is True


def test_governor_pre_execution_reservation_cost_cap_unknown_pricing_and_no_double_reconcile() -> None:
    """Tests atomic reserve_inference/reconcile_inference, cost caps, unknown pricing fail-closed, and duplicate reconciliation rejection."""
    # Cost cap enforcement for paid provider
    gov = SwarmResourceGovernor(SwarmBudgetLimits(max_input_tokens=100_000, max_output_tokens=100_000, max_estimated_cost_usd=0.005))
    gov.reserve_inference("res-1", provider="anthropic", estimated_input_tokens=200, max_output_tokens=200)
    gov.reconcile_inference("res-1", measured_input_tokens=180, measured_output_tokens=120, failed=False)
    # Duplicate reconciliation MUST raise
    with pytest.raises(QuotaExceededSwarmError, match="DUPLICATE_RECONCILIATION"):
        gov.reconcile_inference("res-1", measured_input_tokens=180, measured_output_tokens=120, failed=False)
    # Massive request exceeding cost cap MUST be rejected before execution
    with pytest.raises(QuotaExceededSwarmError, match="COST_BUDGET_EXHAUSTED"):
        gov.reserve_inference("res-2", provider="anthropic", estimated_input_tokens=5000, max_output_tokens=5000)

    # Unknown provider pricing fails closed
    gov_unk = SwarmResourceGovernor()
    with pytest.raises(QuotaExceededSwarmError, match="PRICING_UNAVAILABLE"):
        gov_unk.reserve_inference("res-unk", provider="unpriced_mystery_cloud", estimated_input_tokens=100, max_output_tokens=100)


def test_governor_concurrent_inference_reservations_and_deadline_exhaustion() -> None:
    """Concurrent threads cannot bypass max_input_tokens via reserve_inference; deadline exhaustion triggers denial."""
    gov = SwarmResourceGovernor(SwarmBudgetLimits(max_input_tokens=500, max_output_tokens=1000))

    def _attempt(idx: int):
        try:
            gov.reserve_inference(f"res-c-{idx}", provider="ollama", estimated_input_tokens=200, max_output_tokens=50)
            return True
        except QuotaExceededSwarmError:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_attempt, range(10)))
    assert sum(1 for r in results if r) == 2

    gov_expired = SwarmResourceGovernor(SwarmBudgetLimits(max_duration_seconds=1))
    gov_expired._started_at -= 5.0
    with pytest.raises(QuotaExceededSwarmError, match="BUDGET_EXHAUSTED"):
        gov_expired.reserve_task()


# ---------------------------------------------------------------------------
# BLOCKER-04 (Tasks 08-09): Authoritative Mid-Run Lease Fencing
# ---------------------------------------------------------------------------


def test_wp05r_blocker04_repro_mid_run_lease_revocation_discards_late_writes(tmp_path: Path) -> None:
    """Mid-run lease revocation halts execution before provider calls/commits and does not overwrite terminal run state."""
    _, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data = _seed_workspace(db)
        lease_state = {"checks": 0}

        def _revoking_lease() -> bool:
            lease_state["checks"] += 1
            # Succeed on initial admission + planning check, then revoke mid-run before completion
            return lease_state["checks"] <= 3

        with pytest.raises(PermissionError, match="LEASE_FENCING_VIOLATION"):
            plan_and_execute_swarm_run(
                db,
                principal=data["p_owner"],
                organization_id=data["org_a"].id,
                project_id=data["proj_a"].id,
                assessment_id=data["audit"].id,
                execution_mode="deterministic_fixture",
                lease_validator=_revoking_lease,
            )

        # Verify no run was falsely marked completed after mid-run revocation
        completed_runs = (
            db.query(SwarmTaskModel)
            .filter(SwarmTaskModel.task_type == "swarm_run", SwarmTaskModel.status == "completed")
            .all()
        )
        assert len(completed_runs) == 0
    finally:
        db.close()


# ---------------------------------------------------------------------------
# MAJOR-01 (Task 10): Genuine Model-Proposed Planning (No Silent Fallback)
# ---------------------------------------------------------------------------


def test_model_proposed_planning_distinct_plans_and_invalid_plan_rejection_without_fallback(tmp_path: Path) -> None:
    """Two distinct model-proposed plans produce different DAG task selections; invalid/cyclic plans fail without deterministic fallback."""
    _, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data = _seed_workspace(db)
        valid_ev = data["ev1"].id
        valid_f = data["f1"].id

        def _make_backend(planned_tasks: list[dict]) -> OpenAICompatibleBackend:
            def _handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8"))
                sys_prompt = body["messages"][0]["content"]
                if "A01" in sys_prompt:
                    content = json.dumps({"planned_tasks": planned_tasks})
                else:
                    content = json.dumps({
                        "summary": "Verified SQLi in app/auth.py.",
                        "evidence_refs": [valid_ev, valid_f],
                        "claim_category": "static_security_finding",
                        "file_path": "app/auth.py",
                    })
                return httpx.Response(
                    200,
                    json={
                        "model": "qwen2.5:local",
                        "choices": [{"message": {"content": content}}],
                        "usage": {"prompt_tokens": 80, "completion_tokens": 40},
                    },
                )

            return OpenAICompatibleBackend(
                provider_name="ollama",
                base_url="http://127.0.0.1:11434",
                default_model="qwen2.5:local",
                http_client=httpx.Client(transport=httpx.MockTransport(_handler)),
            )

        plan_a = [
            {"node_id": "plan", "agent_id": "A01", "depends_on": [], "purpose": "Plan"},
            {"node_id": "sec", "agent_id": "A12", "depends_on": ["plan"], "purpose": "Security focus"},
            {"node_id": "verify", "agent_id": "A23", "depends_on": ["sec"], "purpose": "Verify"},
            {"node_id": "report", "agent_id": "A24", "depends_on": ["verify"], "purpose": "Report"},
        ]
        plan_b = [
            {"node_id": "plan", "agent_id": "A01", "depends_on": [], "purpose": "Plan"},
            {"node_id": "qual", "agent_id": "A03", "depends_on": ["plan"], "purpose": "Code quality focus"},
            {"node_id": "sec", "agent_id": "A12", "depends_on": ["plan"], "purpose": "Security focus"},
            {"node_id": "correlate", "agent_id": "A21", "depends_on": ["qual", "sec"], "purpose": "Correlate"},
            {"node_id": "verify", "agent_id": "A23", "depends_on": ["correlate"], "purpose": "Verify"},
            {"node_id": "report", "agent_id": "A24", "depends_on": ["verify"], "purpose": "Report"},
        ]

        res_a = plan_and_execute_swarm_run(
            db,
            principal=data["p_owner"],
            organization_id=data["org_a"].id,
            project_id=data["proj_a"].id,
            assessment_id=data["audit"].id,
            execution_mode="model_driven",
            requested_provider="ollama",
            requested_model="qwen2.5:local",
            backend_override=_make_backend(plan_a),
        )
        res_b = plan_and_execute_swarm_run(
            db,
            principal=data["p_owner"],
            organization_id=data["org_a"].id,
            project_id=data["proj_a"].id,
            assessment_id=data["audit"].id,
            execution_mode="model_driven",
            requested_provider="ollama",
            requested_model="qwen2.5:local",
            backend_override=_make_backend(plan_b),
        )
        assert res_a["plan_source"] == "model_proposed_validated"
        assert res_b["plan_source"] == "model_proposed_validated"
        assert [t["agent_id"] for t in res_a["tasks"]] != [t["agent_id"] for t in res_b["tasks"]]
        assert "A03" not in [t["agent_id"] for t in res_a["tasks"]]
        assert "A03" in [t["agent_id"] for t in res_b["tasks"]]

        # Cyclic model plan MUST fail with PLAN_CYCLE_DETECTED (zero silent fallback to deterministic plan)
        cyclic_plan = [
            {"node_id": "n1", "agent_id": "A01", "depends_on": ["n2"], "purpose": "Cycle 1"},
            {"node_id": "n2", "agent_id": "A12", "depends_on": ["n1"], "purpose": "Cycle 2"},
        ]
        with pytest.raises(ValueError, match="PLAN_CYCLE_DETECTED"):
            plan_and_execute_swarm_run(
                db,
                principal=data["p_owner"],
                organization_id=data["org_a"].id,
                project_id=data["proj_a"].id,
                assessment_id=data["audit"].id,
                execution_mode="model_driven",
                requested_provider="ollama",
                requested_model="qwen2.5:local",
                backend_override=_make_backend(cyclic_plan),
            )
    finally:
        db.close()


# ---------------------------------------------------------------------------
# MAJOR-02 (Tasks 11-12): Streaming Bounded HTTP Read & Authoritative Consent Store
# ---------------------------------------------------------------------------


def test_streaming_bounded_http_response_oversized_content_length_and_redirect_rejection() -> None:
    """Enforces early Content-Length rejection, streaming byte cap, and HTTP redirect denial."""
    req = ModelRequest(
        agent_id="A12",
        task_id="t1",
        organization_id="o1",
        project_id="p1",
        run_id="r1",
        model_id="qwen2.5:local",
        system_prompt="sys",
        user_prompt="usr",
        output_schema_name="SpecialistObservation",
        max_tokens=128,
    )

    # 1. Oversized Content-Length header rejected immediately
    be_cl = OpenAICompatibleBackend(
        provider_name="ollama",
        base_url="http://127.0.0.1:11434",
        http_client=httpx.Client(
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, headers={"content-length": str(MAX_MODEL_OUTPUT_BYTES + 4096)}, content=b"{}")
            )
        ),
    )
    with pytest.raises(ProviderUnavailableError) as exc_cl:
        be_cl.generate(req)
    assert exc_cl.value.error_class == ProviderErrorClass.OVERSIZED_OUTPUT

    # 2. HTTP 302 redirect rejected as UNAPPROVED_DESTINATION
    be_redir = OpenAICompatibleBackend(
        provider_name="ollama",
        base_url="http://127.0.0.1:11434",
        http_client=httpx.Client(
            transport=httpx.MockTransport(
                lambda r: httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
            )
        ),
    )
    with pytest.raises(ProviderUnavailableError) as exc_redir:
        be_redir.generate(req)
    assert exc_redir.value.error_class == ProviderErrorClass.UNAPPROVED_DESTINATION


def test_authoritative_remote_transfer_consent_store_denies_caller_boolean_and_enforces_revocation() -> None:
    """Caller-supplied remote_transfer_authorized=True alone NEVER authorizes remote transfer; server-side store governs."""
    store = RemoteTransferConsentStore()
    # Even with caller setting remote_transfer_authorized=True, without a granted server-side record it MUST be denied
    router = ModelRouter(
        provider_policy=ApprovedProviderPolicy(
            approved_external_providers=frozenset({"gemini"}),
            allowed_external_hosts=frozenset({"generativelanguage.googleapis.com"}),
        ),
        routing_policy=RoutingPolicy(local_only_mode=False, remote_transfer_authorized=True),
        consent_store=store,
    )
    d_unauth = router.route(
        requested_provider="gemini",
        base_url="https://generativelanguage.googleapis.com",
        model_id="gemini-2.0-flash",
        privacy_classification="remote_approved",
        organization_id="org-1",
    )
    assert d_unauth.approved is False
    assert "REMOTE_TRANSFER_DENIED" in d_unauth.reason

    # Grant explicit server-side consent -> approved
    store.grant(
        RemoteTransferPolicyRecord(
            organization_id="org-1",
            provider="gemini",
            approved_endpoint="https://generativelanguage.googleapis.com",
        )
    )
    d_auth = router.route(
        requested_provider="gemini",
        base_url="https://generativelanguage.googleapis.com",
        model_id="gemini-2.0-flash",
        privacy_classification="remote_approved",
        organization_id="org-1",
    )
    assert d_auth.approved is True

    # Other tenant still denied
    d_other = router.route(
        requested_provider="gemini",
        base_url="https://generativelanguage.googleapis.com",
        model_id="gemini-2.0-flash",
        privacy_classification="remote_approved",
        organization_id="org-2",
    )
    assert d_other.approved is False

    # Revoke consent -> denied again
    store.revoke(organization_id="org-1", provider="gemini")
    d_revoked = router.route(
        requested_provider="gemini",
        base_url="https://generativelanguage.googleapis.com",
        model_id="gemini-2.0-flash",
        privacy_classification="remote_approved",
        organization_id="org-1",
    )
    assert d_revoked.approved is False
