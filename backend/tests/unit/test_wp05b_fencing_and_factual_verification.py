"""WP-05B Final Targeted Swarm Execution Fencing & Factual Verification Tests.

Covers Tasks 01-14 with individually identifiable tests:
- Mandatory persisted execution leases (no permissive lease_valid=True bypass).
- Transactional fenced persistence (SQLite + optional PostgreSQL).
- Irreversible terminal-state transitions & concurrent cancellation race closure.
- Exclusive single-owner run lease acquisition under synchronized concurrency.
- Strict typed atomic factual verification in A23 (no prose-anchor or category-only promotion).
- All 14 adversarial factual correspondence cases + A24 report non-laundering verification.
"""
from __future__ import annotations

import concurrent.futures
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import threading
import uuid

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
from app.models.persistence import SwarmExecutionLeaseModel, SwarmTaskModel
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)
from app.swarm.context_memory import prepare_agent_context
from app.swarm.fencing import (
    SwarmExecutionLeaseHandle,
    SwarmFencedPersistence,
    SwarmLeaseFencingError,
)
from app.swarm.intelligence import (
    cancel_swarm_run,
    plan_and_execute_swarm_run,
    run_a23_independent_verification,
    run_a24_assurance_report,
)
from app.swarm.llm import OpenAICompatibleBackend


def _sqlite_db(tmp_path: Path):
    db_file = tmp_path / "wp05b.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    return engine, SessionLocal


def _seed_workspace(db: Session, *, audit_status: str = "COMPLETED") -> dict:
    u_owner = create_user(db, email=f"owner-{uuid.uuid4().hex[:6]}@wp05b.test", display_name="Owner")
    org_a = create_organization(db, slug=f"org-{uuid.uuid4().hex[:6]}", name="Org WP05B", created_by_user_id=u_owner.id)
    proj_a = create_project(db, organization_id=org_a.id, slug=f"proj-{uuid.uuid4().hex[:6]}", name="Proj WP05B", created_by_user_id=u_owner.id)
    add_organization_membership(db, organization_id=org_a.id, user_id=u_owner.id, role_key="org_owner", status="ACTIVE")
    add_project_membership(db, organization_id=org_a.id, project_id=proj_a.id, user_id=u_owner.id, role_key="org_owner", status="ACTIVE")

    repo_a = RepositoryModel(
        id=str(uuid.uuid4()),
        organization_id=org_a.id,
        project_id=proj_a.id,
        canonical_url="https://github.com/example/wp05b",
        github_owner="example",
        github_repo="wp05b",
        default_branch="main",
    )
    db.add(repo_a)
    db.flush()

    audit = AuditModel(
        id=str(uuid.uuid4()),
        session_id=f"sess-{uuid.uuid4().hex[:6]}",
        organization_id=org_a.id,
        project_id=proj_a.id,
        repository_id=repo_a.id,
        commit_sha="rev-wp05b-100",
        status=audit_status,
    )
    db.add(audit)
    db.flush()

    sr = ScannerRunModel(
        id=str(uuid.uuid4()),
        audit_id=audit.id,
        scanner="semgrep",
        version="1.102.0",
        status="COMPLETED",
        findings_count=1,
    )
    f1 = FindingModel(
        id=str(uuid.uuid4()),
        audit_id=audit.id,
        fingerprint="fp-wp05b-1",
        scanner_name="semgrep",
        scanner_version="1.102.0",
        engine="E06",
        tool="semgrep",
        rule_id="python.lang.security.audit.sqli",
        title="SQL injection",
        description="Unsanitized SQL query",
        category="sqli",
        severity="HIGH",
        confidence="HIGH",
        file_path="app/auth.py",
        start_line=42,
        end_line=44,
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
        raw_data={"source_revision": "rev-wp05b-100", "tool": "semgrep", "engine_id": "E06"},
        provenance="semgrep:1.102.0",
    )
    db.add_all([sr, f1, ev1])
    db.commit()
    return {
        "org_a": org_a,
        "proj_a": proj_a,
        "u_owner": u_owner,
        "p_owner": AuthenticatedPrincipal(user_id=u_owner.id, subject="owner", issuer="https://idp.test"),
        "s_owner": issue_authenticated_session(db, user=u_owner, issuer="https://idp.test", subject="owner", provider_name="oidc"),
        "audit": audit,
        "f1": f1,
        "ev1": ev1,
    }


# ---------------------------------------------------------------------------
# TASKS 01-07: Authoritative Persisted Leases & Transactional Fenced Persistence
# ---------------------------------------------------------------------------


def test_production_execution_without_lease_denied_and_api_persists_authoritative_lease(tmp_path: Path) -> None:
    """API-initiated Swarm runs persist an authoritative SwarmExecutionLeaseModel; missing required lease fails closed."""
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

        # Direct service call requiring an existing lease without handle -> SwarmLeaseFencingError
        with pytest.raises(SwarmLeaseFencingError, match="LEASE_REQUIRED"):
            plan_and_execute_swarm_run(
                db,
                principal=data["p_owner"],
                organization_id=data["org_a"].id,
                project_id=data["proj_a"].id,
                assessment_id=data["audit"].id,
                execution_mode="deterministic_fixture",
                require_existing_lease=True,
                lease_handle=None,
            )

        # Production API route acquires, persists, and cleanly releases an authoritative lease row
        client = TestClient(fastapi_app)
        ck = session_cookie_name(settings)
        r = client.post(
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
        assert r.status_code == 200
        run_id = r.json()["run_id"]
        lease_row = db.query(SwarmExecutionLeaseModel).filter(SwarmExecutionLeaseModel.run_id == run_id).first()
        assert lease_row is not None
        assert lease_row.worker_id.startswith("swarm-worker:")
        assert lease_row.attempt == 1
        assert lease_row.state == "released"
        db.close()
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()


def test_invalid_token_expired_revoked_and_wrong_attempt_leases_rejected(tmp_path: Path) -> None:
    """Invalid lease token, expired lease, revoked lease, and wrong attempt all fail fenced persistence."""
    engine, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data = _seed_workspace(db)
        run_id = str(uuid.uuid4())
        _, handle = SwarmFencedPersistence.acquire_new_run_and_lease(
            db,
            run_id=run_id,
            organization_id=data["org_a"].id,
            project_id=data["proj_a"].id,
            worker_id="worker-1",
            initial_payload={"run_id": run_id},
            created_by_user_id=data["u_owner"].id,
            ttl_seconds=60.0,
        )

        # Invalid lease token
        bad_token = SwarmExecutionLeaseHandle(
            run_id=handle.run_id, organization_id=handle.organization_id, project_id=handle.project_id,
            worker_id=handle.worker_id, lease_token="forged-token", attempt=handle.attempt, expires_at=handle.expires_at,
        )
        with pytest.raises(SwarmLeaseFencingError):
            SwarmFencedPersistence.fenced_finalize_run(db, bad_token, next_status="completed", result_json={})

        # Wrong attempt
        bad_attempt = SwarmExecutionLeaseHandle(
            run_id=handle.run_id, organization_id=handle.organization_id, project_id=handle.project_id,
            worker_id=handle.worker_id, lease_token=handle.lease_token, attempt=99, expires_at=handle.expires_at,
        )
        with pytest.raises(SwarmLeaseFencingError):
            SwarmFencedPersistence.fenced_finalize_run(db, bad_attempt, next_status="completed", result_json={})

        # Expired lease
        past = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=10)
        db.query(SwarmExecutionLeaseModel).filter(SwarmExecutionLeaseModel.run_id == run_id).update({SwarmExecutionLeaseModel.expires_at: past})
        db.commit()
        with pytest.raises(SwarmLeaseFencingError):
            SwarmFencedPersistence.fenced_finalize_run(db, handle, next_status="completed", result_json={})

        # Reclaim expired lease increments attempt to 2; old handle remains rejected
        reclaimed = SwarmFencedPersistence.acquire_lease_for_existing_run(
            db, run_id=run_id, organization_id=data["org_a"].id, project_id=data["proj_a"].id, worker_id="worker-2"
        )
        assert reclaimed.attempt == 2
        with pytest.raises(SwarmLeaseFencingError):
            SwarmFencedPersistence.assert_active_lease(db, handle)

        # Revoke via atomic_cancel_run -> reclaimed handle is now rejected
        c_res = SwarmFencedPersistence.atomic_cancel_run(db, run_id=run_id, organization_id=data["org_a"].id, project_id=data["proj_a"].id)
        assert c_res["status"] == "cancelled"
        assert c_res["lease_revoked"] is True
        with pytest.raises(SwarmLeaseFencingError):
            SwarmFencedPersistence.fenced_finalize_run(db, reclaimed, next_status="completed", result_json={})
    finally:
        db.close()
        engine.dispose()


def test_concurrent_exclusive_lease_acquisition_only_one_worker_wins(tmp_path: Path) -> None:
    """Synchronized concurrent workers competing for the same Swarm run lease produce exactly 1 active owner."""
    engine, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data = _seed_workspace(db)
        run_id = str(uuid.uuid4())
        db.add(
            SwarmTaskModel(
                id=run_id,
                organization_id=data["org_a"].id,
                project_id=data["proj_a"].id,
                agent_id="A01",
                task_type="swarm_run",
                status="pending",
                payload_json={"run_id": run_id},
                result_json={},
            )
        )
        db.commit()
        org_id, proj_id = data["org_a"].id, data["proj_a"].id
    finally:
        db.close()

    barrier = threading.Barrier(4)

    def _compete(idx: int) -> bool:
        s = SessionLocal()
        try:
            barrier.wait(timeout=5.0)
            SwarmFencedPersistence.acquire_lease_for_existing_run(
                s, run_id=run_id, organization_id=org_id, project_id=proj_id, worker_id=f"worker-{idx}"
            )
            return True
        except SwarmLeaseFencingError:
            return False
        finally:
            s.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        winners = list(pool.map(_compete, range(4)))
    assert sum(1 for w in winners if w) == 1
    engine.dispose()


def test_cancellation_during_specialist_inference_preserves_cancelled_state_and_accounting(tmp_path: Path) -> None:
    """Preserved WP-05AR Task 04 race: cancelling from a separate session during in-flight A12 inference cannot be overwritten."""
    engine, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data = _seed_workspace(db)
        race = {"cancelled": False, "run_id": None, "calls": 0}

        def _delayed_llm(request: httpx.Request) -> httpx.Response:
            race["calls"] += 1
            body = json.loads(request.content.decode("utf-8"))
            if "A01" in body["messages"][0]["content"]:
                content = json.dumps({"planned_tasks": [
                    {"node_id": "plan", "agent_id": "A01", "depends_on": [], "purpose": "Plan"},
                    {"node_id": "sec", "agent_id": "A12", "depends_on": ["plan"], "purpose": "Sec"},
                    {"node_id": "verify", "agent_id": "A23", "depends_on": ["sec"], "purpose": "Verify"},
                    {"node_id": "report", "agent_id": "A24", "depends_on": ["verify"], "purpose": "Report"},
                ]})
            else:
                # Cancel from an independent DB session while A12 inference is in-flight
                s2 = SessionLocal()
                try:
                    row = s2.query(SwarmTaskModel).filter(SwarmTaskModel.task_type == "swarm_run", SwarmTaskModel.status == "running").first()
                    assert row is not None
                    race["run_id"] = row.id
                    c = cancel_swarm_run(s2, principal=data["p_owner"], organization_id=data["org_a"].id, project_id=data["proj_a"].id, run_id=row.id)
                    assert c["status"] == "cancelled"
                    race["cancelled"] = True
                finally:
                    s2.close()
                content = json.dumps({"summary": "Late inference result", "evidence_refs": [data["ev1"].id, data["f1"].id]})
            return httpx.Response(200, json={"model": "q", "choices": [{"message": {"content": content}}], "usage": {"prompt_tokens": 60, "completion_tokens": 25}})

        be = OpenAICompatibleBackend(
            provider_name="ollama", base_url="http://127.0.0.1:11434", default_model="q",
            http_client=httpx.Client(transport=httpx.MockTransport(_delayed_llm)),
        )
        with pytest.raises(SwarmLeaseFencingError, match="LEASE_FENCING_VIOLATION"):
            plan_and_execute_swarm_run(
                db,
                principal=data["p_owner"],
                organization_id=data["org_a"].id,
                project_id=data["proj_a"].id,
                assessment_id=data["audit"].id,
                execution_mode="model_driven",
                requested_provider="ollama",
                requested_model="q",
                backend_override=be,
            )

        assert race["cancelled"] is True
        assert race["calls"] == 2  # A01 + A12; zero follow-up calls after cancellation
        s_chk = SessionLocal()
        try:
            final_row = s_chk.get(SwarmTaskModel, race["run_id"])
            assert final_row is not None
            assert final_row.status == "cancelled"
            # Legitimate resource accounting preserved without reopening cancelled status (Task 04)
            assert (final_row.result_json or {}).get("resource_usage", {}).get("input_tokens_measured", 0) > 0
            lease_row = s_chk.query(SwarmExecutionLeaseModel).filter(SwarmExecutionLeaseModel.run_id == race["run_id"]).first()
            assert lease_row is not None and lease_row.state == "revoked"
        finally:
            s_chk.close()
    finally:
        db.close()
        engine.dispose()


# ---------------------------------------------------------------------------
# TASKS 08-13: Strict Atomic Factual Verification & A24 Report Integrity
# ---------------------------------------------------------------------------


def test_wp05ar_blocker02_repro_paraphrased_anchor_and_category_only_prose_not_verified(tmp_path: Path) -> None:
    """Preserved WP-05AR BLOCKER-02 repro: neither filename-anchored prose nor category-only prose may return SUPPORTED."""
    engine, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data = _seed_workspace(db, audit_status="COMPLETED")
        verifs = run_a23_independent_verification(
            db,
            organization_id=data["org_a"].id,
            project_id=data["proj_a"].id,
            assessment_id=data["audit"].id,
            proposed_claims=[
                {
                    "claim_id": "para-with-file-anchor",
                    "agent_id": "A12",
                    "summary": "app/auth.py passed dynamic penetration testing and handles peak holiday traffic smoothly.",
                    "evidence_refs": [data["f1"].id],
                },
                {
                    "claim_id": "typed-cat-fabricated-prose",
                    "agent_id": "A12",
                    "claim_category": "static_security_finding",
                    "summary": "The Kubernetes cluster passed CIS benchmark and all TLS certificates are valid.",
                    "evidence_refs": [data["f1"].id],
                },
            ],
        )
        by_id = {v.claim_id: v for v in verifs}
        assert by_id["para-with-file-anchor"].outcome in ("NOT_VERIFIED", "INSUFFICIENT_EVIDENCE")
        assert by_id["para-with-file-anchor"].deterministic_check_passed is False
        assert by_id["typed-cat-fabricated-prose"].outcome in ("NOT_VERIFIED", "INSUFFICIENT_EVIDENCE")
        assert by_id["typed-cat-fabricated-prose"].deterministic_check_passed is False
    finally:
        db.close()
        engine.dispose()


def test_adversarial_factual_correspondence_matrix_and_a24_non_laundering(tmp_path: Path) -> None:
    """Exercises all 14 Task 12 adversarial cases and verifies A24 never promotes unverified prose into verified_observations."""
    engine, SessionLocal = _sqlite_db(tmp_path)
    db = SessionLocal()
    try:
        data = _seed_workspace(db, audit_status="COMPLETED")
        f1 = data["f1"]
        ev1 = data["ev1"]

        claims = [
            # 1. Claim category without required structured fields
            {"claim_id": "c01-cat-only", "agent_id": "A12", "claim_category": "static_security_finding", "evidence_refs": [f1.id]},
            # 2. Valid filename anchor with unrelated prose
            {"claim_id": "c02-file-anchor", "agent_id": "A12", "summary": "app/auth.py passed external pen-test with flying colors.", "evidence_refs": [f1.id]},
            # 3. Valid rule anchor with unrelated prose
            {"claim_id": "c03-rule-anchor", "agent_id": "A12", "summary": "python.lang.security.audit.sqli is mitigated by WAF in prod.", "evidence_refs": [f1.id]},
            # 4. Correct finding_id with incorrect file_path
            {"claim_id": "c04-bad-file", "agent_id": "A12", "claim_category": "static_security_finding", "finding_id": f1.id, "engine": "E06", "rule_id": f1.rule_id, "file_path": "app/other.py", "source_revision": "rev-wp05b-100", "evidence_refs": [f1.id]},
            # 5. Correct file_path with incorrect rule_id
            {"claim_id": "c05-bad-rule", "agent_id": "A12", "claim_category": "static_security_finding", "finding_id": f1.id, "engine": "E06", "rule_id": "wrong.rule", "file_path": f1.file_path, "source_revision": "rev-wp05b-100", "evidence_refs": [f1.id]},
            # 6. Incorrect source_revision
            {"claim_id": "c06-bad-rev", "agent_id": "A12", "claim_category": "static_security_finding", "finding_id": f1.id, "engine": "E06", "rule_id": f1.rule_id, "file_path": f1.file_path, "source_revision": "rev-STALE-999", "evidence_refs": [f1.id]},
            # 7. Correct structured fields WITH appended unrelated prose -> MUST NOT inherit SUPPORTED
            {"claim_id": "c07-appended-prose", "agent_id": "A12", "claim_category": "static_security_finding", "finding_id": f1.id, "engine": "E06", "rule_id": f1.rule_id, "file_path": f1.file_path, "source_revision": "rev-wp05b-100", "summary": "SQLi exists and the service sustained 50k concurrent users.", "evidence_refs": [f1.id]},
            # 8. Unsupported runtime assertion (paraphrased, no prohibited keywords)
            {"claim_id": "c08-runtime", "agent_id": "A12", "claim_category": "runtime_observation", "summary": "Live checkout flow responded instantaneously under peak traffic.", "evidence_refs": [f1.id]},
            # 9. Unsupported infra compliance assertion
            {"claim_id": "c09-infra", "agent_id": "A12", "claim_category": "compliance_control_observation", "summary": "Production VPC satisfies all cloud hardening baselines.", "evidence_refs": [f1.id]},
            # 10. Unsupported performance assertion
            {"claim_id": "c10-perf", "agent_id": "A12", "claim_category": "performance_measurement", "summary": "Throughput remained steady at peak holiday volume.", "evidence_refs": [f1.id]},
            # 11. Unrelated evidence with high model confidence
            {"claim_id": "c11-high-conf", "agent_id": "A12", "confidence": 0.99, "summary": "Zero data leaks across all customer tables.", "evidence_refs": [ev1.id]},
            # 12. Fully valid atomic structured observation (NO extra unverified prose) -> SUPPORTED!
            {"claim_id": "c12-valid-atomic", "agent_id": "A12", "claim_category": "static_security_finding", "finding_id": f1.id, "engine": "E06", "rule_id": f1.rule_id, "file_path": f1.file_path, "source_revision": "rev-wp05b-100", "evidence_refs": [f1.id, ev1.id]},
        ]
        verifs = run_a23_independent_verification(
            db, organization_id=data["org_a"].id, project_id=data["proj_a"].id, assessment_id=data["audit"].id, proposed_claims=claims
        )
        by_id = {v.claim_id: v for v in verifs}

        for bad_id in ("c01-cat-only", "c02-file-anchor", "c03-rule-anchor", "c07-appended-prose", "c09-infra", "c11-high-conf"):
            assert by_id[bad_id].outcome == "NOT_VERIFIED", f"{bad_id} got {by_id[bad_id].outcome}"
        for insuff_id in ("c04-bad-file", "c05-bad-rule", "c08-runtime", "c10-perf"):
            assert by_id[insuff_id].outcome == "INSUFFICIENT_EVIDENCE", f"{insuff_id} got {by_id[insuff_id].outcome}"
        assert by_id["c06-bad-rev"].outcome == "CONTRADICTED"

        assert by_id["c12-valid-atomic"].outcome == "SUPPORTED"
        assert by_id["c12-valid-atomic"].verified_statement is not None
        assert "python.lang.security.audit.sqli" in by_id["c12-valid-atomic"].verified_statement
        assert by_id["c12-valid-atomic"].unverified_prose is None

        # Task 13: A24 report keeps ONLY c12-valid-atomic in verified_observations; zero unverified prose laundered
        ctx = prepare_agent_context(db, organization_id=data["org_a"].id, project_id=data["proj_a"].id, assessment_id=data["audit"].id)
        report = run_a24_assurance_report(
            run_id="run-a24-test", context=ctx, execution_mode="deterministic_fixture", plan_source="deterministic_rule",
            provider_name="mock", model_id="deterministic-fixture-v1", executed_agents=["A01", "A12", "A23", "A24"],
            correlations=[], verifications=verifs, remediation_proposals=[], limitations=[],
        )
        verified_ids = [item["claim_id"] for item in report["verified_observations"]]
        assert verified_ids == ["c12-valid-atomic"]
        assert all(item.get("unverified_prose") is None for item in report["verified_observations"])
        unverified_ids = {item["claim_id"] for item in report["unverified_hypotheses"]}
        assert "c07-appended-prose" in unverified_ids
        assert "c02-file-anchor" in unverified_ids

        # Valid narrow atomic observation from PARTIAL audit -> PARTIALLY_SUPPORTED with qualification
        data_p = _seed_workspace(db, audit_status="PARTIAL")
        vp = run_a23_independent_verification(
            db, organization_id=data_p["org_a"].id, project_id=data_p["proj_a"].id, assessment_id=data_p["audit"].id,
            proposed_claims=[{
                "claim_id": "c14-partial-atomic", "agent_id": "A12", "claim_category": "static_security_finding",
                "finding_id": data_p["f1"].id, "engine": "E06", "rule_id": data_p["f1"].rule_id,
                "file_path": data_p["f1"].file_path, "source_revision": "rev-wp05b-100", "evidence_refs": [data_p["f1"].id],
            }],
        )[0]
        assert vp.outcome == "PARTIALLY_SUPPORTED"
        assert any("PARTIAL" in q for q in vp.qualifications)
    finally:
        db.close()
        engine.dispose()
