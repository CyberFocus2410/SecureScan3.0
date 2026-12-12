"""WP-04A Consolidated Engineering Assurance Integrity Remediation Regression Suite.

Covers all 19 required regression cases (Task 09) and actual pipeline persistence (Task 10):
1. Ruff exit 2 -> ERROR (never COMPLETED_CLEAN)
2. Ruff timeout -> TIMEOUT (never COMPLETED_CLEAN)
3. Ruff malformed JSON -> ERROR (never COMPLETED_CLEAN)
4. Node syntax-check timeout -> TIMEOUT (never COMPLETED_CLEAN)
5. Docker infrastructure failure during Node execution -> ERROR (never e02.js.syntax_error)
6. Genuine Node syntax error -> COMPLETED_WITH_FINDINGS with e02.js.syntax_error
7. Mixed successful and failed E02 tools -> preserves valid diagnostics + reports incomplete ERROR/TIMEOUT
8. Version-only Firecracker availability -> probe_dedicated_app_runtime() returns False
9. Configured runtime without a functional executor -> E03-E05 remain UNAVAILABLE / IMPLEMENTED_RESTRICTED
10. E03-E05 admission denial (direct, API/capability, worker)
11. API/RQ audit with worktree_dir=None executes supported E02 and persists FindingModel/EvidenceModel/ScannerRunModel/Atlas
12. Authoritative worker identity propagation into DockerSandbox limits_override
13. Authoritative lease and attempt propagation into DockerSandbox limits_override
14. Stale lease persistence rejection in actual audit_worker pipeline
15. Controlled engineering exception handling (no NameError, security findings preserved, explicit failure recorded)
16. Accurate tool version metadata (actual version or 'unknown', never 'isolated-docker')
17. Unsupported ESLint classification removed from JS/TS active E02 metadata
18. JUnit XML input limits (below, at, and above 2 MiB boundary + root validation + testcase budget)
19. Distinct E02 and E06 metrics via workspace findings API (`engine` and `engine_counts`)
"""
from __future__ import annotations

import json
import os
import subprocess
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.core.config import settings
from app.core.db import Base, get_db
from app.engineering.contracts import EngineeringOutcome
from app.engineering.discovery import LANGUAGE_SUPPORT_MATRIX
from app.engineering.e02_runner import _TOOL_VERSION_CACHE, run_e02_code_quality
from app.engineering.orchestrator import (
    MAX_JUNIT_XML_BYTES,
    parse_junit_xml_results,
    run_engineering_pipeline,
)
from app.execution.app_isolation import (
    BACKEND_ISOLATION_CONTRACTS,
    EngineeringOperation,
    admit_engineering_operation,
    engineering_capabilities,
    probe_dedicated_app_runtime,
)
from app.execution.context import ExecutionContext, bind_execution_context
from app.main import app as fastapi_app
from app.models.atlas import AtlasEdge, AtlasNode
from app.models.models import AuditModel, EvidenceModel, FindingModel, RepositoryModel, ScannerRunModel
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)


def _sqlite_db(tmp_path: Path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'wp04a.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, Session


def test_e02_failure_semantics_ruff_and_node_never_masked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Covers cases 1, 2, 3, 4, 5, 6, 7, and 16."""
    monkeypatch.setattr(settings, "EXECUTION_ENABLED", True)
    _TOOL_VERSION_CACHE.clear()

    py_clean = tmp_path / "py_clean"
    py_clean.mkdir()
    (py_clean / "ok.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    # 1. Ruff exit 2 -> ERROR (never COMPLETED_CLEAN)
    def _exec_ruff_exit2(cmd, worktree_dir, **kwargs):
        if cmd[:2] == ["ruff", "--version"]:
            return (0, "ruff 0.11.2\n", "", 5)
        return (2, "", "ruff: error: invalid config", 12)

    with patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_exec_ruff_exit2):
        res = run_e02_code_quality(py_clean, assessment_id="t1-exit2", use_docker=True)
        assert res.outcome == EngineeringOutcome.ERROR
        assert res.customer_defect_vs_infra == "infrastructure_restriction"
        assert res.resources.exit_code == 2

    # 2. Ruff timeout -> TIMEOUT
    def _exec_ruff_timeout(cmd, worktree_dir, **kwargs):
        if cmd[:2] == ["ruff", "--version"]:
            return (0, "ruff 0.11.2\n", "", 5)
        return (-1, "", "Docker execution timed out after 60 seconds", 60000)

    with patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_exec_ruff_timeout):
        res = run_e02_code_quality(py_clean, assessment_id="t2-timeout", use_docker=True)
        assert res.outcome == EngineeringOutcome.TIMEOUT
        assert res.customer_defect_vs_infra == "infrastructure_restriction"
        assert res.resources.exit_code == -1

    # 3. Ruff malformed JSON -> ERROR
    def _exec_ruff_malformed(cmd, worktree_dir, **kwargs):
        if cmd[:2] == ["ruff", "--version"]:
            return (0, "ruff 0.11.2\n", "", 5)
        return (0, "{not-valid-json", "", 10)

    with patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_exec_ruff_malformed):
        res = run_e02_code_quality(py_clean, assessment_id="t3-malformed", use_docker=True)
        assert res.outcome == EngineeringOutcome.ERROR
        assert res.failure_classification == "malformed"

    # 4. Node timeout -> TIMEOUT
    js_clean = tmp_path / "js_clean"
    js_clean.mkdir()
    (js_clean / "ok.js").write_text("function ok() { return 1; }\n", encoding="utf-8")

    def _exec_node_timeout(cmd, worktree_dir, **kwargs):
        if cmd[:2] == ["node", "--version"]:
            return (0, "v20.19.0\n", "", 5)
        return (-1, "", "Docker execution timed out after 15 seconds", 15000)

    with patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_exec_node_timeout):
        res = run_e02_code_quality(js_clean, assessment_id="t4-node-to", use_docker=True)
        assert res.outcome == EngineeringOutcome.TIMEOUT
        assert len(res.diagnostics) == 0

    # 5. Docker infra failure during Node execution -> ERROR (NEVER e02.js.syntax_error)
    def _exec_node_infra(cmd, worktree_dir, **kwargs):
        if cmd[:2] == ["node", "--version"]:
            return (125, "", "Unable to find image locally", 5)
        return (125, "", "Unable to find image locally", 5)

    _TOOL_VERSION_CACHE.clear()
    with patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_exec_node_infra):
        res = run_e02_code_quality(js_clean, assessment_id="t5-node-infra", use_docker=True)
        assert res.outcome == EngineeringOutcome.ERROR
        assert not any(d.rule_id == "e02.js.syntax_error" for d in res.diagnostics)

    # 6. Genuine Node syntax error -> COMPLETED_WITH_FINDINGS + real node version (case 16)
    js_bad = tmp_path / "js_bad"
    js_bad.mkdir()
    (js_bad / "broken.js").write_text("function oops( {\n return 1;\n}\n", encoding="utf-8")

    def _exec_node_syntax(cmd, worktree_dir, **kwargs):
        if cmd[:2] == ["node", "--version"]:
            return (0, "v20.19.0\n", "", 5)
        return (1, "", "/repo/broken.js:1\nfunction oops( {\n               ^\nSyntaxError: Unexpected token '{'", 12)

    _TOOL_VERSION_CACHE.clear()
    with patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_exec_node_syntax):
        res = run_e02_code_quality(js_bad, assessment_id="t6-node-syn", use_docker=True)
        assert res.outcome == EngineeringOutcome.COMPLETED_WITH_FINDINGS
        assert len(res.diagnostics) == 1
        assert res.diagnostics[0].rule_id == "e02.js.syntax_error"
        assert res.diagnostics[0].tool_version == "v20.19.0"
        assert res.diagnostics[0].tool_version != "isolated-docker"

    # 7. Mixed successful AST/tsconfig + failed Ruff -> preserves valid diagnostics AND reports ERROR
    mixed = tmp_path / "mixed"
    mixed.mkdir()
    (mixed / "bad_ast.py").write_text("def f():\n    return 1\n    dead = 2\n", encoding="utf-8")

    with patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_exec_ruff_exit2):
        res = run_e02_code_quality(mixed, assessment_id="t7-mixed", use_docker=True)
        assert res.outcome == EngineeringOutcome.ERROR
        assert any(d.rule_id == "e02.python.unreachable_code" for d in res.diagnostics)
        assert any("Incomplete E02 coverage" in note for note in res.coverage_limitations)


def test_dedicated_app_runtime_admission_rejects_version_only_probes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Covers cases 8, 9, 10, and 17."""
    monkeypatch.setattr(settings, "EXECUTION_ENABLED", True)

    # 8 & 9. Version-only firecracker --version exit 0 MUST NOT enable E03-E05
    fake_proc = subprocess.CompletedProcess(args=["firecracker", "--version"], returncode=0, stdout="Firecracker v1.7.0\n", stderr="")
    with patch.dict(os.environ, {"APP_EXECUTION_ENABLED": "true", "APP_EXECUTION_RUNTIME": "firecracker"}), \
         patch("app.execution.app_isolation.shutil.which", return_value="/usr/local/bin/firecracker"), \
         patch("app.execution.app_isolation.subprocess.run", return_value=fake_proc):
        ok, rt_name, reason = probe_dedicated_app_runtime()
        assert ok is False
        assert rt_name == "unverified"
        assert "executor" in reason.lower()

        caps = engineering_capabilities()
        for op in ("app_build", "app_runtime", "app_functional_test"):
            assert caps[op]["status"] == "UNAVAILABLE"
            assert caps[op]["disposition"] == "IMPLEMENTED_RESTRICTED"

    # Distinct per-backend contracts exist for firecracker, gvisor, kata
    assert set(BACKEND_ISOLATION_CONTRACTS.keys()) == {"firecracker", "gvisor", "kata"}
    assert len({c["isolation_model"] for c in BACKEND_ISOLATION_CONTRACTS.values()}) == 3

    # 10. Direct admission denial even for org_owner with APP_EXECUTION_ENABLED=true
    engine, Session = _sqlite_db(tmp_path)
    db = Session()
    try:
        owner = create_user(db, email="own@wp04a.test", display_name="Owner")
        org = create_organization(db, name="Org4A", slug="org4a", created_by_user_id=owner.id)
        add_organization_membership(db, organization_id=org.id, user_id=owner.id, role_key="org_owner", status="ACTIVE")
        proj = create_project(db, organization_id=org.id, name="Proj4A", slug="proj4a", created_by_user_id=owner.id)
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=owner.id, role_key="org_owner", status="ACTIVE")
        db.commit()
        from app.authorization.interfaces import AuthenticatedPrincipal
        p_owner = AuthenticatedPrincipal(user_id=owner.id, subject="own", issuer="https://idp.test")
        with patch.dict(os.environ, {"APP_EXECUTION_ENABLED": "true", "APP_EXECUTION_RUNTIME": "gvisor"}):
            for op in (EngineeringOperation.APP_BUILD, EngineeringOperation.APP_RUNTIME, EngineeringOperation.APP_FUNCTIONAL_TEST):
                dec = admit_engineering_operation(db, principal=p_owner, organization_id=org.id, project_id=proj.id, operation=op)
                assert dec.admitted is False and "ISOLATION_UNAVAILABLE" in dec.reason
    finally:
        db.close()

    # 17. Unsupported ESLint claim removed from JS/TS active E02 metadata
    js_row = next(r for r in LANGUAGE_SUPPORT_MATRIX if r["language"] == "JavaScript")
    ts_row = next(r for r in LANGUAGE_SUPPORT_MATRIX if r["language"] == "TypeScript")
    assert not any(t.startswith("eslint") for t in js_row["tools"])
    assert not any(t.startswith("eslint") for t in ts_row["tools"])
    assert "eslint" not in engineering_capabilities()["code_quality"]["reason"].lower()


def test_execution_context_propagation_into_docker_sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Covers cases 12 & 13: authoritative job_id, worker_id, lease_id, attempt propagation."""
    monkeypatch.setattr(settings, "EXECUTION_ENABLED", True)
    _TOOL_VERSION_CACHE.clear()
    repo = tmp_path / "ctx_repo"
    repo.mkdir()
    (repo / "m.py").write_text("import os\n", encoding="utf-8")

    captured_limits: list[dict] = []

    def _capture_exec(cmd, worktree_dir, **kwargs):
        captured_limits.append(dict(kwargs.get("limits_override") or {}))
        if cmd[:2] == ["ruff", "--version"]:
            return (0, "ruff 0.11.2\n", "", 4)
        return (0, "[]", "", 8)

    auth_ctx = ExecutionContext(
        job_id="job-auth-99",
        worker_id="worker-host-7",
        lease_id="lease-xyz-42",
        attempt=3,
        organization_id="org-1",
        project_id="proj-1",
    )
    with bind_execution_context(auth_ctx), \
         patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_capture_exec):
        res = run_e02_code_quality(repo, assessment_id="audit-99", use_docker=True)
        assert res.outcome == EngineeringOutcome.COMPLETED_CLEAN
        assert len(captured_limits) >= 2
        for lim in captured_limits:
            assert lim["job_id"] == "job-auth-99"
            assert lim["worker_id"] == "worker-host-7"
            assert lim["lease_id"] == "lease-xyz-42"
            assert lim["attempt"] == 3


def test_junit_xml_bounds_and_validation() -> None:
    """Covers case 18: below, at, and above 2 MiB boundary + root validation + testcase budget."""
    assert MAX_JUNIT_XML_BYTES == 2 * 1024 * 1024

    # Below boundary
    small_xml = '<testsuite tests="4" failures="1" errors="1" skipped="1"></testsuite>'
    s = parse_junit_xml_results(small_xml, max_bytes=1024)
    assert (s.total_tests, s.passed, s.failed, s.errors, s.skipped) == (4, 1, 1, 1, 1)

    # Exactly at boundary
    base = '<testsuite tests="1"><!--'
    tail = '--></testsuite>'
    pad_len = 256 - len(base.encode("utf-8")) - len(tail.encode("utf-8"))
    exact_xml = f"{base}{'a' * pad_len}{tail}"
    assert len(exact_xml.encode("utf-8")) == 256
    s_exact = parse_junit_xml_results(exact_xml, max_bytes=256)
    assert s_exact.total_tests == 1

    # Above boundary (257 bytes > 256)
    over_xml = f"{base}{'a' * (pad_len + 1)}{tail}"
    with pytest.raises(ValueError, match="JUNIT_XML_TOO_LARGE"):
        parse_junit_xml_results(over_xml, max_bytes=256)

    # Unsupported root element
    with pytest.raises(ValueError, match="UNSUPPORTED_JUNIT_ROOT"):
        parse_junit_xml_results("<html><body>not junit</body></html>")

    # Excessive testcase count budget
    with pytest.raises(ValueError, match="JUNIT_TESTCASE_BUDGET_EXCEEDED"):
        parse_junit_xml_results('<testsuite tests="99999"></testsuite>', max_testcases=50000)


def test_audit_worker_pipeline_worktree_none_stale_lease_exception_and_distinct_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Covers cases 11, 14, 15, 19 and Task 10 real audit_worker pipeline persistence."""
    engine, Session = _sqlite_db(tmp_path)
    monkeypatch.setattr(settings, "EXECUTION_ENABLED", True)
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(settings, "WORKTREE_STORAGE_DIR", tmp_path / "worktrees")
    (tmp_path / "evidence").mkdir(exist_ok=True)
    (tmp_path / "uploads").mkdir(exist_ok=True)
    (tmp_path / "worktrees").mkdir(exist_ok=True)

    # Prepare a staged upload repository (simulating real API/RQ audit where worktree_dir=None)
    db = Session()
    u = create_user(db, email="pipe@wp04a.test", display_name="PipeUser")
    sess = issue_authenticated_session(db, user=u, issuer="https://idp.test", subject="pipe", provider_name="oidc")
    org = create_organization(db, name="PipeOrg", slug="pipe-org", created_by_user_id=u.id)
    add_organization_membership(db, organization_id=org.id, user_id=u.id, role_key="org_owner", status="ACTIVE")
    proj = create_project(db, organization_id=org.id, name="PipeProj", slug="pipe-proj", created_by_user_id=u.id)
    add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=u.id, role_key="org_owner", status="ACTIVE")
    org_id = str(org.id)
    proj_id = str(proj.id)

    repo_id = str(uuid.uuid4())
    staged_dir = tmp_path / "uploads" / repo_id
    staged_dir.mkdir(parents=True)
    (staged_dir / "pyproject.toml").write_text('[project]\nname="staged-app"\n', encoding="utf-8")
    (staged_dir / "app.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    (staged_dir / "test_app.py").write_text("def test_ok(): assert True\n", encoding="utf-8")

    repo = RepositoryModel(
        id=repo_id,
        organization_id=org.id,
        project_id=proj.id,
        canonical_url=f"upload://{repo_id}",
        github_owner="upload",
        github_repo="staged-app",
        default_branch="main",
    )
    db.add(repo)
    db.flush()

    audit_id = str(uuid.uuid4())
    audit = AuditModel(
        id=audit_id,
        session_id="sess-pipe",
        organization_id=org.id,
        project_id=proj.id,
        repository_id=repo_id,
        status="QUEUED",
        current_stage="QUEUED",
        commit_sha="abc123def",
        scopes=["SAST"],
    )
    db.add(audit)
    db.commit()
    db.close()

    # Case 11: Real execute_scan_pipeline(audit_id, worktree_dir=None)
    import app.workers.audit_worker as aw
    monkeypatch.setattr(aw, "SessionLocal", Session)
    monkeypatch.setattr(aw, "resolve_existing_upload_dir", lambda *args, **kwargs: staged_dir)
    monkeypatch.setattr(aw, "_worker_execution_capabilities", lambda: {"static": "AVAILABLE", "dynamic": "UNAVAILABLE"})

    e02_docker_calls: list[dict] = []

    def _sandbox_exec(cmd, worktree_dir, **kwargs):
        if cmd and cmd[0] == "ruff":
            e02_docker_calls.append({"cmd": list(cmd), "limits": dict(kwargs.get("limits_override") or {})})
            if len(cmd) >= 2 and cmd[1] == "--version":
                return (0, "ruff 0.17.6\n", "", 4)
            return (0, "[]", "", 8)
        return (0, "{}", "", 5)

    _TOOL_VERSION_CACHE.clear()
    with patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_sandbox_exec):
        aw.execute_scan_pipeline(audit_id, worktree_dir=None, worker_id="wp04a-worker-1")

    # Verify authoritative ExecutionContext labels propagated from audit_worker into E02 DockerSandbox
    assert len(e02_docker_calls) >= 1
    for call in e02_docker_calls:
        assert call["limits"]["job_id"] == audit_id
        assert call["limits"]["worker_id"] == "wp04a-worker-1"
        assert call["limits"].get("lease_id")
        assert call["limits"]["attempt"] == 1

    db = Session()
    try:
        refreshed = db.get(AuditModel, audit_id)
        assert refreshed is not None
        assert isinstance((refreshed.coverage_json or {}).get("engineering"), dict)
        e02_findings = db.query(FindingModel).filter(FindingModel.audit_id == audit_id, FindingModel.engine == "E02").all()
        assert len(e02_findings) >= 1
        assert db.query(EvidenceModel).filter(EvidenceModel.audit_id == audit_id).count() >= 1
        assert db.query(ScannerRunModel).filter(ScannerRunModel.audit_id == audit_id, ScannerRunModel.scanner == "engineering_e02").count() == 1
        assert db.query(AtlasNode).filter(AtlasNode.project_id == proj_id, AtlasNode.node_type == "build_config").count() == 1
        assert db.query(AtlasEdge).filter(AtlasEdge.project_id == proj_id, AtlasEdge.label == "observed").count() >= 2

        # Case 19: Workspace findings API separates E02 vs E06 via `engine` and `engine_counts`
        db.add(
            FindingModel(
                id=str(uuid.uuid4()),
                audit_id=audit_id,
                fingerprint="sast-fp-1",
                scanner_name="semgrep",
                scanner_version="1.102.0",
                engine="E06",
                tool="semgrep",
                rule_id="python.lang.security.audit.eval",
                title="Avoid eval()",
                description="Unsafe eval",
                category="sast",
                severity="HIGH",
                confidence="HIGH",
                file_path="app.py",
                start_line=1,
                end_line=1,
            )
        )
        db.commit()

        def _override_db():
            s = Session()
            try:
                yield s
            finally:
                s.close()

        fastapi_app.dependency_overrides[get_db] = _override_db
        try:
            client = TestClient(fastapi_app)
            resp = client.get(
                f"/api/v1/platform/workspace/findings?organization_id={org_id}&project_id={proj_id}&audit_id={audit_id}",
                headers={"Cookie": f"{session_cookie_name(settings)}={sess.raw_credential}"},
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["engine_counts"].get("E02", 0) >= 1
            assert body["engine_counts"].get("E06", 0) == 1
            assert any(item["engine"] == "E02" for item in body["items"])
            assert any(item["engine"] == "E06" for item in body["items"])
        finally:
            fastapi_app.dependency_overrides.clear()
    finally:
        db.close()

    # Case 15: Controlled engineering exception does NOT raise NameError and preserves audit completion
    audit_exc_id = str(uuid.uuid4())
    db = Session()
    db.add(
        AuditModel(
            id=audit_exc_id,
            session_id="sess-exc",
            organization_id=org_id,
            project_id=proj_id,
            repository_id=repo_id,
            status="QUEUED",
            current_stage="QUEUED",
            commit_sha="exc999",
            scopes=["SAST"],
        )
    )
    db.commit()
    db.close()

    with patch("app.engineering.orchestrator.run_engineering_pipeline", side_effect=RuntimeError("synthetic_eng_boom")), \
         patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_sandbox_exec):
        aw.execute_scan_pipeline(audit_exc_id, worktree_dir=None, worker_id="wp04a-worker-2")

    db = Session()
    try:
        a_exc = db.get(AuditModel, audit_exc_id)
        assert a_exc is not None
        assert a_exc.status in ("COMPLETED", "PARTIAL")
        eng_cov = (a_exc.coverage_json or {}).get("engineering") or {}
        assert eng_cov.get("status") == "ERROR"
        assert "synthetic_eng_boom" in str(eng_cov.get("error") or "")
        assert db.query(ScannerRunModel).filter(ScannerRunModel.audit_id == audit_exc_id, ScannerRunModel.scanner == "engineering_pipeline", ScannerRunModel.status == "FAILED").count() == 1
    finally:
        db.close()

    # Case 14: Stale lease fence rejects engineering persistence inside audit_worker
    audit_stale_id = str(uuid.uuid4())
    db = Session()
    db.add(
        AuditModel(
            id=audit_stale_id,
            session_id="sess-stale",
            organization_id=org_id,
            project_id=proj_id,
            repository_id=repo_id,
            status="QUEUED",
            current_stage="QUEUED",
            commit_sha="stale777",
            scopes=["SAST"],
        )
    )
    db.commit()
    db.close()

    real_fence = aw._assert_valid_lease_fence
    fence_calls = {"n": 0}

    def _stale_on_engineering(db_s, aid, lm, sj, le):
        fence_calls["n"] += 1
        # First call is after scanners; second call is right before WP-04 persistence
        if fence_calls["n"] >= 2:
            raise aw._StaleLeaseFencedError("Simulated stale lease before WP-04 persistence")
        return real_fence(db_s, aid, lm, sj, le)

    with patch.object(aw, "_assert_valid_lease_fence", side_effect=_stale_on_engineering), \
         patch("app.sandbox.docker.DockerSandbox.is_available", return_value=True), \
         patch("app.sandbox.docker.DockerSandbox.execute", side_effect=_sandbox_exec):
        aw.execute_scan_pipeline(audit_stale_id, worktree_dir=None, worker_id="wp04a-worker-stale")

    db = Session()
    try:
        assert db.query(FindingModel).filter(FindingModel.audit_id == audit_stale_id, FindingModel.engine == "E02").count() == 0
        a_st = db.get(AuditModel, audit_stale_id)
        assert a_st is not None and (a_st.coverage_json or {}).get("engineering") is None
    finally:
        db.close()
