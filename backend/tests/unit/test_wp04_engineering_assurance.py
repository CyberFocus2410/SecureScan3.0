"""WP-04 Engineering Assurance Benchmark Fixtures, Security & Lifecycle Regression Tests (Tasks 17-19)."""
from __future__ import annotations

import hashlib
import json
import sys
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import app.models  # noqa: F401
from app.auth.session_deps import session_cookie_name
from app.auth.session_service import issue_authenticated_session
from app.core.config import settings as app_settings
from app.core.db import Base, get_db
from app.engineering.contracts import EngineeringOutcome
from app.engineering.discovery import LANGUAGE_SUPPORT_MATRIX, discover_repository_stack
from app.engineering.e02_runner import run_e02_code_quality
from app.engineering.orchestrator import (
    persist_engineering_evidence_and_atlas,
    run_e03_build_stage,
    run_e04_runtime_stage,
    run_e05_functional_stage,
    run_engineering_pipeline,
)
from app.execution.app_isolation import (
    AppIsolationProfile,
    EngineeringOperation,
    admit_engineering_operation,
    engineering_capabilities,
    inspect_dependency_cache,
)
from app.main import app as fastapi_app
from app.models.atlas import AtlasEdge, AtlasNode
from app.models.models import AuditModel, EvidenceModel, FindingModel, RepositoryModel
from app.services.platform_foundation import (
    add_organization_membership,
    add_project_membership,
    create_organization,
    create_project,
    create_user,
)


def _sqlite_db(tmp_path: Path):
    url = "sqlite:///" + (tmp_path / "wp04.db").as_posix()
    engine = create_engine(url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def test_static_discovery_and_10_language_matrix(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nrequires-python = ">=3.11"\ndependencies = ["fastapi", "pytest"]\n',
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "web", "engines": {"node": ">=20"}, "dependencies": {"react": "^18"}, "devDependencies": {"vitest": "^2", "typescript": "^5"}, "scripts": {"build": "vite build"}}),
        encoding="utf-8",
    )
    (tmp_path / "tsconfig.json").write_text('{"compilerOptions": {"strict": true}}', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    (tmp_path / "main.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "test_app.py").write_text("def test_ok(): assert True\n", encoding="utf-8")

    disc = discover_repository_stack(tmp_path)
    assert disc.static_only is True
    assert "Python" in disc.observed.languages
    assert "TypeScript" in disc.observed.languages
    assert "package-lock.json" in disc.observed.lockfiles
    assert "test_app.py" in disc.observed.test_files
    assert "main.py" in disc.observed.candidate_entrypoints
    assert "FastAPI" in disc.inferred.frameworks
    assert "React" in disc.inferred.frameworks
    assert "pytest" in disc.inferred.test_frameworks
    assert "Vitest" in disc.inferred.test_frameworks

    assert len(LANGUAGE_SUPPORT_MATRIX) == 10
    langs = {r["language"] for r in LANGUAGE_SUPPORT_MATRIX}
    assert langs == {"Python", "JavaScript", "TypeScript", "Java", "Go", "Rust", "C/C++", "PHP", "Ruby", "C#"}


def test_app_isolation_profile_and_fail_closed_admission(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    profile = AppIsolationProfile(runtime_class="firecracker")
    assert profile.disposable is True
    assert profile.non_root_uid >= 1000
    assert profile.docker_socket_mounted is False
    assert profile.control_plane_credentials_mounted is False
    assert profile.source_mount_readonly is True
    assert profile.network_mode == "none"
    assert profile.host_subprocess_allowed is False

    # E03-E05 remain fail-closed when APP_EXECUTION_ENABLED is unset
    monkeypatch.delenv("APP_EXECUTION_ENABLED", raising=False)
    caps = engineering_capabilities()
    assert caps["app_build"]["status"] == "UNAVAILABLE"
    assert caps["app_runtime"]["status"] == "UNAVAILABLE"
    assert caps["app_functional_test"]["status"] == "UNAVAILABLE"
    assert caps["app_build"]["disposition"] == "IMPLEMENTED_RESTRICTED"

    # RBAC admission: viewer lacks ASSESSMENT_EXECUTE; unauthenticated denied
    engine, Session = _sqlite_db(tmp_path)
    db = Session()
    try:
        owner = create_user(db, email="o@wp04.test", display_name="Owner")
        viewer = create_user(db, email="v@wp04.test", display_name="Viewer")
        s_owner = issue_authenticated_session(db, user=owner, issuer="https://idp.test", subject="o", provider_name="oidc")
        s_viewer = issue_authenticated_session(db, user=viewer, issuer="https://idp.test", subject="v", provider_name="oidc")
        org = create_organization(db, name="WP04 Org", slug="wp04-org", created_by_user_id=owner.id)
        add_organization_membership(db, organization_id=org.id, user_id=owner.id, role_key="org_owner", status="ACTIVE")
        add_organization_membership(db, organization_id=org.id, user_id=viewer.id, role_key="viewer", status="ACTIVE")
        proj = create_project(db, organization_id=org.id, name="WP04 Proj", slug="wp04-proj", created_by_user_id=owner.id)
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=owner.id, role_key="org_owner", status="ACTIVE")
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=viewer.id, role_key="viewer", status="ACTIVE")
        db.commit()

        from app.authorization.interfaces import AuthenticatedPrincipal
        p_owner = AuthenticatedPrincipal(user_id=owner.id, subject="o", issuer="https://idp.test")
        p_viewer = AuthenticatedPrincipal(user_id=viewer.id, subject="v", issuer="https://idp.test")

        # Unauthenticated denied
        d0 = admit_engineering_operation(db, principal=None, organization_id=org.id, project_id=proj.id, operation=EngineeringOperation.CODE_QUALITY)
        assert d0.admitted is False
        # Even with EXECUTION_ENABLED=True, viewer is denied on APP_BUILD (lacks ASSESSMENT_EXECUTE)
        from app.core.config import settings
        monkeypatch.setattr(settings, "EXECUTION_ENABLED", True)
        d1 = admit_engineering_operation(db, principal=p_viewer, organization_id=org.id, project_id=proj.id, operation=EngineeringOperation.APP_BUILD)
        assert d1.admitted is False and "AUTHORIZATION_DENIED" in d1.reason
        # Owner admitted on DISCOVERY, but fail-closed ISOLATION_UNAVAILABLE on APP_BUILD (no microVM)
        d2 = admit_engineering_operation(db, principal=p_owner, organization_id=org.id, project_id=proj.id, operation=EngineeringOperation.DISCOVERY)
        assert d2.admitted is True
        d3 = admit_engineering_operation(db, principal=p_owner, organization_id=org.id, project_id=proj.id, operation=EngineeringOperation.APP_BUILD)
        assert d3.admitted is False and "ISOLATION_UNAVAILABLE" in d3.reason
    finally:
        db.close()
        engine.dispose()


def test_dependency_cache_integrity_and_unavailable_policy(tmp_path: Path) -> None:
    # Missing cache
    st_missing = inspect_dependency_cache("pypi", cache_root=tmp_path / "nonexistent")
    assert st_missing.available is False
    assert "DEPENDENCY_CACHE_UNAVAILABLE" in st_missing.reason

    # Valid cache snapshot
    eco = tmp_path / "cache" / "pypi"
    eco.mkdir(parents=True)
    wheel = eco / "requests-2.31.0.whl"
    wheel.write_bytes(b"synthetic-wheel-bytes")
    sha = hashlib.sha256(b"synthetic-wheel-bytes").hexdigest()
    (eco / "manifest.json").write_text(json.dumps({"files": {"requests-2.31.0.whl": sha}}), encoding="utf-8")

    st_ok = inspect_dependency_cache("pypi", cache_root=tmp_path / "cache")
    assert st_ok.available is True
    assert st_ok.manifest_verified is True
    assert st_ok.read_only_mount == "/dep-cache/pypi:ro"

    # Tampered artifact -> rejected
    wheel.write_bytes(b"tampered-bytes")
    st_bad = inspect_dependency_cache("pypi", cache_root=tmp_path / "cache")
    assert st_bad.available is False
    assert "SHA-256 mismatch" in st_bad.reason


def test_python_and_ts_benchmark_fixtures_and_e02_e05_outcomes(tmp_path: Path) -> None:
    # 1. Valid clean Python fixture
    clean_py = tmp_path / "clean_py"
    clean_py.mkdir()
    (clean_py / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    r_clean = run_e02_code_quality(clean_py, assessment_id="a-clean", use_docker=False)
    assert r_clean.outcome == EngineeringOutcome.COMPLETED_CLEAN
    assert r_clean.security_pass_implied is False

    # 2. Python syntax error + high complexity + unreachable code + duplicate body
    bad_py = tmp_path / "bad_py"
    bad_py.mkdir()
    (bad_py / "syntax_bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    branches = "\n".join(f"    if x == {i}:\n        return {i}" for i in range(12))
    (bad_py / "quality_bad.py").write_text(
        f"def complex_fn(x):\n{branches}\n    return -1\n    dead_var = 42\n\n"
        "def dup_a(v):\n    a = v + 1\n    b = a * 2\n    c = b - 3\n    return c\n\n"
        "def dup_b(v):\n    a = v + 1\n    b = a * 2\n    c = b - 3\n    return c\n",
        encoding="utf-8",
    )
    r_bad = run_e02_code_quality(bad_py, assessment_id="a-bad", use_docker=False)
    assert r_bad.outcome == EngineeringOutcome.COMPLETED_WITH_FINDINGS
    rules = {d.rule_id for d in r_bad.diagnostics}
    assert "e02.python.syntax_error" in rules
    assert "e02.python.high_complexity" in rules
    assert "e02.python.unreachable_code" in rules
    assert "e02.python.duplicate_function" in rules
    assert all(d.is_security_vulnerability is False for d in r_bad.diagnostics)

    # 3. Malformed pyproject.toml -> E03 BUILD_FAILED blocks E04 and E05
    bad_build = tmp_path / "bad_build"
    bad_build.mkdir()
    (bad_build / "pyproject.toml").write_text("[project\nbroken_toml = ", encoding="utf-8")
    (bad_build / "main.py").write_text("print(1)\n", encoding="utf-8")
    (bad_build / "test_one.py").write_text("def test_x(): assert True\n", encoding="utf-8")
    summary_fail = run_engineering_pipeline(bad_build, assessment_id="a-bfail", use_docker_e02=False)
    by_eng = {s.engine_id: s for s in summary_fail.stages}
    assert by_eng["E03"].outcome == EngineeringOutcome.BUILD_FAILED
    assert by_eng["E03"].customer_defect_vs_infra == "customer_defect"
    assert by_eng["E04"].outcome == EngineeringOutcome.BLOCKED
    assert by_eng["E05"].outcome == EngineeringOutcome.BLOCKED

    # 4. Controlled fixture executors: BUILD_SUCCEEDED -> RUNTIME_STARTED / RUNTIME_FAILED -> TESTS_PASSED / TESTS_FAILED / NO_TESTS / MALFORMED XML
    ok_repo = tmp_path / "ok_repo"
    ok_repo.mkdir()
    (ok_repo / "main.py").write_text("def run(): return True\n", encoding="utf-8")
    (ok_repo / "test_main.py").write_text("def test_run(): assert True\n", encoding="utf-8")
    disc = discover_repository_stack(ok_repo)

    e03_ok = run_e03_build_stage(ok_repo, disc, assessment_id="a-ok", isolated_executor=lambda cmd, r: {"exit_code": 0, "stdout": "Built ok", "stderr": ""})
    assert e03_ok.outcome == EngineeringOutcome.BUILD_SUCCEEDED

    e03_timeout = run_e03_build_stage(ok_repo, disc, assessment_id="a-to", isolated_executor=lambda cmd, r: {"timed_out": True})
    assert e03_timeout.outcome == EngineeringOutcome.TIMEOUT

    e03_cancel = run_e03_build_stage(ok_repo, disc, assessment_id="a-can", isolated_executor=lambda cmd, r: {"cancelled": True})
    assert e03_cancel.outcome == EngineeringOutcome.CANCELLED

    e04_ok = run_e04_runtime_stage(ok_repo, disc, e03_ok, assessment_id="a-ok", isolated_executor=lambda ep, r: {"started": True, "health_ok": True, "peak_memory_mb": 42.5})
    assert e04_ok.outcome == EngineeringOutcome.RUNTIME_STARTED

    e04_crash = run_e04_runtime_stage(ok_repo, disc, e03_ok, assessment_id="a-cr", isolated_executor=lambda ep, r: {"started": False, "exit_code": 1, "logs": "RuntimeError: AWS=AKIAIOSFODNN7EXAMPLE"})
    assert e04_crash.outcome == EngineeringOutcome.RUNTIME_FAILED
    assert "AKIAIOSFODNN7EXAMPLE" not in e04_crash.diagnostics[0].redacted_snippet

    junit_pass = '<testsuite tests="3" failures="0" errors="0" skipped="0"></testsuite>'
    e05_pass = run_e05_functional_stage(ok_repo, disc, e03_ok, assessment_id="a-ok", isolated_executor=lambda fw, r: {"junit_xml": junit_pass, "coverage_percent": 92.5})
    assert e05_pass.outcome == EngineeringOutcome.TESTS_PASSED
    assert e05_pass.test_summary and e05_pass.test_summary.passed == 3

    junit_fail = '<testsuite tests="3" failures="1" errors="0" skipped="0"></testsuite>'
    e05_fail = run_e05_functional_stage(ok_repo, disc, e03_ok, assessment_id="a-fl", isolated_executor=lambda fw, r: {"junit_xml": junit_fail, "failure_summary": "AssertionError: 1 != 2"})
    assert e05_fail.outcome == EngineeringOutcome.TESTS_FAILED

    e05_malformed = run_e05_functional_stage(ok_repo, disc, e03_ok, assessment_id="a-mal", isolated_executor=lambda fw, r: {"junit_xml": "<not-valid-xml"})
    assert e05_malformed.outcome == EngineeringOutcome.ERROR

    # Zero tests discovered -> NO_TESTS_DISCOVERED (never TESTS_PASSED)
    no_tests_repo = tmp_path / "no_tests"
    no_tests_repo.mkdir()
    (no_tests_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    e05_none = run_e05_functional_stage(no_tests_repo, discover_repository_stack(no_tests_repo), e03_ok, assessment_id="a-nt")
    assert e05_none.outcome == EngineeringOutcome.NO_TESTS_DISCOVERED

    # Unsupported language (Rust) -> UNSUPPORTED_LANGUAGE
    rust_repo = tmp_path / "rust_repo"
    rust_repo.mkdir()
    (rust_repo / "Cargo.toml").write_text('[package]\nname="r"\n', encoding="utf-8")
    (rust_repo / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    assert run_e02_code_quality(rust_repo, assessment_id="a-rs", use_docker=False).outcome == EngineeringOutcome.UNSUPPORTED_LANGUAGE

    # TypeScript strict:false config diagnostic
    ts_repo = tmp_path / "ts_repo"
    ts_repo.mkdir()
    (ts_repo / "tsconfig.json").write_text('{"compilerOptions": {"strict": false}}', encoding="utf-8")
    (ts_repo / "index.ts").write_text("export const x: number = 1;\n", encoding="utf-8")
    r_ts = run_e02_code_quality(ts_repo, assessment_id="a-ts", use_docker=False)
    assert any(d.rule_id == "e02.ts.strict_disabled" for d in r_ts.diagnostics)


def test_lease_fencing_evidence_atlas_persistence_and_workspace_engineering_api(tmp_path: Path) -> None:
    engine, Session = _sqlite_db(tmp_path)

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = _override_db
    try:
        db = Session()
        u_a = create_user(db, email="a@wp04api.test", display_name="A")
        u_b = create_user(db, email="b@wp04api.test", display_name="B")
        s_a = issue_authenticated_session(db, user=u_a, issuer="https://idp.test", subject="a", provider_name="oidc")
        s_b = issue_authenticated_session(db, user=u_b, issuer="https://idp.test", subject="b", provider_name="oidc")
        org = create_organization(db, name="Eng Org", slug="eng-org", created_by_user_id=u_a.id)
        add_organization_membership(db, organization_id=org.id, user_id=u_a.id, role_key="org_owner", status="ACTIVE")
        proj = create_project(db, organization_id=org.id, name="Eng Proj", slug="eng-proj", created_by_user_id=u_a.id)
        add_project_membership(db, organization_id=org.id, project_id=proj.id, user_id=u_a.id, role_key="org_owner", status="ACTIVE")

        repo_dir = tmp_path / "sample_repo"
        repo_dir.mkdir()
        (repo_dir / "pyproject.toml").write_text('[project]\nname="s"\n', encoding="utf-8")
        (repo_dir / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
        (repo_dir / "test_s.py").write_text("def test_1(): assert True\n", encoding="utf-8")

        repo = RepositoryModel(id=str(uuid.uuid4()), organization_id=org.id, project_id=proj.id, canonical_url="https://github.com/a/s", github_owner="a", github_repo="s", default_branch="main")
        db.add(repo)
        db.flush()
        audit = AuditModel(id=str(uuid.uuid4()), session_id="s-eng", organization_id=org.id, project_id=proj.id, repository_id=repo.id, status="COMPLETED")
        db.add(audit)
        db.flush()

        summary = run_engineering_pipeline(repo_dir, assessment_id=audit.id, organization_id=org.id, project_id=proj.id, source_revision="rev42", use_docker_e02=False)

        # Stale lease MUST be rejected without persisting rows
        with pytest.raises(PermissionError, match="LEASE_FENCING_VIOLATION"):
            persist_engineering_evidence_and_atlas(db, assessment_id=audit.id, organization_id=org.id, project_id=proj.id, summary=summary, lease_valid=False)
        assert db.query(FindingModel).count() == 0

        # Valid lease persists FindingModel + EvidenceModel + Atlas observed nodes/edges
        count = persist_engineering_evidence_and_atlas(db, assessment_id=audit.id, organization_id=org.id, project_id=proj.id, summary=summary, lease_valid=True)
        assert count >= 1
        assert db.query(EvidenceModel).filter(EvidenceModel.audit_id == audit.id).count() == count
        assert db.query(AtlasNode).filter(AtlasNode.project_id == proj.id, AtlasNode.node_type == "build_config").count() == 1
        assert db.query(AtlasEdge).filter(AtlasEdge.project_id == proj.id, AtlasEdge.label == "observed").count() >= 2

        audit.coverage_json = {"engineering": summary.model_dump()}
        db.commit()
        org_id, proj_id = org.id, proj.id
        db.close()

        ck = session_cookie_name(app_settings)
        client = TestClient(fastapi_app)
        ep = f"/api/v1/platform/workspace/engineering?organization_id={org_id}&project_id={proj_id}"
        assert client.get(ep).status_code == 401
        assert client.get(ep, headers={"Cookie": f"{ck}={s_b.raw_credential}"}).status_code == 404

        r_ok = client.get(ep, headers={"Cookie": f"{ck}={s_a.raw_credential}"})
        assert r_ok.status_code == 200, r_ok.text
        body = r_ok.json()
        assert body["security_pass_implied"] is False
        assert len(body["language_support_matrix"]) == 10
        assert body["latest_engineering"]["source_revision"] == "rev42"
    finally:
        fastapi_app.dependency_overrides.clear()
        engine.dispose()
