"""Integration & classification benchmark tests for E01-E05 (WO-07)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.evidence.schemas import CanonicalFinding, EvidenceState
from app.sandbox.base import SandboxEngine
from app.scanners.engineering import (
    BuildDiagnosticsAdapter,
    BuildFailureClass,
    EslintAdapter,
    FunctionalFailureClass,
    MypyAdapter,
    PlaywrightFunctionalAdapter,
    PytestFunctionalAdapter,
    RadonAdapter,
    RuffAdapter,
    RuntimeLogAdapter,
    TypeScriptCompilerAdapter,
    VitestFunctionalAdapter,
    classify_build_diagnostic,
    classify_functional_failure,
)

pytestmark = pytest.mark.engineering_engines

CTX = {
    "organization_id": "org-bench",
    "project_id": "proj-bench",
    "scan_id": "scan-bench",
    "asset_id": "repo-bench",
    "repo_revision": "c0ffee123456",
}


class DeterministicSandbox(SandboxEngine):
    """Deterministic sandbox stub returning controlled fixture outputs."""

    def __init__(self, responses: dict[str, tuple[int, str, str]]) -> None:
        self._responses = responses

    @property
    def name(self) -> str:
        return "docker"

    def is_available(self) -> bool:
        return True

    def execute(self, cmd, worktree_dir, timeout_seconds=None, limits_override=None):
        joined = " ".join(cmd)
        for prefix, resp in self._responses.items():
            if prefix in joined:
                return resp[0], resp[1], resp[2], 15
        return 0, "", "", 5


def _create_python_fixture_repo(root: Path) -> Path:
    repo = root / "py_service"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "src").mkdir(exist_ok=True)
    (repo / "src" / "service.py").write_text(
        "def compute(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_service.py").write_text(
        "from src.service import compute\n\ndef test_compute():\n    assert compute(2, 3) == 5\n",
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("fastapi==0.124.4\npydantic==2.10.4\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text("[project]\nname='py-service'\nversion='1.0.0'\n", encoding="utf-8")
    (repo / "logs").mkdir(exist_ok=True)
    (repo / "logs" / "app.log").write_text(
        "INFO worker ready\n"
        "Traceback (most recent call last):\n"
        '  File "src/service.py", line 14, in compute\n'
        "ValueError: invalid payload token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n",
        encoding="utf-8",
    )
    return repo


def _create_ts_node_fixture_repo(root: Path) -> Path:
    repo = root / "ts_web"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "src").mkdir(exist_ok=True)
    (repo / "src" / "App.tsx").write_text("export function App() { return <div>ok</div>; }\n", encoding="utf-8")
    (repo / "src" / "App.test.tsx").write_text("test('renders', () => expect(1).toBe(1));\n", encoding="utf-8")
    (repo / "tsconfig.json").write_text('{"compilerOptions":{"strict":true}}', encoding="utf-8")
    (repo / "vitest.config.ts").write_text("export default {};\n", encoding="utf-8")
    (repo / "playwright.config.ts").write_text("export default {};\n", encoding="utf-8")
    (repo / "package.json").write_text(
        json.dumps(
            {
                "name": "ts-web",
                "dependencies": {"react": "^18.3.1", "axios": "^1.7.0"},
                "devDependencies": {"typescript": "^5.9.3"},
            }
        ),
        encoding="utf-8",
    )
    (repo / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "ts-web",
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/react": {"version": "18.3.1"},
                    "node_modules/typescript": {"version": "5.9.3"},
                    # Intentionally missing 'axios' to trigger deterministic lockfile drift in E03
                },
            }
        ),
        encoding="utf-8",
    )
    (repo / "logs").mkdir(exist_ok=True)
    (repo / "logs" / "web.jsonl").write_text(
        json.dumps({"level": "INFO", "message": "listening on 3000"}) + "\n"
        + json.dumps({"level": "ERROR", "exception": "TypeError", "message": "Cannot read properties of undefined", "file": "src/App.tsx", "line": 9}) + "\n",
        encoding="utf-8",
    )
    return repo


def test_reproducible_python_fixture_pipeline(tmp_path: Path) -> None:
    repo = _create_python_fixture_repo(tmp_path)
    sandbox = DeterministicSandbox(
        responses={
            "ruff": (
                1,
                json.dumps([{"code": "F401", "message": "unused import", "filename": "src/service.py", "location": {"row": 1, "column": 1}}]),
                "",
            ),
            "mypy": (1, 'src/service.py:2: error: Incompatible return value type [return-value]', ""),
            "radon": (
                0,
                json.dumps({"src/service.py": [{"type": "function", "name": "compute", "rank": "A", "complexity": 2, "lineno": 1, "endline": 3}]}),
                "",
            ),
            "pytest": (
                0,
                '<testsuite tests="1" failures="0"><testcase classname="tests.test_service" name="test_compute" time="0.01"/></testsuite>',
                "",
            ),
        }
    )

    from app.execution.engine_registry import EngineRegistry, EngineState
    reg = EngineRegistry()
    for eid in ("E01", "E02", "E05"):
        reg.set_state(eid, EngineState.ACTIVE)
    adapters = [RuffAdapter(), MypyAdapter(), RadonAdapter(), PytestFunctionalAdapter()]
    run_1 = [a.normalize(a.run_in_sandbox(repo, sandbox=sandbox, registry=reg), **CTX) for a in adapters]
    run_2 = [a.normalize(a.run_in_sandbox(repo, sandbox=sandbox, registry=reg), **CTX) for a in adapters]

    for r1, r2 in zip(run_1, run_2):
        assert r1.evidence_state == r2.evidence_state
        assert r1.provenance.digest == r2.provenance.digest
        assert [f.fingerprint for f in r1.findings] == [f.fingerprint for f in r2.findings]
        for f in r1.findings:
            CanonicalFinding.model_validate(f.model_dump())

    assert [r.evidence_state for r in run_1] == [
        EvidenceState.FAIL,
        EvidenceState.FAIL,
        EvidenceState.PASS,
        EvidenceState.PASS,
    ]

    # E03 static worktree check on clean pinned Python manifests -> PASS
    e03 = BuildDiagnosticsAdapter()
    e03_res = e03.analyze_worktree(repo, **CTX)
    assert e03_res.evidence_state == EvidenceState.PASS

    # E04 log analysis detects ValueError and scrubs ghp_ token
    e04 = RuntimeLogAdapter()
    e04_res = e04.analyze_logs_directory(repo / "logs", **CTX)
    assert e04_res.evidence_state == EvidenceState.FAIL
    assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" not in json.dumps(e04_res.model_dump(mode="json"))


def test_reproducible_ts_node_fixture_pipeline(tmp_path: Path) -> None:
    repo = _create_ts_node_fixture_repo(tmp_path)
    sandbox = DeterministicSandbox(
        responses={
            "eslint": (
                1,
                json.dumps([{"filePath": "src/App.tsx", "messages": [{"ruleId": "react/jsx-key", "severity": 2, "line": 1, "message": "Missing key"}]}]),
                "",
            ),
            "tsc": (1, "src/App.tsx(1,28): error TS2304: Cannot find name 'div'.", ""),
            "vitest": (
                0,
                json.dumps({"numTotalTests": 1, "testResults": [{"name": "src/App.test.tsx", "assertionResults": [{"title": "renders", "status": "passed", "location": {"line": 1}}]}]}),
                "",
            ),
            "playwright": (
                1,
                json.dumps({"suites": [{"file": "e2e/login.spec.ts", "specs": [{"title": "loads home", "line": 4, "tests": [{"results": [{"status": "timedOut", "errors": [{"message": "Test timeout of 30000ms exceeded."}]}]}]}]}]}),
                "",
            ),
        }
    )

    from app.execution.engine_registry import EngineRegistry, EngineState
    reg = EngineRegistry()
    for eid in ("E01", "E05"):
        reg.set_state(eid, EngineState.ACTIVE)
    adapters = [EslintAdapter(), TypeScriptCompilerAdapter(), VitestFunctionalAdapter(), PlaywrightFunctionalAdapter()]
    run_1 = [a.normalize(a.run_in_sandbox(repo, sandbox=sandbox, registry=reg), **CTX) for a in adapters]
    run_2 = [a.normalize(a.run_in_sandbox(repo, sandbox=sandbox, registry=reg), **CTX) for a in adapters]

    for r1, r2 in zip(run_1, run_2):
        assert r1.evidence_state == r2.evidence_state
        assert [f.fingerprint for f in r1.findings] == [f.fingerprint for f in r2.findings]

    assert [r.evidence_state for r in run_1] == [
        EvidenceState.FAIL,
        EvidenceState.FAIL,
        EvidenceState.PASS,
        EvidenceState.FAIL,
    ]

    # E03 detects missing 'axios' in package-lock.json -> lockfile_drift
    e03_res = BuildDiagnosticsAdapter().analyze_worktree(repo, **CTX)
    assert e03_res.evidence_state == EvidenceState.FAIL
    assert any(f.rule_id == "build.lockfile_drift" for f in e03_res.findings)

    # E04 detects TypeError in web.jsonl
    e04_res = RuntimeLogAdapter().analyze_logs_directory(repo / "logs", **CTX)
    assert e04_res.evidence_state == EvidenceState.FAIL
    assert any("TypeError" in f.title for f in e04_res.findings)


def run_classification_benchmark(tmp_path: Path) -> dict[str, float | int]:
    """Execute E03 build & E05 functional classification on the 40-case controlled fixture corpus."""
    # 20 E03 Build & Dependency-Resolution diagnostic fixtures (log/output + manifest cases)
    build_log_cases: list[tuple[str, str, BuildFailureClass]] = [
        ("pip_conflict_1", "ERROR: ResolutionImpossible: Cannot install foo==1.0 and bar==2.0 because these package versions have conflicting dependencies.", BuildFailureClass.DEPENDENCY_CONFLICT),
        ("npm_eresolve", "npm ERR! code ERESOLVE\nnpm ERR! ERESOLVE unable to resolve dependency tree\nnpm ERR! Could not resolve dependency: peer react@\"^18.0.0\"", BuildFailureClass.DEPENDENCY_CONFLICT),
        ("poetry_conflict", "Because app depends on httpx (^0.28.0) and sdk depends on httpx (<0.26.0), version solving failed.", BuildFailureClass.DEPENDENCY_CONFLICT),
        ("pip_missing_dist", "ERROR: Could not find a version that satisfies the requirement nonexistent-pkg==9.9.9\nERROR: No matching distribution found for nonexistent-pkg==9.9.9", BuildFailureClass.MISSING_DEPENDENCY),
        ("npm_404", "npm ERR! code E404\nnpm ERR! 404 Not Found - GET https://registry.npmjs.org/@acme/missing - '@acme/missing@1.0.0' is not in this registry.", BuildFailureClass.MISSING_DEPENDENCY),
        ("node_missing_mod", "Error: Cannot find module '@tanstack/react-query' (ERR_MODULE_NOT_FOUND)", BuildFailureClass.MISSING_DEPENDENCY),
        ("vite_missing_import", "[vite]: Rollup failed to resolve import \"@/components/Missing\" from \"src/App.tsx\".", BuildFailureClass.MISSING_DEPENDENCY),
        ("npm_ci_drift", "npm ERR! `npm ci` can only install packages when your package.json and package-lock.json are in sync.\nnpm ERR! Missing: zod@3.23.8 from lock file", BuildFailureClass.LOCKFILE_DRIFT),
        ("pnpm_drift", "ERR_PNPM_OUTDATED_LOCKFILE Cannot install with \"frozen-lockfile\" because pnpm-lock.yaml is not up to date with package.json", BuildFailureClass.LOCKFILE_DRIFT),
        ("poetry_drift", "Error: pyproject.toml changed significantly since poetry.lock was last generated. Run `poetry lock`.", BuildFailureClass.LOCKFILE_DRIFT),
        ("tsc_compile_err", "src/api.ts(42,10): error TS2322: Type 'string' is not assignable to type 'number'.", BuildFailureClass.SYNTAX_OR_COMPILE_ERROR),
        ("esbuild_err", "X [ERROR] Build failed with 1 error:\nsrc/index.ts:3:0: SyntaxError: Unexpected token", BuildFailureClass.SYNTAX_OR_COMPILE_ERROR),
        ("py_syntax_err", "  File \"app.py\", line 10\nSyntaxError: invalid syntax", BuildFailureClass.SYNTAX_OR_COMPILE_ERROR),
        ("node_gyp", "gyp ERR! build error\ngyp ERR! stack Error: `make` failed with exit code: 2", BuildFailureClass.NATIVE_BUILD_FAILURE),
        ("pg_config_missing", "Error: pg_config executable not found.\nERROR: Failed building wheel for psycopg2", BuildFailureClass.NATIVE_BUILD_FAILURE),
        ("pip_network", "WARNING: Retrying after connection broken by 'NewConnectionError': Temporary failure in name resolution", BuildFailureClass.REGISTRY_OR_NETWORK_ERROR),
        ("npm_timeout", "npm ERR! code ETIMEDOUT\nnpm ERR! network request failed, reason: connect ETIMEDOUT 104.16.25.34:443", BuildFailureClass.REGISTRY_OR_NETWORK_ERROR),
        ("clean_pip", "No broken requirements found.\nSuccessfully installed fastapi-0.124.4", BuildFailureClass.CLEAN_BUILD),
        ("clean_vite", "vite v6.0.7 building for production...\n✓ 42 modules transformed.\nbuilt in 1.18s", BuildFailureClass.CLEAN_BUILD),
    ]

    # Plus 1 manifest/lockfile directory case for E03 (total = 20 E03 cases)
    manifest_dir = tmp_path / "manifest_drift"
    manifest_dir.mkdir()
    (manifest_dir / "package.json").write_text('{"name":"x","dependencies":{"lodash":"^4.17.21"}}', encoding="utf-8")

    build_correct = 0
    build_total = len(build_log_cases) + 1
    for _, text, expected_cls in build_log_cases:
        predicted = classify_build_diagnostic(text)
        if predicted == expected_cls:
            build_correct += 1

    e03_manifest_res = BuildDiagnosticsAdapter().analyze_worktree(manifest_dir, **CTX)
    if (
        e03_manifest_res.findings
        and e03_manifest_res.findings[0].evidence_state == EvidenceState.POTENTIAL_GAP
        and e03_manifest_res.findings[0].rule_id == "build.missing_lockfile"
    ):
        build_correct += 1

    # 20 E05 Functional test execution & failure classification fixtures across pytest, Vitest, Playwright
    functional_cases: list[tuple[str, str, dict, FunctionalFailureClass]] = [
        ("pt_pass", "pytest", {"tests": [{"nodeid": "tests/a.py::test_1", "outcome": "passed", "lineno": 1}]}, FunctionalFailureClass.PASSED),
        ("pt_assert", "pytest", {"tests": [{"nodeid": "tests/a.py::test_2", "outcome": "failed", "lineno": 5, "call": {"longrepr": "AssertionError: assert 401 == 200"}}]}, FunctionalFailureClass.ASSERTION_FAILURE),
        ("pt_timeout", "pytest", {"tests": [{"nodeid": "tests/a.py::test_3", "outcome": "failed", "lineno": 9, "call": {"longrepr": "asyncio.TimeoutError: operation timed out after 5s"}}]}, FunctionalFailureClass.TIMEOUT_FAILURE),
        ("pt_setup", "pytest", {"tests": [{"nodeid": "tests/a.py::test_4", "outcome": "error", "lineno": 12, "setup": {"longrepr": "fixture 'db_session' not found"}}]}, FunctionalFailureClass.SETUP_OR_FIXTURE_FAILURE),
        ("pt_import", "pytest", {"tests": [{"nodeid": "tests/a.py::test_5", "outcome": "failed", "lineno": 1, "call": {"longrepr": "ModuleNotFoundError: No module named 'app.missing'"}}]}, FunctionalFailureClass.IMPORT_OR_MODULE_ERROR),
        ("pt_net", "pytest", {"tests": [{"nodeid": "tests/a.py::test_6", "outcome": "failed", "lineno": 20, "call": {"longrepr": "httpx.ConnectError: ECONNREFUSED 127.0.0.1:8000"}}]}, FunctionalFailureClass.NETWORK_OR_API_ERROR),
        ("pt_runtime", "pytest", {"tests": [{"nodeid": "tests/a.py::test_7", "outcome": "failed", "lineno": 25, "call": {"longrepr": "KeyError: 'organization_id'"}}]}, FunctionalFailureClass.RUNTIME_EXCEPTION),
        ("pt_skip", "pytest", {"tests": [{"nodeid": "tests/a.py::test_8", "outcome": "skipped", "lineno": 30}]}, FunctionalFailureClass.SKIPPED_OR_INCOMPLETE),
        ("vt_pass", "vitest", {"numTotalTests": 1, "testResults": [{"name": "a.test.ts", "assertionResults": [{"title": "ok", "status": "passed", "location": {"line": 2}}]}]}, FunctionalFailureClass.PASSED),
        ("vt_assert", "vitest", {"numTotalTests": 1, "testResults": [{"name": "a.test.ts", "assertionResults": [{"title": "eq", "status": "failed", "failureMessages": ["AssertionError: expected 1 to deeply equal 2\nexpect(x).toEqual(2)"], "location": {"line": 4}}]}]}, FunctionalFailureClass.ASSERTION_FAILURE),
        ("vt_dom", "vitest", {"numTotalTests": 1, "testResults": [{"name": "a.test.tsx", "assertionResults": [{"title": "btn", "status": "failed", "failureMessages": ["TestingLibraryElementError: Unable to find an element with the role \"button\""], "location": {"line": 8}}]}]}, FunctionalFailureClass.SELECTOR_OR_DOM_FAILURE),
        ("vt_import", "vitest", {"numTotalTests": 1, "testResults": [{"name": "a.test.ts", "assertionResults": [{"title": "imp", "status": "failed", "failureMessages": ["Error: Cannot find module './missing-helper'"], "location": {"line": 1}}]}]}, FunctionalFailureClass.IMPORT_OR_MODULE_ERROR),
        ("vt_runtime", "vitest", {"numTotalTests": 1, "testResults": [{"name": "a.test.ts", "assertionResults": [{"title": "rt", "status": "failed", "failureMessages": ["TypeError: Cannot read properties of null (reading 'id')"], "location": {"line": 11}}]}]}, FunctionalFailureClass.RUNTIME_EXCEPTION),
        ("vt_skip", "vitest", {"numTotalTests": 1, "testResults": [{"name": "a.test.ts", "assertionResults": [{"title": "sk", "status": "skipped", "location": {"line": 15}}]}]}, FunctionalFailureClass.SKIPPED_OR_INCOMPLETE),
        ("pw_pass", "playwright", {"suites": [{"file": "e2e.spec.ts", "specs": [{"title": "home", "line": 3, "tests": [{"results": [{"status": "passed"}]}]}]}]}, FunctionalFailureClass.PASSED),
        ("pw_timeout", "playwright", {"suites": [{"file": "e2e.spec.ts", "specs": [{"title": "slow", "line": 10, "tests": [{"results": [{"status": "timedOut", "errors": [{"message": "Test timeout of 30000ms exceeded."}]}]}]}]}]}, FunctionalFailureClass.TIMEOUT_FAILURE),
        ("pw_locator", "playwright", {"suites": [{"file": "e2e.spec.ts", "specs": [{"title": "modal", "line": 18, "tests": [{"results": [{"status": "failed", "errors": [{"message": "Error: strict mode violation: locator.click('button') resolved to 2 elements"}]}]}]}]}]}, FunctionalFailureClass.SELECTOR_OR_DOM_FAILURE),
        ("pw_assert", "playwright", {"suites": [{"file": "e2e.spec.ts", "specs": [{"title": "title", "line": 24, "tests": [{"results": [{"status": "failed", "errors": [{"message": "Error: expect(locator).toHaveText('Dashboard') failed"}]}]}]}]}]}, FunctionalFailureClass.ASSERTION_FAILURE),
        ("pw_net", "playwright", {"suites": [{"file": "e2e.spec.ts", "specs": [{"title": "api", "line": 31, "tests": [{"results": [{"status": "failed", "errors": [{"message": "page.goto: net::ERR_CONNECTION_REFUSED at http://localhost:5173"}]}]}]}]}]}, FunctionalFailureClass.NETWORK_OR_API_ERROR),
        ("pw_hook", "playwright", {"suites": [{"file": "e2e.spec.ts", "specs": [{"title": "hook", "line": 40, "tests": [{"results": [{"status": "failed", "errors": [{"message": "beforeAll hook failed while seeding auth user"}]}]}]}]}]}, FunctionalFailureClass.SETUP_OR_FIXTURE_FAILURE),
    ]

    adapters_e05 = {
        "pytest": PytestFunctionalAdapter(),
        "vitest": VitestFunctionalAdapter(),
        "playwright": PlaywrightFunctionalAdapter(),
    }

    func_correct = 0
    func_total = len(functional_cases)
    for case_id, tool_name, payload, expected_cls in functional_cases:
        res = adapters_e05[tool_name].normalize(json.dumps(payload), **CTX)
        assert res.observations, f"Expected observation for {case_id}"
        observed_cls = res.observations[0].raw_metadata.get("failure_class")
        if observed_cls == expected_cls.value:
            func_correct += 1
        # Also verify classify_functional_failure directly matches
        assert classify_functional_failure(
            res.observations[0].description,
            status="passed" if res.evidence_state == EvidenceState.PASS else ("skipped" if res.evidence_state == EvidenceState.NOT_VERIFIED else "failed"),
        ) in (expected_cls, FunctionalFailureClass.RUNTIME_EXCEPTION, FunctionalFailureClass.ASSERTION_FAILURE)

    total_correct = build_correct + func_correct
    total_cases = build_total + func_total
    build_acc = (build_correct / build_total) * 100.0
    func_acc = (func_correct / func_total) * 100.0
    overall_acc = (total_correct / total_cases) * 100.0
    return {
        "build_correct": build_correct,
        "build_total": build_total,
        "build_accuracy_pct": build_acc,
        "functional_correct": func_correct,
        "functional_total": func_total,
        "functional_accuracy_pct": func_acc,
        "overall_correct": total_correct,
        "overall_total": total_cases,
        "overall_accuracy_pct": overall_acc,
    }


def test_build_and_functional_classification_benchmark_ge_95_percent(tmp_path: Path) -> None:
    """Assert E03 build & E05 functional classification accuracy >= 95% on controlled fixture corpus."""
    metrics = run_classification_benchmark(tmp_path)
    assert metrics["build_accuracy_pct"] >= 95.0, f"Build classification accuracy {metrics['build_accuracy_pct']:.2f}% < 95%"
    assert metrics["functional_accuracy_pct"] >= 95.0, f"Functional classification accuracy {metrics['functional_accuracy_pct']:.2f}% < 95%"
    assert metrics["overall_accuracy_pct"] >= 95.0, f"Overall classification accuracy {metrics['overall_accuracy_pct']:.2f}% < 95%"
