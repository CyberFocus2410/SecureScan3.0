"""Unit tests for Engineering Assurance engines E01-E05 (WO-07)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from app.core.security import assert_no_raw_secret
from app.evidence.schemas import CanonicalFinding, EvidenceState
from app.execution.engine_registry import EngineNotActiveError, EngineRegistry
from app.sandbox.base import SandboxEngine
from app.sandbox.docker import DockerSandbox
from app.scanners.engineering import (
    ENGINEERING_ADAPTER_CLASSES,
    BuildDiagnosticsAdapter,
    EslintAdapter,
    MypyAdapter,
    PlaywrightFunctionalAdapter,
    PytestFunctionalAdapter,
    RadonAdapter,
    RuffAdapter,
    RuntimeLogAdapter,
    TypeScriptCompilerAdapter,
    VitestFunctionalAdapter,
    get_engineering_adapter,
    load_tools_lock,
)

pytestmark = pytest.mark.engineering_engines

ALL_TOOL_NAMES = tuple(ENGINEERING_ADAPTER_CLASSES.keys())

CTX = {
    "organization_id": "org-wo07",
    "project_id": "proj-wo07",
    "scan_id": "scan-wo07",
    "asset_id": "repo-wo07",
    "repo_revision": "deadbeef1234",
}

SYNTHETIC_SECRETS = (
    "AKIAIOSFODNN7EXAMPLEKEY1",
    "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig1234567890",
    "Sup3rSecretDbPass99",
)


class FakeSandbox(SandboxEngine):
    """In-memory sandbox stub capturing command invocation without host execution."""

    def __init__(
        self,
        *,
        available: bool = True,
        exit_code: int = 0,
        stdout: str = "",
        stderr: str = "",
        raise_exc: Exception | None = None,
    ) -> None:
        self._available = available
        self._exit_code = exit_code
        self._stdout = stdout
        self._stderr = stderr
        self._raise_exc = raise_exc
        self.commands_run: list[list[str]] = []
        self.timeouts_used: list[int | None] = []

    @property
    def name(self) -> str:
        return "docker"

    def is_available(self) -> bool:
        return self._available

    def execute(self, cmd, worktree_dir, timeout_seconds=None, limits_override=None):
        self.commands_run.append(list(cmd))
        self.timeouts_used.append(timeout_seconds)
        if self._raise_exc is not None:
            raise self._raise_exc
        return self._exit_code, self._stdout, self._stderr, 12


def _make_applicable_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def hello() -> str:\n    return 'hi'\n", encoding="utf-8")
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_app.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("fastapi==0.124.4\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text("[project]\nname='demo'\nversion='0.1.0'\n", encoding="utf-8")
    (repo / "index.ts").write_text("export const x: number = 1;\n", encoding="utf-8")
    (repo / "index.test.ts").write_text("import { expect, test } from 'vitest';\n", encoding="utf-8")
    (repo / "tsconfig.json").write_text('{"compilerOptions":{"strict":true}}', encoding="utf-8")
    (repo / "package.json").write_text('{"name":"demo","dependencies":{"react":"^18.3.1"}}', encoding="utf-8")
    (repo / "package-lock.json").write_text(
        '{"lockfileVersion":3,"packages":{"node_modules/react":{"version":"18.3.1"}}}',
        encoding="utf-8",
    )
    (repo / "playwright.config.ts").write_text("export default {};\n", encoding="utf-8")
    (repo / "app.log").write_text("INFO startup complete\n", encoding="utf-8")
    return repo


def test_tools_lock_pins_all_e01_to_e05_tools_and_verifies_builtin_hashes() -> None:
    lock = load_tools_lock()
    tools = lock["tools"]
    expected_keys = {
        "ruff": "E01",
        "mypy": "E01",
        "eslint": "E01",
        "typescript": "E01",
        "radon": "E02",
        "build-dependency-diagnostics": "E03",
        "runtime-log-analyzer": "E04",
        "pytest": "E05",
        "vitest": "E05",
        "playwright": "E05",
    }
    for key, engine_id in expected_keys.items():
        assert key in tools, f"Missing {key} in tools.lock"
        entry = tools[key]
        assert entry["engine_id"] == engine_id
        assert entry["version"]
        assert isinstance(entry.get("capabilities"), list) and len(entry["capabilities"]) >= 1
        assert isinstance(entry.get("timeout_seconds"), int) and entry["timeout_seconds"] > 0

    eng_dir = Path(__file__).resolve().parents[2] / "app" / "scanners" / "engineering"
    e03_sha = hashlib.sha256((eng_dir / "e03_build.py").read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    e04_sha = hashlib.sha256((eng_dir / "e04_runtime.py").read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert tools["build-dependency-diagnostics"]["sha256"] == e03_sha
    assert tools["runtime-log-analyzer"]["sha256"] == e04_sha


@pytest.mark.parametrize("tool_name", ALL_TOOL_NAMES)
def test_adapter_contract_declaration_and_lock_consistency(tool_name: str) -> None:
    adapter = get_engineering_adapter(tool_name)
    contract = adapter.contract()
    assert contract.engine_id in {"E01", "E02", "E03", "E04", "E05"}
    assert contract.tool_name == tool_name
    assert contract.version
    assert len(contract.declared_inputs) >= 1
    assert len(contract.capabilities) >= 1
    assert contract.timeout_seconds > 0
    assert contract.isolation_required is True
    assert contract.failure_semantics.on_crash == EvidenceState.ERROR
    assert contract.failure_semantics.on_timeout == EvidenceState.ERROR
    assert contract.failure_semantics.on_malformed_output == EvidenceState.ERROR
    assert contract.failure_semantics.on_tool_unavailable == EvidenceState.NOT_VERIFIED
    assert contract.failure_semantics.never_pass_on_error_or_missing is True


def _active_registry(engine_id: str) -> EngineRegistry:
    from app.execution.engine_registry import EngineState

    reg = EngineRegistry()
    reg.set_state(engine_id, EngineState.ACTIVE)
    return reg


@pytest.mark.parametrize("tool_name", ALL_TOOL_NAMES)
def test_crash_maps_strictly_to_error(tmp_path: Path, tool_name: str) -> None:
    repo = _make_applicable_repo(tmp_path)
    adapter = get_engineering_adapter(tool_name)
    reg = _active_registry(adapter.engine_id)

    # 1. Direct crash exit code in normalize
    res_exit = adapter.normalize("fatal internal crash", exit_code=137, status="FAILED", **CTX)
    assert res_exit.evidence_state == EvidenceState.ERROR
    assert res_exit.assessed_checks == 0

    # 2. Sandbox raising RuntimeError during execution
    sb = FakeSandbox(raise_exc=RuntimeError("container segfault"))
    exec_res = adapter.run_in_sandbox(repo, sandbox=sb, registry=reg)
    assert exec_res.status == "FAILED"
    norm = adapter.normalize(exec_res, **CTX)
    assert norm.evidence_state == EvidenceState.ERROR
    assert norm.assessed_checks == 0


@pytest.mark.parametrize("tool_name", ALL_TOOL_NAMES)
def test_timeout_maps_strictly_to_error(tmp_path: Path, tool_name: str) -> None:
    repo = _make_applicable_repo(tmp_path)
    adapter = get_engineering_adapter(tool_name)
    reg = _active_registry(adapter.engine_id)

    # 1. Sandbox TimeoutError
    sb_exc = FakeSandbox(raise_exc=TimeoutError("deadline exceeded"))
    exec_res = adapter.run_in_sandbox(repo, sandbox=sb_exc, registry=reg)
    assert exec_res.status == "TIMEOUT"
    norm_exc = adapter.normalize(exec_res, **CTX)
    assert norm_exc.evidence_state == EvidenceState.ERROR

    # 2. DockerSandbox timeout exit code (-1 + timed out stderr)
    sb_timeout = FakeSandbox(exit_code=-1, stderr="Docker execution timed out after 120 seconds")
    exec_res2 = adapter.run_in_sandbox(repo, sandbox=sb_timeout, registry=reg)
    assert exec_res2.status == "TIMEOUT"
    norm_to = adapter.normalize(exec_res2, **CTX)
    assert norm_to.evidence_state == EvidenceState.ERROR


@pytest.mark.parametrize(
    ("tool_name", "malformed_payload"),
    [
        ("ruff", "{not-valid-json"),
        ("mypy", '{"file": "a.py"}\n{corrupt_json_line'),
        ("eslint", '[{"filePath": "a.js"}]'),
        ("tsc", "Debug Failure. False expression: unexpected node"),
        ("radon", '{"app.py": [{"name": "fn"}]}'),
        ("build_diagnostics", "{corrupted: manifest"),
        ("runtime_log_analyzer", '{"level": "INFO"}\n{corrupted jsonl'),
        ("pytest", "<testsuite><broken-xml"),
        ("vitest", '{"numTotalTests": 1}'),
        ("playwright", '{"suites": "not-a-list"}'),
    ],
)
def test_malformed_output_maps_strictly_to_error(tool_name: str, malformed_payload: str) -> None:
    adapter = get_engineering_adapter(tool_name)
    res_bad = adapter.normalize(malformed_payload, **CTX)
    assert res_bad.evidence_state == EvidenceState.ERROR
    assert res_bad.assessed_checks == 0
    assert res_bad.errors

    res_none = adapter.normalize(None, **CTX)
    assert res_none.evidence_state == EvidenceState.ERROR


@pytest.mark.parametrize("tool_name", ALL_TOOL_NAMES)
def test_tool_unavailable_maps_to_not_verified_never_pass(tmp_path: Path, tool_name: str) -> None:
    repo = _make_applicable_repo(tmp_path)
    adapter = get_engineering_adapter(tool_name)
    reg = _active_registry(adapter.engine_id)

    sb_unavail = FakeSandbox(available=False)
    exec_res = adapter.run_in_sandbox(repo, sandbox=sb_unavail, registry=reg)
    assert exec_res.status == "UNAVAILABLE"
    norm = adapter.normalize(exec_res, **CTX)
    assert norm.evidence_state == EvidenceState.NOT_VERIFIED
    assert norm.assessed_checks == 0

    norm_flag = adapter.normalize("[]", engine_available=False, **CTX)
    assert norm_flag.evidence_state == EvidenceState.NOT_VERIFIED


@pytest.mark.parametrize("tool_name", ALL_TOOL_NAMES)
def test_not_applicable_maps_to_not_applicable(tmp_path: Path, tool_name: str) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    adapter = get_engineering_adapter(tool_name)
    reg = _active_registry(adapter.engine_id)
    exec_res = adapter.run_in_sandbox(empty_dir, sandbox=FakeSandbox(), registry=reg)
    assert exec_res.status == "NOT_APPLICABLE"
    norm = adapter.normalize(exec_res, **CTX)
    assert norm.evidence_state == EvidenceState.NOT_APPLICABLE


@pytest.mark.parametrize("tool_name", ALL_TOOL_NAMES)
def test_wo03_registry_denies_non_active_engineering_engines(tmp_path: Path, tool_name: str) -> None:
    repo = _make_applicable_repo(tmp_path)
    adapter = get_engineering_adapter(tool_name)
    reg = EngineRegistry()
    with pytest.raises(EngineNotActiveError):
        adapter.run_in_sandbox(repo, sandbox=FakeSandbox(), registry=reg)
    # Default-deny when registry is omitted
    with pytest.raises(EngineNotActiveError):
        adapter.run_in_sandbox(repo, sandbox=FakeSandbox())


def test_secret_redaction_at_parser_boundary_for_all_tools() -> None:
    secret_blob = (
        "token=AKIAIOSFODNN7EXAMPLEKEY1 "
        "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 "
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig1234567890 "
        "postgresql://admin:Sup3rSecretDbPass99@db.internal:5432/prod"
    )
    payloads = {
        "ruff": json.dumps([{"code": "S105", "message": secret_blob, "filename": "a.py", "location": {"row": 2, "column": 1}}]),
        "mypy": json.dumps([{"file": "a.py", "line": 3, "severity": "error", "code": "misc", "message": secret_blob}]),
        "eslint": json.dumps([{"filePath": "a.js", "messages": [{"ruleId": "no-secrets", "severity": 2, "line": 4, "message": secret_blob}]}]),
        "tsc": f"a.ts(5,1): error TS2322: {secret_blob}",
        "radon": json.dumps({"a.py": [{"type": "function", "name": f"fn_{secret_blob[:30]}", "rank": "D", "complexity": 25, "lineno": 1, "endline": 20}]}),
        "build_diagnostics": f"ERROR: Could not resolve {secret_blob}",
        "runtime_log_analyzer": f"Traceback (most recent call last):\n  File \"app.py\", line 10, in run\nRuntimeError: {secret_blob}",
        "pytest": json.dumps({"tests": [{"nodeid": "tests/test_a.py::test_x", "outcome": "failed", "lineno": 7, "call": {"longrepr": f"AssertionError: {secret_blob}"}}]}),
        "vitest": json.dumps({"testResults": [{"name": "a.test.ts", "assertionResults": [{"title": "x", "status": "failed", "failureMessages": [secret_blob], "location": {"line": 8}}]}]}),
        "playwright": json.dumps({"suites": [{"file": "e2e.spec.ts", "specs": [{"title": "login", "line": 9, "tests": [{"results": [{"status": "failed", "errors": [{"message": secret_blob}]}]}]}]}]}),
    }

    for tool_name, raw in payloads.items():
        adapter = get_engineering_adapter(tool_name)
        res = adapter.normalize(raw, **CTX)
        assert res.evidence_state in (EvidenceState.FAIL, EvidenceState.POTENTIAL_GAP), tool_name
        assert res.findings, f"Expected finding for {tool_name}"
        dumped = res.model_dump(mode="json")
        for secret in SYNTHETIC_SECRETS:
            assert_no_raw_secret(dumped, secret)
        # Validate every finding against WO-04 CanonicalFinding schema
        for f in res.findings:
            CanonicalFinding.model_validate(f.model_dump())


def test_e01_to_e05_adapter_specific_outcomes() -> None:
    # E01 Ruff clean vs finding
    ruff = RuffAdapter()
    assert ruff.normalize("[]", **CTX).evidence_state == EvidenceState.PASS
    ruff_fail = ruff.normalize(
        json.dumps([{"code": "F401", "message": "os imported but unused", "filename": "app.py", "location": {"row": 1, "column": 1}}]),
        **CTX,
    )
    assert ruff_fail.evidence_state == EvidenceState.FAIL
    assert ruff_fail.findings[0].engine_id == "E01"

    # E01 mypy clean vs error
    mypy = MypyAdapter()
    assert mypy.normalize("", exit_code=0, **CTX).evidence_state == EvidenceState.PASS
    mypy_fail = mypy.normalize('app.py:12: error: Incompatible types [assignment]', exit_code=1, **CTX)
    assert mypy_fail.evidence_state == EvidenceState.FAIL

    # E01 ESLint & tsc
    eslint = EslintAdapter()
    assert eslint.normalize("[]", **CTX).evidence_state == EvidenceState.PASS
    tsc = TypeScriptCompilerAdapter()
    assert tsc.normalize("", exit_code=0, **CTX).evidence_state == EvidenceState.PASS
    tsc_err = tsc.normalize("error TS5058: The specified path does not exist", exit_code=2, **CTX)
    assert tsc_err.evidence_state == EvidenceState.ERROR

    # E02 Radon ranks A (Pass), C (Potential Gap), D (Fail)
    radon = RadonAdapter()
    radon_res = radon.normalize(
        json.dumps(
            {
                "ok.py": [{"type": "function", "name": "simple", "rank": "A", "complexity": 2, "lineno": 1, "endline": 4}],
                "warn.py": [{"type": "function", "name": "mid", "rank": "C", "complexity": 15, "lineno": 1, "endline": 30}],
                "bad.py": [{"type": "function", "name": "complex_fn", "rank": "E", "complexity": 35, "lineno": 1, "endline": 80}],
            }
        ),
        **CTX,
    )
    assert radon_res.evidence_state == EvidenceState.FAIL
    assert len(radon_res.observations) == 3
    assert len(radon_res.findings) == 2

    # E04 clean log -> Pass, empty -> Not Verified
    rt = RuntimeLogAdapter()
    assert rt.normalize("INFO 2026-12-07 server started\nINFO healthcheck ok\n", **CTX).evidence_state == EvidenceState.PASS
    assert rt.normalize("", status="NOT_VERIFIED", **CTX).evidence_state == EvidenceState.NOT_VERIFIED

    # E05 pytest exit code 5 (0 tests collected) -> NOT_VERIFIED, never Pass
    pt = PytestFunctionalAdapter()
    assert pt.normalize("", exit_code=5, **CTX).evidence_state == EvidenceState.NOT_VERIFIED
    # JUnit XML clean pass
    junit_ok = '<testsuite tests="1" failures="0"><testcase classname="tests.test_ok" name="test_add" time="0.01"/></testsuite>'
    assert pt.normalize(junit_ok, **CTX).evidence_state == EvidenceState.PASS
    # Vitest & Playwright zero tests -> NOT_VERIFIED
    vt = VitestFunctionalAdapter()
    assert vt.normalize(json.dumps({"numTotalTests": 0, "testResults": []}), **CTX).evidence_state == EvidenceState.NOT_VERIFIED
    pw = PlaywrightFunctionalAdapter()
    assert pw.normalize(json.dumps({"suites": []}), **CTX).evidence_state == EvidenceState.NOT_VERIFIED


def test_docker_sandbox_command_hardening_for_e01_to_e05(tmp_path: Path) -> None:
    repo = _make_applicable_repo(tmp_path)
    docker = DockerSandbox()
    for tool_name in ALL_TOOL_NAMES:
        adapter = get_engineering_adapter(tool_name)
        cmd = adapter.build_command(repo)
        docker_cmd = docker.build_container_cmd(cmd, repo)
        assert "--read-only" in docker_cmd
        assert "--network=none" in docker_cmd
        assert "--cap-drop=ALL" in docker_cmd
        assert "--security-opt=no-new-privileges:true" in docker_cmd
        assert "--user=1000:1000" in docker_cmd
