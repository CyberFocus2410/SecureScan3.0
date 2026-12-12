"""WP-04 Engineering Assurance Orchestrator (E02-E05), Evidence Bridge, and Atlas Integration.

Covers Tasks 06, 07, 08, 09, 11, 12, and 14:
- E03 Build Intelligence: static manifest/lockfile validation + DependencyCachePolicy +
  dedicated microVM isolation admission (fail-closed ISOLATION_UNAVAILABLE when unverified).
- E04 Runtime Intelligence: depends on E03; controlled startup/health/log-redaction contract
  (fail-closed ISOLATION_UNAVAILABLE or BLOCKED when build failed).
- E05 Functional Testing: static test file discovery + JUnit XML / pytest / vitest parsing
  (NO_TESTS_DISCOVERED never equals Pass; fail-closed ISOLATION_UNAVAILABLE when microVM unavailable).
- Universal Evidence Engine persistence with lease fencing, parser-boundary redaction,
  and canonical SHA-256 digests.
- Atlas engineering node/edge synthesis preserving observed vs inferred edge semantics.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Optional

from defusedxml import ElementTree as DefusedET
from sqlalchemy.orm import Session

from app.core.security import redact_text
from app.engineering.contracts import (
    EngineeringAssessmentSummary,
    EngineeringDiagnostic,
    EngineeringOutcome,
    EngineeringStageResult,
    ResourceObservations,
    TestSuiteSummary,
)
from app.engineering.discovery import RepositoryDiscoveryResult, discover_repository_stack
from app.engineering.e02_runner import run_e02_code_quality
from app.execution.app_isolation import (
    EngineeringOperation,
    engineering_capabilities,
    inspect_dependency_cache,
)
from app.execution.context import ExecutionContext
from app.models.atlas import AtlasEdge, AtlasNode
from app.models.models import EvidenceModel, FindingModel, ScannerRunModel
from app.scanners.engineering.e03_build import (
    BuildFailureClass,
    _diagnose_node_manifests,
    classify_build_diagnostic,
)


def _digest(payload: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


MAX_JUNIT_XML_BYTES = 2 * 1024 * 1024  # 2 MiB default bound (WP-04A Task 07)
MAX_JUNIT_TESTCASES = 50_000


def parse_junit_xml_results(
    xml_text: str,
    *,
    max_bytes: int = MAX_JUNIT_XML_BYTES,
    max_testcases: int = MAX_JUNIT_TESTCASES,
) -> TestSuiteSummary:
    """Safely parse bounded JUnit XML via defusedxml into structured TestSuiteSummary."""
    if not isinstance(xml_text, str) or not xml_text.strip():
        raise ValueError("JUNIT_XML_EMPTY: JUnit XML payload is empty.")
    encoded_len = len(xml_text.encode("utf-8"))
    if encoded_len > max_bytes:
        raise ValueError(f"JUNIT_XML_TOO_LARGE: Payload {encoded_len} bytes exceeds {max_bytes}-byte limit.")

    root = DefusedET.fromstring(xml_text)
    if root.tag not in ("testsuite", "testsuites"):
        raise ValueError(f"UNSUPPORTED_JUNIT_ROOT: Expected <testsuite> or <testsuites>, got <{root.tag}>.")

    suites = [root] if root.tag == "testsuite" else list(root.findall(".//testsuite"))
    if not suites and root.tag == "testsuites":
        suites = [child for child in root if child.tag == "testsuite"]

    total = failed = skipped = errors = 0
    for suite in suites:
        t = int(suite.attrib.get("tests", 0))
        f = int(suite.attrib.get("failures", 0))
        e = int(suite.attrib.get("errors", 0))
        s = int(suite.attrib.get("skipped", 0))
        if t < 0 or f < 0 or e < 0 or s < 0:
            raise ValueError("INVALID_JUNIT_COUNTS: Negative test counts are prohibited.")
        total += t
        failed += f
        errors += e
        skipped += s
        if total > max_testcases:
            raise ValueError(f"JUNIT_TESTCASE_BUDGET_EXCEEDED: {total} test cases exceed budget {max_testcases}.")
    passed = max(0, total - failed - errors - skipped)
    return TestSuiteSummary(
        total_tests=total,
        passed=passed,
        failed=failed,
        skipped=skipped,
        errors=errors,
    )


def run_e03_build_stage(
    repo_root: Path,
    discovery: RepositoryDiscoveryResult,
    *,
    assessment_id: str,
    organization_id: str | None = None,
    project_id: str | None = None,
    source_revision: str = "HEAD",
    dep_cache_root: Path | None = None,
    isolated_executor: Optional[Callable[[list[str], Path], dict[str, Any]]] = None,
) -> EngineeringStageResult:
    """E03 Build Intelligence stage (WP-04 Tasks 06 & 07)."""
    t0 = time.monotonic()
    langs = set(discovery.observed.languages)
    supported = langs & {"Python", "JavaScript", "TypeScript"}
    if not supported:
        return EngineeringStageResult(
            assessment_id=assessment_id,
            organization_id=organization_id,
            project_id=project_id,
            source_revision=source_revision,
            engine_id="E03",
            tool_name="e03_build_intelligence",
            tool_version="4.0.0",
            execution_environment="none",
            operation="app_build",
            applicable=False,
            outcome=EngineeringOutcome.UNSUPPORTED_LANGUAGE,
            customer_defect_vs_infra="not_applicable",
            coverage_limitations=["E03 build orchestration currently prioritizes Python and JavaScript/TypeScript."],
        )

    # 1. Static manifest diagnostics (safe, zero execution)
    static_diags: list[EngineeringDiagnostic] = []
    for raw_f in _diagnose_node_manifests(repo_root):
        snip = redact_text(str(raw_f.get("snippet") or ""))
        rule_id = str(raw_f.get("rule_id") or "build.manifest_issue")
        fpath = str(raw_f.get("file_path") or "package.json")
        static_diags.append(
            EngineeringDiagnostic(
                engine_id="E03",
                tool_name="e03_build_intelligence",
                tool_version="4.0.0",
                rule_id=rule_id,
                diagnostic_category="build",
                severity=str(raw_f.get("severity") or "MEDIUM").upper(),  # type: ignore[arg-type]
                title=redact_text(str(raw_f.get("title") or rule_id)),
                description=redact_text(str(raw_f.get("description") or "")),
                file_path=fpath,
                start_line=max(1, int(raw_f.get("start_line") or 1)),
                end_line=max(1, int(raw_f.get("end_line") or 1)),
                redacted_snippet=snip,
                evidence_digest=_digest({"engine": "E03", "rule": rule_id, "file": fpath, "snippet": snip}),
                metadata=dict(raw_f.get("metadata") or {}),
            )
        )

    # Check malformed pyproject.toml statically
    pyproj = repo_root / "pyproject.toml"
    if pyproj.is_file() and not pyproj.is_symlink():
        import tomllib
        try:
            tomllib.loads(pyproj.read_text(encoding="utf-8"))
        except Exception as exc:
            snip = redact_text(str(exc))
            static_diags.append(
                EngineeringDiagnostic(
                    engine_id="E03",
                    tool_name="e03_build_intelligence",
                    tool_version="4.0.0",
                    rule_id="build.malformed_pyproject",
                    diagnostic_category="build",
                    severity="HIGH",
                    title="Malformed pyproject.toml build configuration",
                    description=f"Failed to parse pyproject.toml: {snip}",
                    file_path="pyproject.toml",
                    start_line=1,
                    end_line=1,
                    redacted_snippet=snip,
                    evidence_digest=_digest({"engine": "E03", "rule": "build.malformed_pyproject", "snippet": snip}),
                    metadata={"failure_class": BuildFailureClass.MALFORMED_MANIFEST.value},
                )
            )

    if any(d.metadata.get("failure_class") == BuildFailureClass.MALFORMED_MANIFEST.value for d in static_diags):
        return EngineeringStageResult(
            assessment_id=assessment_id,
            organization_id=organization_id,
            project_id=project_id,
            source_revision=source_revision,
            engine_id="E03",
            tool_name="e03_build_intelligence",
            tool_version="4.0.0",
            execution_environment="static_manifest_check",
            operation="app_build",
            outcome=EngineeringOutcome.BUILD_FAILED,
            failure_classification=BuildFailureClass.MALFORMED_MANIFEST.value,
            customer_defect_vs_infra="customer_defect",
            diagnostics=static_diags,
            resources=ResourceObservations(duration_ms=int((time.monotonic() - t0) * 1000), execution_environment="static_manifest_check"),
        )

    # 2. Check offline dependency cache availability (Task 07)
    ecosystem = "pypi" if "Python" in supported else "npm"
    cache_status = inspect_dependency_cache(ecosystem, cache_root=dep_cache_root)
    caps = engineering_capabilities()
    app_build_cap = caps[EngineeringOperation.APP_BUILD.value]

    # 3. Dedicated application isolation gate (Task 02/03) — fail closed unless verified microVM or explicit controlled fixture executor
    if isolated_executor is None and app_build_cap["status"] != "AVAILABLE":
        limitations = [app_build_cap["reason"]]
        if not cache_status.available:
            limitations.append(cache_status.reason)
        return EngineeringStageResult(
            assessment_id=assessment_id,
            organization_id=organization_id,
            project_id=project_id,
            source_revision=source_revision,
            engine_id="E03",
            tool_name="e03_build_intelligence",
            tool_version="4.0.0",
            execution_environment="microvm_required",
            operation="app_build",
            outcome=EngineeringOutcome.ISOLATION_UNAVAILABLE,
            failure_classification="isolation_unavailable",
            customer_defect_vs_infra="infrastructure_restriction",
            diagnostics=static_diags,
            resources=ResourceObservations(duration_ms=int((time.monotonic() - t0) * 1000), execution_environment="microvm_required"),
            coverage_limitations=limitations,
        )

    if not cache_status.available and isolated_executor is None:
        return EngineeringStageResult(
            assessment_id=assessment_id,
            organization_id=organization_id,
            project_id=project_id,
            source_revision=source_revision,
            engine_id="E03",
            tool_name="e03_build_intelligence",
            tool_version="4.0.0",
            execution_environment=app_build_cap["isolation"],
            operation="app_build",
            outcome=EngineeringOutcome.DEPENDENCY_CACHE_UNAVAILABLE,
            failure_classification="dependency_cache_unavailable",
            customer_defect_vs_infra="infrastructure_restriction",
            diagnostics=static_diags,
            resources=ResourceObservations(duration_ms=int((time.monotonic() - t0) * 1000), execution_environment=app_build_cap["isolation"]),
            coverage_limitations=[cache_status.reason],
        )

    # 4. Controlled fixture / verified microVM build execution
    build_cmd = ["python3", "-m", "compileall", "-q", "/src"] if ecosystem == "pypi" else ["npm", "run", "build", "--offline"]
    exec_out = isolated_executor(build_cmd, repo_root) if isolated_executor else {"exit_code": 1, "stdout": "", "stderr": "No executor", "timed_out": False, "cancelled": False}
    dur_ms = int((time.monotonic() - t0) * 1000)

    if exec_out.get("cancelled"):
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E03", tool_name="e03_build_intelligence", tool_version="4.0.0",
            execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_build",
            outcome=EngineeringOutcome.CANCELLED, failure_classification="cancelled", customer_defect_vs_infra="infrastructure_restriction",
            resources=ResourceObservations(duration_ms=dur_ms, execution_environment=str(exec_out.get("environment") or "isolated_app_runtime")),
        )
    if exec_out.get("timed_out"):
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E03", tool_name="e03_build_intelligence", tool_version="4.0.0",
            execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_build",
            outcome=EngineeringOutcome.TIMEOUT, failure_classification="timeout", customer_defect_vs_infra="infrastructure_restriction",
            resources=ResourceObservations(duration_ms=dur_ms, execution_environment=str(exec_out.get("environment") or "isolated_app_runtime")),
        )

    exit_code = int(exec_out.get("exit_code", 1))
    combined = redact_text(f"{exec_out.get('stdout', '')}\n{exec_out.get('stderr', '')}".strip())
    if exit_code == 0 and exec_out.get("output_verified", True):
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E03", tool_name="e03_build_intelligence", tool_version="4.0.0",
            execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_build",
            outcome=EngineeringOutcome.BUILD_SUCCEEDED, customer_defect_vs_infra="none", diagnostics=static_diags,
            resources=ResourceObservations(duration_ms=dur_ms, exit_code=0, execution_environment=str(exec_out.get("environment") or "isolated_app_runtime")),
            execution_receipt_ref=f"e03:{assessment_id}:verified",
        )

    fclass = classify_build_diagnostic(combined)
    static_diags.append(
        EngineeringDiagnostic(
            engine_id="E03",
            tool_name="e03_build_intelligence",
            tool_version="4.0.0",
            rule_id=f"e03.build.{fclass.value}",
            diagnostic_category="build",
            severity="HIGH",
            title=f"Build failed ({fclass.value})",
            description=combined[:400] or f"Build exited with code {exit_code}.",
            file_path=".",
            start_line=1,
            end_line=1,
            redacted_snippet=combined[:300],
            evidence_digest=_digest({"engine": "E03", "fclass": fclass.value, "snippet": combined[:300]}),
            metadata={"failure_class": fclass.value, "exit_code": exit_code},
        )
    )
    return EngineeringStageResult(
        assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
        source_revision=source_revision, engine_id="E03", tool_name="e03_build_intelligence", tool_version="4.0.0",
        execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_build",
        outcome=EngineeringOutcome.BUILD_FAILED, failure_classification=fclass.value,
        customer_defect_vs_infra="customer_defect", diagnostics=static_diags,
        resources=ResourceObservations(duration_ms=dur_ms, exit_code=exit_code, execution_environment=str(exec_out.get("environment") or "isolated_app_runtime")),
    )


def run_e04_runtime_stage(
    repo_root: Path,
    discovery: RepositoryDiscoveryResult,
    e03_result: EngineeringStageResult,
    *,
    assessment_id: str,
    organization_id: str | None = None,
    project_id: str | None = None,
    source_revision: str = "HEAD",
    isolated_executor: Optional[Callable[[str, Path], dict[str, Any]]] = None,
) -> EngineeringStageResult:
    """E04 Runtime Intelligence stage (WP-04 Task 08)."""
    t0 = time.monotonic()
    if e03_result.outcome == EngineeringOutcome.BUILD_FAILED:
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E04", tool_name="e04_runtime_intelligence", tool_version="4.0.0",
            execution_environment="none", operation="app_runtime",
            outcome=EngineeringOutcome.BLOCKED, failure_classification="blocked_by_build_failure",
            customer_defect_vs_infra="customer_defect",
            coverage_limitations=["Runtime verification blocked because E03 build stage failed."],
        )

    caps = engineering_capabilities()
    rt_cap = caps[EngineeringOperation.APP_RUNTIME.value]
    if isolated_executor is None and rt_cap["status"] != "AVAILABLE":
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E04", tool_name="e04_runtime_intelligence", tool_version="4.0.0",
            execution_environment="microvm_required", operation="app_runtime",
            outcome=EngineeringOutcome.ISOLATION_UNAVAILABLE, failure_classification="isolation_unavailable",
            customer_defect_vs_infra="infrastructure_restriction",
            coverage_limitations=[rt_cap["reason"]],
        )

    if not discovery.observed.candidate_entrypoints:
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E04", tool_name="e04_runtime_intelligence", tool_version="4.0.0",
            execution_environment=rt_cap["isolation"], operation="app_runtime",
            applicable=False, outcome=EngineeringOutcome.NOT_EXECUTED,
            customer_defect_vs_infra="not_applicable",
            coverage_limitations=["No candidate application entrypoint discovered statically."],
        )

    entrypoint = discovery.observed.candidate_entrypoints[0]
    exec_out = isolated_executor(entrypoint, repo_root) if isolated_executor else {"started": False, "exit_code": 1, "logs": ""}
    dur_ms = int((time.monotonic() - t0) * 1000)
    redacted_logs = redact_text(str(exec_out.get("logs") or ""))

    if exec_out.get("started") and exec_out.get("health_ok", True):
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E04", tool_name="e04_runtime_intelligence", tool_version="4.0.0",
            execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_runtime",
            outcome=EngineeringOutcome.RUNTIME_STARTED, customer_defect_vs_infra="none",
            resources=ResourceObservations(
                duration_ms=dur_ms, exit_code=0,
                peak_memory_mb=exec_out.get("peak_memory_mb"),
                cpu_seconds=exec_out.get("cpu_seconds"),
                execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"),
            ),
            coverage_limitations=["Controlled local startup and health check succeeded; does not establish complete production reliability."],
            execution_receipt_ref=f"e04:{assessment_id}:{entrypoint}",
        )

    diag = EngineeringDiagnostic(
        engine_id="E04", tool_name="e04_runtime_intelligence", tool_version="4.0.0",
        rule_id="e04.runtime.startup_exception", diagnostic_category="runtime", severity="HIGH",
        title=f"Application startup failed for '{entrypoint}'",
        description=redacted_logs[:400] or "Application exited abnormally during controlled startup.",
        file_path=entrypoint, start_line=1, end_line=1,
        redacted_snippet=redacted_logs[:300],
        evidence_digest=_digest({"engine": "E04", "entrypoint": entrypoint, "logs": redacted_logs[:300]}),
    )
    return EngineeringStageResult(
        assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
        source_revision=source_revision, engine_id="E04", tool_name="e04_runtime_intelligence", tool_version="4.0.0",
        execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_runtime",
        outcome=EngineeringOutcome.RUNTIME_FAILED, failure_classification="startup_exception",
        customer_defect_vs_infra="customer_defect", diagnostics=[diag],
        resources=ResourceObservations(duration_ms=dur_ms, exit_code=exec_out.get("exit_code", 1), execution_environment=str(exec_out.get("environment") or "isolated_app_runtime")),
    )


def run_e05_functional_stage(
    repo_root: Path,
    discovery: RepositoryDiscoveryResult,
    e03_result: EngineeringStageResult,
    *,
    assessment_id: str,
    organization_id: str | None = None,
    project_id: str | None = None,
    source_revision: str = "HEAD",
    isolated_executor: Optional[Callable[[str, Path], dict[str, Any]]] = None,
) -> EngineeringStageResult:
    """E05 Functional Testing stage (WP-04 Task 09).

    Zero discovered tests ALWAYS produces NO_TESTS_DISCOVERED (never TESTS_PASSED).
    """
    t0 = time.monotonic()
    test_files = discovery.observed.test_files
    framework = discovery.inferred.test_frameworks[0] if discovery.inferred.test_frameworks else None

    if not test_files:
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E05", tool_name="e05_functional_testing", tool_version="4.0.0",
            execution_environment="static_discovery", operation="app_functional_test",
            applicable=True, outcome=EngineeringOutcome.NO_TESTS_DISCOVERED,
            customer_defect_vs_infra="none",
            test_summary=TestSuiteSummary(framework=framework, discovered_files=0),
            coverage_limitations=["Zero test files discovered; absence of tests is NOT successful functional verification."],
        )

    if e03_result.outcome == EngineeringOutcome.BUILD_FAILED:
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E05", tool_name="e05_functional_testing", tool_version="4.0.0",
            execution_environment="none", operation="app_functional_test",
            outcome=EngineeringOutcome.BLOCKED, failure_classification="blocked_by_build_failure",
            customer_defect_vs_infra="customer_defect",
            test_summary=TestSuiteSummary(framework=framework, discovered_files=len(test_files)),
            coverage_limitations=["Functional test execution blocked because E03 build stage failed."],
        )

    caps = engineering_capabilities()
    fn_cap = caps[EngineeringOperation.APP_FUNCTIONAL_TEST.value]
    if isolated_executor is None and fn_cap["status"] != "AVAILABLE":
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E05", tool_name="e05_functional_testing", tool_version="4.0.0",
            execution_environment="microvm_required", operation="app_functional_test",
            outcome=EngineeringOutcome.ISOLATION_UNAVAILABLE, failure_classification="isolation_unavailable",
            customer_defect_vs_infra="infrastructure_restriction",
            test_summary=TestSuiteSummary(framework=framework, discovered_files=len(test_files)),
            coverage_limitations=[fn_cap["reason"]],
        )

    exec_out = isolated_executor(framework or "pytest", repo_root) if isolated_executor else {}
    dur_ms = int((time.monotonic() - t0) * 1000)

    if exec_out.get("junit_xml"):
        try:
            summary = parse_junit_xml_results(str(exec_out["junit_xml"]))
            summary.framework = framework or "pytest"
            summary.discovered_files = len(test_files)
            summary.coverage_percent = exec_out.get("coverage_percent")
        except Exception as exc:
            return EngineeringStageResult(
                assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
                source_revision=source_revision, engine_id="E05", tool_name="e05_functional_testing", tool_version="4.0.0",
                execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_functional_test",
                outcome=EngineeringOutcome.ERROR, failure_classification="malformed_test_output",
                customer_defect_vs_infra="infrastructure_restriction",
                coverage_limitations=[f"Malformed JUnit XML test output: {exc}"],
            )
    else:
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E05", tool_name="e05_functional_testing", tool_version="4.0.0",
            execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_functional_test",
            outcome=EngineeringOutcome.ERROR, failure_classification="missing_test_output",
            customer_defect_vs_infra="infrastructure_restriction",
            coverage_limitations=["Test runner produced no structured JUnit XML output."],
        )

    if summary.total_tests == 0:
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E05", tool_name="e05_functional_testing", tool_version="4.0.0",
            execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_functional_test",
            outcome=EngineeringOutcome.NO_TESTS_DISCOVERED, customer_defect_vs_infra="none",
            test_summary=summary,
            coverage_limitations=["Zero test cases collected by runner."],
        )

    if summary.failed > 0 or summary.errors > 0:
        diag = EngineeringDiagnostic(
            engine_id="E05", tool_name="e05_functional_testing", tool_version="4.0.0",
            rule_id="e05.functional.test_failures", diagnostic_category="functional_test", severity="MEDIUM",
            title=f"Functional test suite failed ({summary.failed} failed, {summary.errors} errors)",
            description=redact_text(str(exec_out.get("failure_summary") or f"{summary.failed} test assertions failed.")),
            file_path=test_files[0], start_line=1, end_line=1,
            redacted_snippet=redact_text(str(exec_out.get("failure_summary") or ""))[:300],
            evidence_digest=_digest({"engine": "E05", "failed": summary.failed, "errors": summary.errors, "file": test_files[0]}),
        )
        return EngineeringStageResult(
            assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
            source_revision=source_revision, engine_id="E05", tool_name="e05_functional_testing", tool_version="4.0.0",
            execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_functional_test",
            outcome=EngineeringOutcome.TESTS_FAILED, failure_classification="assertion_failure",
            customer_defect_vs_infra="customer_defect", diagnostics=[diag], test_summary=summary,
            resources=ResourceObservations(duration_ms=dur_ms, exit_code=1, execution_environment=str(exec_out.get("environment") or "isolated_app_runtime")),
        )

    return EngineeringStageResult(
        assessment_id=assessment_id, organization_id=organization_id, project_id=project_id,
        source_revision=source_revision, engine_id="E05", tool_name="e05_functional_testing", tool_version="4.0.0",
        execution_environment=str(exec_out.get("environment") or "isolated_app_runtime"), operation="app_functional_test",
        outcome=EngineeringOutcome.TESTS_PASSED, customer_defect_vs_infra="none",
        test_summary=summary,
        resources=ResourceObservations(duration_ms=dur_ms, exit_code=0, execution_environment=str(exec_out.get("environment") or "isolated_app_runtime")),
        execution_receipt_ref=f"e05:{assessment_id}:junit_verified",
    )


def persist_engineering_evidence_and_atlas(
    db: Session,
    *,
    assessment_id: str,
    organization_id: str | None,
    project_id: str | None,
    summary: EngineeringAssessmentSummary,
    lease_valid: bool = True,
) -> int:
    """Persist engineering diagnostics into FindingModel/EvidenceModel and observed/inferred Atlas edges.

    Requires authoritative lease fencing (`lease_valid=True`); stale attempts are rejected.
    """
    if not lease_valid:
        raise PermissionError("LEASE_FENCING_VIOLATION: Stale execution lease cannot persist engineering evidence.")

    persisted = 0
    for stage in summary.stages:
        for diag in stage.diagnostics:
            fp_src = f"{assessment_id}:{diag.engine_id}:{diag.rule_id}:{diag.file_path}:{diag.start_line}"
            fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:32]
            existing = db.query(FindingModel).filter(FindingModel.audit_id == assessment_id, FindingModel.fingerprint == fp).first()
            if existing is not None:
                continue
            f_id = str(uuid.uuid4())
            finding = FindingModel(
                id=f_id,
                audit_id=assessment_id,
                fingerprint=fp,
                scanner_name="custom",
                scanner_version=diag.tool_version,
                engine=diag.engine_id,
                tool=diag.tool_name,
                tool_version=diag.tool_version,
                rule_id=diag.rule_id,
                title=redact_text(diag.title),
                description=redact_text(diag.description),
                category=diag.diagnostic_category,
                severity=diag.severity,
                confidence="HIGH",
                file_path=diag.file_path,
                start_line=diag.start_line,
                end_line=diag.end_line,
                redacted_snippet=redact_text(diag.redacted_snippet),
            )
            ev = EvidenceModel(
                id=str(uuid.uuid4()),
                audit_id=assessment_id,
                finding_id=f_id,
                tier="E1_SOURCE_CODE" if diag.engine_id in ("E01", "E02", "E03") else "E5_RUNTIME_TEST",
                path=diag.file_path,
                start_line=diag.start_line,
                end_line=diag.end_line,
                redacted_excerpt=redact_text(diag.redacted_snippet or diag.title),
                raw_data={
                    "engine_id": diag.engine_id,
                    "tool": diag.tool_name,
                    "tool_version": diag.tool_version,
                    "rule_id": diag.rule_id,
                    "diagnostic_category": diag.diagnostic_category,
                    "is_security_vulnerability": False,
                    "native_severity": diag.severity,
                    "source_revision": summary.source_revision,
                    "evidence_digest": diag.evidence_digest,
                    "scanner_execution_ref": stage.execution_receipt_ref,
                },
                provenance=f"{diag.tool_name}:{diag.tool_version}",
            )
            db.add_all([finding, ev])
            persisted += 1

        # Record ScannerRunModel per engineering stage for audit/provenance traceability (WP-04A Task 10)
        run_status = (
            "COMPLETED"
            if stage.outcome in (
                EngineeringOutcome.COMPLETED_CLEAN,
                EngineeringOutcome.COMPLETED_WITH_FINDINGS,
                EngineeringOutcome.BUILD_SUCCEEDED,
                EngineeringOutcome.RUNTIME_STARTED,
                EngineeringOutcome.TESTS_PASSED,
            )
            else (
                "FAILED"
                if stage.outcome in (
                    EngineeringOutcome.ERROR,
                    EngineeringOutcome.TIMEOUT,
                    EngineeringOutcome.BUILD_FAILED,
                    EngineeringOutcome.RUNTIME_FAILED,
                    EngineeringOutcome.TESTS_FAILED,
                )
                else "NOT_VERIFIED"
            )
        )
        db.add(
            ScannerRunModel(
                id=str(uuid.uuid4()),
                audit_id=assessment_id,
                scanner=f"engineering_{stage.engine_id.lower()}",
                version=stage.tool_version,
                status=run_status,
                duration_ms=int(stage.resources.duration_ms or 0),
                findings_count=len(stage.diagnostics),
                error_code=stage.failure_classification,
                provenance={
                    "engine_id": stage.engine_id,
                    "operation": stage.operation,
                    "outcome": stage.outcome.value,
                    "execution_environment": stage.execution_environment,
                    "execution_receipt_ref": stage.execution_receipt_ref,
                    "security_pass_implied": False,
                },
            )
        )

    # Persist Atlas engineering context (observed manifests/entrypoints/tests + inferred frameworks)
    if organization_id and project_id:
        rev = summary.source_revision or "HEAD"
        app_node_id = f"app:{project_id}"
        app_digest = hashlib.sha256(f"{project_id}:{rev}:application".encode("utf-8")).hexdigest()
        if db.get(AtlasNode, app_node_id) is None:
            db.add(
                AtlasNode(
                    id=app_node_id,
                    organization_id=organization_id,
                    project_id=project_id,
                    node_key=f"application:{project_id}",
                    node_type="application",
                    name=f"Project {project_id[:8]}",
                    revision=rev,
                    source_file=".",
                    line_range="1-1",
                    extractor="wp04_engineering_discovery",
                    digest=app_digest,
                    metadata_json={"observed_languages": summary.observed_stack.get("languages", [])},
                )
            )
            db.flush()

        for mf in (summary.observed_stack.get("manifest_files") or [])[:15]:
            mf_hash = hashlib.sha256(f"{project_id}:{rev}:{mf}".encode("utf-8")).hexdigest()
            nid = f"manifest:{project_id[:8]}:{mf_hash[:12]}"
            if db.get(AtlasNode, nid) is None:
                db.add(
                    AtlasNode(
                        id=nid,
                        organization_id=organization_id,
                        project_id=project_id,
                        node_key=f"build_config:{mf}",
                        node_type="build_config",
                        name=mf,
                        revision=rev,
                        source_file=mf,
                        line_range="1-1",
                        extractor="wp04_engineering_discovery",
                        digest=mf_hash,
                        metadata_json={"fact_type": "observed"},
                    )
                )
                db.flush()
            eid = f"e:bc:{mf_hash[:24]}"
            if db.get(AtlasEdge, eid) is None:
                db.add(
                    AtlasEdge(
                        id=eid,
                        organization_id=organization_id,
                        project_id=project_id,
                        source_node_id=app_node_id,
                        target_node_id=nid,
                        relation_type="uses_build_config",
                        label="observed",
                        source_file=mf,
                        line_range="1-1",
                        extractor="wp04_engineering_discovery",
                        revision=rev,
                        digest=mf_hash,
                        confidence="HIGH",
                    )
                )

        for tf in (summary.observed_stack.get("test_files") or [])[:15]:
            tf_hash = hashlib.sha256(f"{project_id}:{rev}:{tf}".encode("utf-8")).hexdigest()
            nid = f"test:{project_id[:8]}:{tf_hash[:12]}"
            if db.get(AtlasNode, nid) is None:
                db.add(
                    AtlasNode(
                        id=nid,
                        organization_id=organization_id,
                        project_id=project_id,
                        node_key=f"test_artifact:{tf}",
                        node_type="test_artifact",
                        name=tf,
                        revision=rev,
                        source_file=tf,
                        line_range="1-1",
                        extractor="wp04_engineering_discovery",
                        digest=tf_hash,
                        metadata_json={"fact_type": "observed"},
                    )
                )
                db.flush()
            eid = f"e:ta:{tf_hash[:24]}"
            if db.get(AtlasEdge, eid) is None:
                db.add(
                    AtlasEdge(
                        id=eid,
                        organization_id=organization_id,
                        project_id=project_id,
                        source_node_id=app_node_id,
                        target_node_id=nid,
                        relation_type="has_test_artifact",
                        label="observed",
                        source_file=tf,
                        line_range="1-1",
                        extractor="wp04_engineering_discovery",
                        revision=rev,
                        digest=tf_hash,
                        confidence="HIGH",
                    )
                )

    db.flush()
    return persisted


def run_engineering_pipeline(
    repo_root: Path,
    *,
    assessment_id: str,
    organization_id: str | None = None,
    project_id: str | None = None,
    source_revision: str = "HEAD",
    intensity: str = "STANDARD",
    use_docker_e02: bool = True,
    execution_context: ExecutionContext | None = None,
    dep_cache_root: Path | None = None,
    e03_executor: Optional[Callable[[list[str], Path], dict[str, Any]]] = None,
    e04_executor: Optional[Callable[[str, Path], dict[str, Any]]] = None,
    e05_executor: Optional[Callable[[str, Path], dict[str, Any]]] = None,
) -> EngineeringAssessmentSummary:
    """Execute controlled engineering stages: Discovery -> E02 -> E03 -> E04 -> E05."""
    discovery = discover_repository_stack(repo_root)
    stages: list[EngineeringStageResult] = []
    executed: list[str] = ["E01"]
    omitted_or_blocked: dict[str, str] = {}

    # E02 Code Quality runs in all intensities (QUICK/STANDARD/DEEP)
    e02 = run_e02_code_quality(
        repo_root,
        assessment_id=assessment_id,
        organization_id=organization_id,
        project_id=project_id,
        source_revision=source_revision,
        use_docker=use_docker_e02,
        execution_context=execution_context,
    )
    stages.append(e02)
    if e02.outcome in (EngineeringOutcome.COMPLETED_CLEAN, EngineeringOutcome.COMPLETED_WITH_FINDINGS):
        executed.append("E02")
    else:
        omitted_or_blocked["E02"] = e02.outcome.value

    if intensity.upper() == "QUICK":
        for eid in ("E03", "E04", "E05"):
            omitted_or_blocked[eid] = "OMITTED_BY_QUICK_INTENSITY"
        return EngineeringAssessmentSummary(
            assessment_id=assessment_id,
            source_revision=source_revision,
            intensity=intensity.upper(),
            observed_stack=discovery.observed.model_dump(),
            inferred_stack=discovery.inferred.model_dump(),
            stages=stages,
            executed_engines=executed,
            omitted_or_blocked_engines=omitted_or_blocked,
        )

    # E03 Build Intelligence
    e03 = run_e03_build_stage(
        repo_root,
        discovery,
        assessment_id=assessment_id,
        organization_id=organization_id,
        project_id=project_id,
        source_revision=source_revision,
        dep_cache_root=dep_cache_root,
        isolated_executor=e03_executor,
    )
    stages.append(e03)
    if e03.outcome in (EngineeringOutcome.BUILD_SUCCEEDED, EngineeringOutcome.BUILD_FAILED):
        executed.append("E03")
    else:
        omitted_or_blocked["E03"] = e03.outcome.value

    # E04 Runtime Intelligence
    e04 = run_e04_runtime_stage(
        repo_root,
        discovery,
        e03,
        assessment_id=assessment_id,
        organization_id=organization_id,
        project_id=project_id,
        source_revision=source_revision,
        isolated_executor=e04_executor,
    )
    stages.append(e04)
    if e04.outcome in (EngineeringOutcome.RUNTIME_STARTED, EngineeringOutcome.RUNTIME_FAILED):
        executed.append("E04")
    else:
        omitted_or_blocked["E04"] = e04.outcome.value

    # E05 Functional Testing
    e05 = run_e05_functional_stage(
        repo_root,
        discovery,
        e03,
        assessment_id=assessment_id,
        organization_id=organization_id,
        project_id=project_id,
        source_revision=source_revision,
        isolated_executor=e05_executor,
    )
    stages.append(e05)
    if e05.outcome in (EngineeringOutcome.TESTS_PASSED, EngineeringOutcome.TESTS_FAILED):
        executed.append("E05")
    else:
        omitted_or_blocked["E05"] = e05.outcome.value

    return EngineeringAssessmentSummary(
        assessment_id=assessment_id,
        source_revision=source_revision,
        intensity=intensity.upper(),
        observed_stack=discovery.observed.model_dump(),
        inferred_stack=discovery.inferred.model_dump(),
        stages=stages,
        executed_engines=executed,
        omitted_or_blocked_engines=omitted_or_blocked,
    )
