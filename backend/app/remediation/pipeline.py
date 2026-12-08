"""End-to-end Verified AI Remediation Pipeline / Resolve (WO-13).

Enforces the complete SecureScan 3.0 Resolve pipeline:
1. Verified CanonicalFinding validation + tenant isolation + untrusted input wrapping
2. Root cause analysis (deterministic + optional ModelGateway)
3. Patch generation in an isolated git/temp worktree
4. Build / type / functional tests (WO-07)
5. Independent security re-verification (WO-08) + regression test generation
6. Performance / privacy / compatibility regression checks
7. Strict retest classification + WO-04 FindingLifecycleMachine transitions
8. Persistent human approval (WO-06 ApprovalWorkflowStore, rejecting self-approval)
9. Least-privilege PR preparation / capability-gated publish (github_pr.py)
"""
from __future__ import annotations

import ast
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
from typing import Any, Callable, Literal
from uuid import uuid4

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.permissions import PrincipalType
from app.core.domain_enums import EvidenceTier
from app.evidence.schemas import (
    CanonicalFinding,
    EvidenceReference,
    EvidenceState,
    FindingLifecycleMachine,
    FindingLifecycleState,
    FindingTransitionEvent,
    VerificationRecord,
    redact_evidence_text,
    sha256_hex,
    utc_now,
)
from app.execution.engine_registry import EngineNotActiveError, EngineRegistry
from app.remediation.github_pr import (
    GitHubAppPrAdapter,
    GitHubPrPublishResult,
    PullRequestPayload,
    PullRequestPreconditionError,
)
from app.remediation.retest import (
    CodePatchSpec,
    ConfigChangeSpec,
    DependencyUpdateSpec,
    GeneratedRegressionTest,
    PatchApplicationError,
    PatchComparison,
    RetestClassificationInput,
    RetestClassificationResult,
    apply_code_patch,
    apply_config_change,
    apply_dependency_update,
    classify_retest_outcome,
    compare_worktree_files,
    generate_regression_test,
    safe_resolve_worktree_path,
)
from app.sandbox.base import SandboxEngine
from app.scanners.bandit import BanditAdapter
from app.scanners.custom import CustomRulesScanner
from app.scanners.engineering import (
    BuildDiagnosticsAdapter,
    EslintAdapter,
    MypyAdapter,
    PytestFunctionalAdapter,
    RuffAdapter,
    TypeScriptCompilerAdapter,
    VitestFunctionalAdapter,
)
from app.scanners.gitleaks import GitleaksAdapter
from app.scanners.iac_config import IacConfigScanner
from app.scanners.osv import OsvScannerAdapter
from app.swarm.contracts import UntrustedContextBlock
from app.swarm.gateway import wrap_untrusted_input
from app.swarm.orchestrator import ApprovalDecisionError, ApprovalRequest, ApprovalWorkflowStore


class RemediationPolicyError(PermissionError):
    """Raised when remediation preconditions, tenant scope, or agent boundaries are violated."""


class RootCauseAnalysis(BaseModel):
    """Typed, secret-redacted root cause analysis for a verified finding."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(..., min_length=1)
    vulnerability_family: str = Field(..., min_length=1)
    affected_file: str = Field(..., min_length=1)
    start_line: int | None = Field(default=None, ge=0)
    root_cause_summary: str = Field(..., min_length=1)
    fix_strategy: str = Field(..., min_length=1)
    regression_test_strategy: str = Field(..., min_length=1)
    untrusted_context_nonce: str = Field(..., min_length=8)
    limitations: list[str] = Field(default_factory=list)

    @field_validator("root_cause_summary", "fix_strategy", "regression_test_strategy", mode="before")
    @classmethod
    def _redact_fields(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")


class PatchPlan(BaseModel):
    """Explicit patch operations to apply inside an isolated remediation worktree."""

    model_config = ConfigDict(extra="forbid")

    code_patches: list[CodePatchSpec] = Field(default_factory=list)
    dependency_updates: list[DependencyUpdateSpec] = Field(default_factory=list)
    config_changes: list[ConfigChangeSpec] = Field(default_factory=list)
    rationale: str = "Deterministic security remediation patch."

    @field_validator("rationale", mode="before")
    @classmethod
    def _redact_rationale(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")


class WorktreePatchArtifact(BaseModel):
    """Metadata and diff produced by applying a patch inside an isolated worktree."""

    model_config = ConfigDict(extra="forbid")

    patch_id: str = Field(default_factory=lambda: f"patch-{uuid4().hex[:12]}")
    worktree_path: str = Field(..., min_length=1)
    worktree_mode: Literal["git_worktree", "isolated_temp_copy"]
    before_tree_digest: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    after_tree_digest: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    comparison: PatchComparison
    proposed_by_agent_id: str = Field(..., min_length=1)
    requires_human_approval: Literal[True] = True
    auto_apply: Literal[False] = False


class EngineeringChecksResult(BaseModel):
    """Aggregated WO-07 build, static typing, and functional test outcomes."""

    model_config = ConfigDict(extra="forbid")

    build_state: EvidenceState
    typecheck_state: EvidenceState
    functional_state: EvidenceState
    regression_test_state: EvidenceState
    evidence_refs: list[str] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)
    engines_executed: list[str] = Field(default_factory=list)


class SecurityRetestResult(BaseModel):
    """Aggregated WO-08 independent security re-verification outcome."""

    model_config = ConfigDict(extra="forbid")

    verifier_id: str = Field(..., min_length=1)
    security_state: EvidenceState
    original_finding_still_present: bool
    new_security_findings_count: int = Field(default=0, ge=0)
    fallback_used: bool = False
    evidence_refs: list[str] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)


class RegressionGuardrailResult(BaseModel):
    """Performance, privacy, and compatibility regression verification result."""

    model_config = ConfigDict(extra="forbid")

    perf_state: EvidenceState
    privacy_state: EvidenceState
    compat_state: EvidenceState
    diagnostics: list[str] = Field(default_factory=list)


class RemediationPipelineResult(BaseModel):
    """Complete auditable result from running the Verified Remediation Pipeline."""

    model_config = ConfigDict(extra="forbid")

    remediation_id: str = Field(default_factory=lambda: f"rem-{uuid4().hex[:12]}")
    organization_id: str
    project_id: str
    finding_id: str
    initial_state: FindingLifecycleState
    final_state: FindingLifecycleState
    root_cause: RootCauseAnalysis
    patch_artifact: WorktreePatchArtifact | None = None
    regression_test: GeneratedRegressionTest | None = None
    engineering_checks: EngineeringChecksResult | None = None
    security_retest: SecurityRetestResult | None = None
    regression_guardrails: RegressionGuardrailResult | None = None
    classification: RetestClassificationResult
    updated_finding: CanonicalFinding
    transition_events: list[FindingTransitionEvent] = Field(default_factory=list)
    verification_record: VerificationRecord | None = None
    approval_request: ApprovalRequest | None = None
    pr_payload: PullRequestPayload | None = None
    errors: list[str] = Field(default_factory=list)


class IsolatedRemediationWorktree:
    """Manages a disposable git worktree or isolated temp copy for safe patch verification."""

    def __init__(self, source_repo_dir: Path, *, staging_root: Path | None = None) -> None:
        self.source_repo_dir = source_repo_dir.resolve()
        self.staging_root = (staging_root or Path(tempfile.mkdtemp(prefix="securescan_rem_wt_"))).resolve()
        self.baseline_dir = self.staging_root / "baseline"
        self.worktree_dir = self.staging_root / "patched"
        self.worktree_mode: Literal["git_worktree", "isolated_temp_copy"] = "isolated_temp_copy"
        self._git_worktree_created = False

    def __enter__(self) -> "IsolatedRemediationWorktree":
        self.create()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.cleanup()

    @staticmethod
    def _ignore_copy_entries(_dir: str, names: list[str]) -> set[str]:
        ignored = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"}
        return {n for n in names if n in ignored}

    def create(self) -> Path:
        self.staging_root.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            self.source_repo_dir,
            self.baseline_dir,
            symlinks=False,
            ignore_dangling_symlinks=True,
            ignore=self._ignore_copy_entries,
        )

        git_dir = self.source_repo_dir / ".git"
        if git_dir.exists():
            proc = subprocess.run(
                ["git", "-C", str(self.source_repo_dir), "worktree", "add", "--detach", str(self.worktree_dir), "HEAD"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and self.worktree_dir.is_dir():
                self.worktree_mode = "git_worktree"
                self._git_worktree_created = True
                return self.worktree_dir

        shutil.copytree(
            self.source_repo_dir,
            self.worktree_dir,
            symlinks=False,
            ignore_dangling_symlinks=True,
            ignore=self._ignore_copy_entries,
        )
        self.worktree_mode = "isolated_temp_copy"
        return self.worktree_dir

    def cleanup(self) -> None:
        if self._git_worktree_created:
            subprocess.run(
                ["git", "-C", str(self.source_repo_dir), "worktree", "remove", "--force", str(self.worktree_dir)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self._git_worktree_created = False
        shutil.rmtree(self.staging_root, ignore_errors=True)


def _classify_vulnerability_family(finding: CanonicalFinding) -> str:
    combined = " ".join([
        finding.canonical_rule_id or "",
        finding.rule_id or "",
        finding.category or "",
        finding.title or "",
    ]).lower()
    if "sql" in combined or "cwe-89" in combined:
        return "sql_injection"
    if "command" in combined or "shell" in combined or "cwe-78" in combined or "b602" in combined:
        return "command_injection"
    if "md5" in combined or "sha1" in combined or "cwe-327" in combined or "b324" in combined or "b303" in combined:
        return "weak_crypto"
    if "secret" in combined or "key" in combined or "token" in combined or "gitleaks" in combined or "cwe-798" in combined:
        return "hardcoded_secret"
    if "pickle" in combined or "deserial" in combined or "cwe-502" in combined or "b301" in combined:
        return "insecure_deserialization"
    if "path" in combined or "traversal" in combined or "cwe-22" in combined:
        return "path_traversal"
    if "osv" in combined or "cve-" in combined or "dependency" in combined or "supply" in combined:
        return "vulnerable_dependency"
    if "docker" in combined or "iac" in combined or "debug" in combined or "config" in combined or "misconfig" in combined:
        return "insecure_config"
    return "generic_security"


def analyze_root_cause(
    finding: CanonicalFinding,
    *,
    source_repo_dir: Path,
) -> RootCauseAnalysis:
    """Perform safe, secret-redacted root cause analysis on a verified CanonicalFinding."""
    file_path = finding.location.file_path or finding.location.endpoint or "unknown"
    snippet = ""
    if finding.location.file_path:
        try:
            target = safe_resolve_worktree_path(source_repo_dir, finding.location.file_path)
            if target.is_file():
                lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
                start = max(0, (finding.location.start_line or 1) - 3)
                end = min(len(lines), (finding.location.end_line or finding.location.start_line or 1) + 3)
                snippet = "\n".join(lines[start:end])
        except PatchApplicationError:
            snippet = ""

    untrusted: UntrustedContextBlock = wrap_untrusted_input(
        "repo_content",
        f"Title: {finding.title}\nRule: {finding.rule_id}\nSnippet:\n{snippet}",
        provenance_ref=finding.provenance.repo_revision,
    )
    family = _classify_vulnerability_family(finding)

    strategy_map = {
        "sql_injection": (
            f"Unsanitized dynamic SQL construction detected in {file_path} ({finding.rule_id}).",
            "Replace dynamic string interpolation/concatenation with parameterized SQL bind placeholders.",
            "Add regression check asserting SQL queries use parameterized bind syntax without f-string interpolation.",
        ),
        "command_injection": (
            f"Shell command execution with shell=True or concatenated input in {file_path} ({finding.rule_id}).",
            "Pass command arguments as a strict list with shell=False and remove shell interpolation.",
            "Add regression test asserting shell=True and os.system invocations are absent.",
        ),
        "weak_crypto": (
            f"Deprecated cryptographic digest (MD5/SHA1) used in {file_path} ({finding.rule_id}).",
            "Replace weak hash function with SHA-256 or a password-hashing KDF.",
            "Add regression test asserting hashlib.md5/sha1 are not referenced.",
        ),
        "hardcoded_secret": (
            f"Hardcoded credential material detected in {file_path} ({finding.rule_id}).",
            "Move secret to environment variable / secret manager lookup without literal fallback.",
            "Add regression test ensuring secret prefixes and literal credentials are absent.",
        ),
        "insecure_deserialization": (
            f"Unsafe deserialization call detected in {file_path} ({finding.rule_id}).",
            "Replace unsafe pickle/yaml deserialization with json.loads or SafeLoader.",
            "Add regression test asserting unsafe deserialization calls are absent.",
        ),
        "path_traversal": (
            f"Unvalidated filesystem path concatenation in {file_path} ({finding.rule_id}).",
            "Resolve paths against an explicit base directory and verify is_relative_to containment.",
            "Add regression test verifying path traversal sequences cannot escape the base directory.",
        ),
        "vulnerable_dependency": (
            f"Vulnerable pinned package version identified in {file_path} ({finding.rule_id}).",
            "Upgrade dependency to a patched version in the manifest/lockfile without breaking compatibility.",
            "Add regression check verifying patched dependency version constraint in manifest.",
        ),
        "insecure_config": (
            f"Insecure configuration setting detected in {file_path} ({finding.rule_id}).",
            "Harden configuration directive (disable debug, drop root user, pin versions/headers).",
            "Add regression test validating hardened configuration values.",
        ),
    }
    summary, fix_strategy, test_strategy = strategy_map.get(
        family,
        (
            f"Verified security issue {finding.rule_id} in {file_path}.",
            "Apply minimal targeted remediation preserving functional and API compatibility.",
            "Add deterministic regression assertion covering the remediated pattern.",
        ),
    )

    return RootCauseAnalysis(
        finding_id=finding.finding_id,
        vulnerability_family=family,
        affected_file=file_path,
        start_line=finding.location.start_line,
        root_cause_summary=summary,
        fix_strategy=fix_strategy,
        regression_test_strategy=test_strategy,
        untrusted_context_nonce=untrusted.nonce,
        limitations=[
            "Root cause analysis covers inspected static artifact scope; runtime-only environments require independent dynamic verification."
        ],
    )


def synthesize_deterministic_patch(
    finding: CanonicalFinding,
    root_cause: RootCauseAnalysis,
    worktree_dir: Path,
) -> PatchPlan:
    """Synthesize a deterministic remediation PatchPlan for well-defined vulnerability patterns."""
    rel = finding.location.file_path
    if not rel:
        raise PatchApplicationError("Finding lacks file_path; explicit PatchPlan is required.")
    target = safe_resolve_worktree_path(worktree_dir, rel)
    if not target.is_file():
        raise PatchApplicationError(f"Target file '{rel}' does not exist in worktree.")

    text = target.read_text(encoding="utf-8", errors="replace")
    fam = root_cause.vulnerability_family

    if fam == "weak_crypto":
        if "hashlib.md5(" in text:
            return PatchPlan(
                code_patches=[
                    CodePatchSpec(
                        file_path=rel,
                        old_snippet="hashlib.md5(",
                        new_snippet="hashlib.sha256(",
                    )
                ],
                rationale="Upgrade weak MD5 digest to SHA-256.",
            )
        if "hashlib.sha1(" in text:
            return PatchPlan(
                code_patches=[
                    CodePatchSpec(
                        file_path=rel,
                        old_snippet="hashlib.sha1(",
                        new_snippet="hashlib.sha256(",
                    )
                ],
                rationale="Upgrade weak SHA-1 digest to SHA-256.",
            )

    if fam == "insecure_deserialization" and "pickle.loads(" in text:
        new_text = text.replace("import pickle", "import json").replace("pickle.loads(", "json.loads(")
        return PatchPlan(
            code_patches=[CodePatchSpec(file_path=rel, full_content=new_text)],
            rationale="Replace unsafe pickle.loads with json.loads.",
        )

    if fam == "command_injection" and "shell=True" in text:
        new_text = re.sub(r",\s*shell\s*=\s*True", "", text)
        return PatchPlan(
            code_patches=[CodePatchSpec(file_path=rel, full_content=new_text)],
            rationale="Disable shell=True in subprocess invocation.",
        )

    if fam == "insecure_config":
        if rel.endswith(".env") or "DEBUG=true" in text or "DEBUG = True" in text:
            if "DEBUG=true" in text:
                return PatchPlan(
                    config_changes=[ConfigChangeSpec(file_path=rel, mode="kv_set", updates={"DEBUG": "false"})],
                    rationale="Disable DEBUG flag in configuration.",
                )
            if "DEBUG = True" in text:
                return PatchPlan(
                    code_patches=[CodePatchSpec(file_path=rel, old_snippet="DEBUG = True", new_snippet="DEBUG = False")],
                    rationale="Disable DEBUG = True in settings.",
                )

    raise PatchApplicationError(
        f"No deterministic auto-patch template matched for '{fam}' in '{rel}'; supply an explicit PatchPlan."
    )


def _apply_patch_plan_to_worktree(
    worktree_dir: Path,
    patch_plan: PatchPlan,
) -> list[str]:
    touched: list[str] = []
    for cp in patch_plan.code_patches:
        apply_code_patch(worktree_dir, cp)
        touched.append(cp.file_path)
    for dep in patch_plan.dependency_updates:
        apply_dependency_update(worktree_dir, dep)
        touched.append(dep.file_path)
    for cfg in patch_plan.config_changes:
        apply_config_change(worktree_dir, cfg)
        touched.append(cfg.file_path)
    return touched


def run_engineering_verification(
    worktree_dir: Path,
    *,
    organization_id: str,
    project_id: str,
    scan_id: str,
    asset_id: str,
    repo_revision: str,
    regression_test: GeneratedRegressionTest | None = None,
    sandbox: SandboxEngine | None = None,
    registry: EngineRegistry | None = None,
    enforce_registry: bool = True,
) -> EngineeringChecksResult:
    """Run WO-07 build, type, functional, and regression checks inside isolated worktree."""
    reg = registry or EngineRegistry()
    ctx = {
        "organization_id": organization_id,
        "project_id": project_id,
        "scan_id": scan_id,
        "asset_id": asset_id,
        "repo_revision": repo_revision,
    }
    diagnostics: list[str] = []
    refs: list[str] = []
    executed: list[str] = []

    # 1. Build / dependency diagnostics (E03)
    build_state = EvidenceState.NOT_VERIFIED
    if enforce_registry and not reg.is_runnable("E03"):
        diagnostics.append("E03 build diagnostics unavailable (engine not active in EngineRegistry).")
    else:
        executed.append("E03:build-dependency-diagnostics")
        e03_res = BuildDiagnosticsAdapter().analyze_worktree(worktree_dir, **ctx)
        build_state = e03_res.evidence_state
        refs.append(f"ev-e03-{e03_res.provenance.digest[:16]}")
        if e03_res.errors:
            diagnostics.extend(e03_res.errors)

    # 2. Static lint / type checking (E01)
    typecheck_state = EvidenceState.NOT_VERIFIED
    py_files = [p for p in worktree_dir.rglob("*.py") if ".git" not in p.parts]
    ts_files = [p for p in worktree_dir.rglob("*.ts*") if ".git" not in p.parts]
    if not py_files and not ts_files:
        typecheck_state = EvidenceState.NOT_APPLICABLE
    elif enforce_registry and not reg.is_runnable("E01"):
        diagnostics.append("E01 static typing/lint unavailable (engine not active in EngineRegistry).")
    else:
        e01_states: list[EvidenceState] = []
        if py_files:
            for adapter in (RuffAdapter(), MypyAdapter()):
                if sandbox is not None:
                    raw = adapter.run_in_sandbox(worktree_dir, sandbox=sandbox, registry=reg, enforce_registry=enforce_registry)
                    norm = adapter.normalize(raw, **ctx)
                    executed.append(f"E01:{adapter.tool_name}")
                    e01_states.append(norm.evidence_state)
                    refs.append(f"ev-e01-{adapter.tool_name}-{norm.provenance.digest[:12]}")
                    diagnostics.extend(norm.errors)
                else:
                    # Syntax check fallback only if no sandbox provided -> cannot claim full mypy without tool
                    try:
                        for pf in py_files:
                            ast.parse(pf.read_text(encoding="utf-8", errors="replace"), filename=str(pf))
                        e01_states.append(EvidenceState.NOT_VERIFIED)
                        diagnostics.append(f"E01:{adapter.tool_name} requires sandboxed runner; syntax parsed only.")
                    except SyntaxError as exc:
                        e01_states.append(EvidenceState.FAIL)
                        diagnostics.append(f"Python syntax error: {exc}")
        if ts_files and sandbox is not None:
            for adapter in (EslintAdapter(), TypeScriptCompilerAdapter()):
                raw = adapter.run_in_sandbox(worktree_dir, sandbox=sandbox, registry=reg, enforce_registry=enforce_registry)
                norm = adapter.normalize(raw, **ctx)
                executed.append(f"E01:{adapter.tool_name}")
                e01_states.append(norm.evidence_state)
                refs.append(f"ev-e01-{adapter.tool_name}-{norm.provenance.digest[:12]}")
                diagnostics.extend(norm.errors)

        if any(s == EvidenceState.FAIL for s in e01_states):
            typecheck_state = EvidenceState.FAIL
        elif any(s == EvidenceState.ERROR for s in e01_states):
            typecheck_state = EvidenceState.ERROR
        elif any(s == EvidenceState.NOT_VERIFIED for s in e01_states):
            typecheck_state = EvidenceState.NOT_VERIFIED
        elif e01_states and all(s in (EvidenceState.PASS, EvidenceState.NOT_APPLICABLE) for s in e01_states):
            typecheck_state = EvidenceState.PASS

    # 3. Functional & regression test execution (E05)
    functional_state = EvidenceState.NOT_VERIFIED
    regression_state = EvidenceState.NOT_VERIFIED
    if enforce_registry and not reg.is_runnable("E05"):
        diagnostics.append("E05 functional test runner unavailable (engine not active in EngineRegistry).")
    elif sandbox is None:
        diagnostics.append("E05 functional test runner requires sandboxed execution backend.")
    else:
        func_adapter = VitestFunctionalAdapter() if (ts_files and not py_files) else PytestFunctionalAdapter()
        raw = func_adapter.run_in_sandbox(worktree_dir, sandbox=sandbox, registry=reg, enforce_registry=enforce_registry)
        norm = func_adapter.normalize(raw, **ctx)
        executed.append(f"E05:{func_adapter.tool_name}")
        functional_state = norm.evidence_state
        refs.append(f"ev-e05-{func_adapter.tool_name}-{norm.provenance.digest[:12]}")
        diagnostics.extend(norm.errors)

        if regression_test is not None:
            # Regression check passes only if functional test suite passed and regression file exists
            reg_path = safe_resolve_worktree_path(worktree_dir, regression_test.test_file_path)
            if functional_state == EvidenceState.PASS and reg_path.is_file():
                regression_state = EvidenceState.PASS
                refs.append(f"ev-regtest-{sha256_hex(regression_test.source_code)[:12]}")
            elif functional_state == EvidenceState.ERROR:
                regression_state = EvidenceState.ERROR
            elif functional_state == EvidenceState.FAIL:
                regression_state = EvidenceState.FAIL
            else:
                regression_state = EvidenceState.NOT_VERIFIED

    return EngineeringChecksResult(
        build_state=build_state,
        typecheck_state=typecheck_state,
        functional_state=functional_state,
        regression_test_state=regression_state,
        evidence_refs=refs,
        diagnostics=[redact_evidence_text(d) for d in diagnostics],
        engines_executed=executed,
    )


def run_independent_security_retest(
    worktree_dir: Path,
    *,
    original_finding: CanonicalFinding,
    proposer_agent_id: str,
    verifier_id: str = "A23",
    registry: EngineRegistry | None = None,
    enforce_registry: bool = True,
) -> SecurityRetestResult:
    """Run independent WO-08 security re-verification on patched worktree."""
    if verifier_id.strip() == proposer_agent_id.strip():
        raise RemediationPolicyError(
            f"Independent security verifier '{verifier_id}' cannot match patch proposer '{proposer_agent_id}'."
        )

    reg = registry or EngineRegistry()
    ctx = {
        "organization_id": original_finding.organization_id,
        "project_id": original_finding.project_id,
        "scan_id": f"{original_finding.scan_id}-retest",
        "asset_id": original_finding.asset_id,
        "repo_revision": original_finding.provenance.repo_revision,
    }

    family = _classify_vulnerability_family(original_finding)
    diagnostics: list[str] = []
    refs: list[str] = []
    engine_id = original_finding.provenance.engine_id

    if family == "vulnerable_dependency" or engine_id == "E11":
        if enforce_registry and not reg.is_runnable("E11"):
            return SecurityRetestResult(
                verifier_id=verifier_id,
                security_state=EvidenceState.NOT_VERIFIED,
                original_finding_still_present=False,
                diagnostics=["E11 OSV engine is not active in EngineRegistry."],
            )
        norm = OsvScannerAdapter().execute_canonical(worktree_dir, registry=reg, **ctx)
    elif family == "hardcoded_secret" or engine_id == "E10":
        if enforce_registry and not reg.is_runnable("E10"):
            return SecurityRetestResult(
                verifier_id=verifier_id,
                security_state=EvidenceState.NOT_VERIFIED,
                original_finding_still_present=False,
                diagnostics=["E10 credential engine is not active in EngineRegistry."],
            )
        norm = GitleaksAdapter().execute_canonical(worktree_dir, registry=reg, **ctx)
    elif family == "insecure_config" or engine_id == "E12":
        if enforce_registry and not reg.is_runnable("E12"):
            return SecurityRetestResult(
                verifier_id=verifier_id,
                security_state=EvidenceState.NOT_VERIFIED,
                original_finding_still_present=False,
                diagnostics=["E12 IaC/Config engine is not active in EngineRegistry."],
            )
        norm = IacConfigScanner().execute_canonical(worktree_dir, registry=reg, **ctx)
    else:
        if enforce_registry and not reg.is_runnable("E06"):
            return SecurityRetestResult(
                verifier_id=verifier_id,
                security_state=EvidenceState.NOT_VERIFIED,
                original_finding_still_present=False,
                diagnostics=["E06 static security engine is not active in EngineRegistry."],
            )
        # Prefer CustomRulesScanner for JS/TS; run both BanditAdapter + CustomRulesScanner for Python
        is_js_ts = bool(
            original_finding.location.file_path
            and original_finding.location.file_path.endswith((".js", ".jsx", ".ts", ".tsx"))
        )
        if is_js_ts:
            norm = CustomRulesScanner().execute_canonical(
                worktree_dir,
                {"detected_languages": ["JavaScript", "TypeScript"], "detected_frameworks": []},
                registry=reg,
                **ctx,
            )
            norms = [norm]
        else:
            bandit_norm = BanditAdapter().execute_canonical(worktree_dir, registry=reg, **ctx)
            custom_norm = CustomRulesScanner().execute_canonical(
                worktree_dir,
                {"detected_languages": ["Python"], "detected_frameworks": ["FastAPI"]},
                registry=reg,
                **ctx,
            )
            norms = [bandit_norm, custom_norm]

        # Combine multiple E06 normalized results preserving any ERROR / NOT_VERIFIED / findings
        combined_findings = []
        any_fallback = False
        has_error = False
        has_not_verified = False
        for item in norms:
            refs.append(f"ev-retest-{item.provenance.digest[:16]}")
            diagnostics.extend(item.errors)
            any_fallback = any_fallback or bool(item.provenance.fallback)
            if item.evidence_state == EvidenceState.ERROR:
                has_error = True
            elif item.evidence_state == EvidenceState.NOT_VERIFIED:
                has_not_verified = True
            combined_findings.extend(item.findings)

        if has_error or has_not_verified:
            return SecurityRetestResult(
                verifier_id=verifier_id,
                security_state=EvidenceState.ERROR if has_error else EvidenceState.NOT_VERIFIED,
                original_finding_still_present=False,
                fallback_used=any_fallback,
                evidence_refs=refs,
                diagnostics=diagnostics,
            )
        norm = norms[0].model_copy(update={"findings": combined_findings})

    if not refs:
        refs.append(f"ev-retest-{norm.provenance.digest[:16]}")
    if norm.errors and norm.errors[0] not in diagnostics:
        diagnostics.extend(norm.errors)

    if norm.evidence_state in (EvidenceState.ERROR, EvidenceState.NOT_VERIFIED, EvidenceState.NOT_APPLICABLE):
        return SecurityRetestResult(
            verifier_id=verifier_id,
            security_state=norm.evidence_state,
            original_finding_still_present=False,
            fallback_used=bool(norm.provenance.fallback),
            evidence_refs=refs,
            diagnostics=diagnostics,
        )

    target_file = (original_finding.location.file_path or "").replace("\\", "/")
    still_present = False
    new_count = 0
    for f in norm.findings:
        if f.evidence_state not in (EvidenceState.FAIL, EvidenceState.POTENTIAL_GAP):
            continue
        f_file = (f.location.file_path or "").replace("\\", "/")
        f_name = Path(f_file).name
        is_test_file = (
            "/tests/" in f"/{f_file}"
            or f_file.startswith("tests/")
            or f_name.startswith("test_")
            or f_name.endswith("_test.py")
        )
        # Bandit B101 flags standard pytest `assert` statements inside test files.
        if f.rule_id == "B101" and is_test_file and original_finding.rule_id != "B101":
            continue
        same_file = not target_file or f_file == target_file or f_file.endswith(f"/{target_file}")
        same_rule = (
            f.rule_id == original_finding.rule_id
            or f.canonical_rule_id == original_finding.canonical_rule_id
            or _classify_vulnerability_family(f) == family
        )
        if same_file and same_rule:
            still_present = True
        else:
            new_count += 1

    sec_state = EvidenceState.FAIL if (still_present or new_count > 0) else EvidenceState.PASS
    if norm.provenance.fallback and sec_state == EvidenceState.PASS:
        diagnostics.append("Security re-verification executed in fallback mode; cannot verify Pass.")

    return SecurityRetestResult(
        verifier_id=verifier_id,
        security_state=sec_state,
        original_finding_still_present=still_present,
        new_security_findings_count=new_count,
        fallback_used=bool(norm.provenance.fallback),
        evidence_refs=refs,
        diagnostics=diagnostics,
    )


def run_regression_guardrails(
    worktree_dir: Path,
    baseline_dir: Path,
    comparison: PatchComparison,
) -> RegressionGuardrailResult:
    """Verify performance, privacy (no secret leaks), and compatibility invariants."""
    diagnostics: list[str] = []

    # 1. Privacy check: zero raw secrets in diff or modified files
    privacy_state = EvidenceState.PASS
    if comparison.secret_detected_in_diff:
        privacy_state = EvidenceState.FAIL
        diagnostics.append("Privacy regression: raw secret pattern detected in patch diff.")
    for rel in comparison.files_changed:
        target = safe_resolve_worktree_path(worktree_dir, rel)
        if target.is_file():
            raw_text = target.read_text(encoding="utf-8", errors="replace")
            if redact_evidence_text(raw_text) != raw_text:
                privacy_state = EvidenceState.FAIL
                diagnostics.append(f"Privacy regression: raw secret pattern found in patched file '{rel}'.")

    # 2. Compatibility check: valid syntax + preserved top-level Python def/class exports
    compat_state = EvidenceState.PASS
    for rel in comparison.files_changed:
        after_file = safe_resolve_worktree_path(worktree_dir, rel)
        before_file = safe_resolve_worktree_path(baseline_dir, rel)
        if not after_file.is_file():
            compat_state = EvidenceState.FAIL
            diagnostics.append(f"Compatibility regression: patched file '{rel}' missing after patch.")
            continue
        suffix = after_file.suffix.lower()
        content = after_file.read_text(encoding="utf-8", errors="replace")
        if suffix == ".py":
            try:
                after_ast = ast.parse(content, filename=rel)
            except SyntaxError as exc:
                compat_state = EvidenceState.FAIL
                diagnostics.append(f"Compatibility regression: Python syntax error in '{rel}': {exc}")
                continue
            if before_file.is_file():
                try:
                    before_ast = ast.parse(before_file.read_text(encoding="utf-8", errors="replace"), filename=rel)
                    before_defs = {
                        n.name for n in before_ast.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    }
                    after_defs = {
                        n.name for n in after_ast.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    }
                    removed_syms = sorted(before_defs - after_defs)
                    if removed_syms:
                        compat_state = EvidenceState.FAIL
                        diagnostics.append(
                            f"Compatibility regression: public symbol(s) removed in '{rel}': {', '.join(removed_syms)}"
                        )
                except SyntaxError:
                    pass
        elif suffix == ".json":
            try:
                json.loads(content)
            except json.JSONDecodeError as exc:
                compat_state = EvidenceState.FAIL
                diagnostics.append(f"Compatibility regression: invalid JSON in '{rel}': {exc}")
        elif suffix == ".toml":
            try:
                tomllib.loads(content)
            except tomllib.TOMLDecodeError as exc:
                compat_state = EvidenceState.FAIL
                diagnostics.append(f"Compatibility regression: invalid TOML in '{rel}': {exc}")
        elif suffix in (".yml", ".yaml"):
            try:
                yaml.safe_load(content)
            except yaml.YAMLError as exc:
                compat_state = EvidenceState.FAIL
                diagnostics.append(f"Compatibility regression: invalid YAML in '{rel}': {exc}")

    # 3. Performance guardrail: bounded diff size & no introduced sleep/unbounded busy loops
    perf_state = EvidenceState.PASS
    total_changed_lines = comparison.total_lines_added + comparison.total_lines_removed
    if total_changed_lines > 2000:
        perf_state = EvidenceState.FAIL
        diagnostics.append(f"Performance/scope guardrail: patch modifies {total_changed_lines} lines (>2000 limit).")
    added_lines = [
        ln[1:]
        for ln in comparison.combined_unified_diff.splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    ]
    for ln in added_lines:
        if "time.sleep(" in ln or "while True:" in ln:
            perf_state = EvidenceState.FAIL
            diagnostics.append("Performance regression: blocking sleep or unbounded loop introduced in patch.")
            break

    return RegressionGuardrailResult(
        perf_state=perf_state,
        privacy_state=privacy_state,
        compat_state=compat_state,
        diagnostics=diagnostics,
    )


EngineeringRunnerFn = Callable[
    [Path, CanonicalFinding, GeneratedRegressionTest | None],
    EngineeringChecksResult,
]
SecurityRunnerFn = Callable[
    [Path, CanonicalFinding, str, str],
    SecurityRetestResult,
]


class VerifiedRemediationPipeline:
    """Orchestrates WO-13 verified AI remediation from CanonicalFinding to PR preparation."""

    def __init__(
        self,
        *,
        approval_store: ApprovalWorkflowStore | None = None,
        pr_adapter: GitHubAppPrAdapter | None = None,
        engine_registry: EngineRegistry | None = None,
        sandbox: SandboxEngine | None = None,
        enforce_registry: bool = True,
        engineering_runner: EngineeringRunnerFn | None = None,
        security_runner: SecurityRunnerFn | None = None,
    ) -> None:
        self.approval_store = approval_store or ApprovalWorkflowStore()
        self.pr_adapter = pr_adapter or GitHubAppPrAdapter()
        self.engine_registry = engine_registry or EngineRegistry()
        self.sandbox = sandbox
        self.enforce_registry = enforce_registry
        self.engineering_runner = engineering_runner
        self.security_runner = security_runner

    def run(
        self,
        finding: CanonicalFinding,
        *,
        organization_id: str,
        project_id: str,
        assessment_id: str,
        source_repo_dir: Path,
        delegator_principal: AuthenticatedPrincipal,
        patch_plan: PatchPlan | None = None,
        proposer_agent_id: str = "A22",
        verifier_id: str = "A23",
        repo_owner: str = "org",
        repo_name: str = "repo",
        base_branch: str = "main",
        is_ai_assertion_only: bool = False,
        cleanup_worktree: bool = True,
    ) -> RemediationPipelineResult:
        """Run the full verified remediation pipeline on a validated CanonicalFinding."""
        # 1. Tenant isolation & principal verification
        if finding.organization_id != organization_id or finding.project_id != project_id:
            raise RemediationPolicyError("Cross-tenant finding access denied in remediation pipeline.")
        if delegator_principal is None or not delegator_principal.is_active:
            raise RemediationPolicyError("Active delegator principal is required.")
        if delegator_principal.principal_type != PrincipalType.HUMAN_USER:
            raise RemediationPolicyError("Only an active HUMAN_USER may initiate a remediation pipeline.")
        if proposer_agent_id.strip() == verifier_id.strip():
            raise RemediationPolicyError(
                "Self-verification prohibited: verifier_id must differ from proposer_agent_id."
            )

        if finding.validation_state not in (
            FindingLifecycleState.VALIDATED,
            FindingLifecycleState.STILL_VULNERABLE,
        ):
            raise RemediationPolicyError(
                f"Remediation requires a Validated (or Still vulnerable) finding, got '{finding.validation_state.value}'."
            )
        if not finding.evidence_references or not finding.provenance.is_complete():
            raise RemediationPolicyError("Finding must carry complete provenance and evidence references.")

        initial_state = finding.validation_state
        events: list[FindingTransitionEvent] = []
        errors: list[str] = []

        # 2. Root cause analysis
        root_cause = analyze_root_cause(finding, source_repo_dir=source_repo_dir)

        worktree_mgr = IsolatedRemediationWorktree(source_repo_dir)
        worktree_dir = worktree_mgr.create()
        patch_artifact: WorktreePatchArtifact | None = None
        reg_test: GeneratedRegressionTest | None = None
        eng_result: EngineeringChecksResult | None = None
        sec_result: SecurityRetestResult | None = None
        guard_result: RegressionGuardrailResult | None = None
        verification_record: VerificationRecord | None = None
        approval_request: ApprovalRequest | None = None
        pr_payload: PullRequestPayload | None = None
        current_finding = finding

        try:
            before_digest = sha256_hex(
                json.dumps(
                    sorted(
                        str(p.relative_to(worktree_mgr.baseline_dir)).replace("\\", "/")
                        for p in worktree_mgr.baseline_dir.rglob("*")
                        if p.is_file()
                    )
                )
            )
            # 3. Apply patch in isolated worktree
            try:
                plan = patch_plan or synthesize_deterministic_patch(finding, root_cause, worktree_dir)
                touched_files = _apply_patch_plan_to_worktree(worktree_dir, plan)
                comparison = compare_worktree_files(worktree_mgr.baseline_dir, worktree_dir, touched_files)
                after_digest = sha256_hex(comparison.combined_unified_diff + ":" + str(comparison.files_changed))
                patch_applied = True
            except PatchApplicationError as exc:
                errors.append(str(exc))
                patch_applied = False
                comparison = PatchComparison(
                    files_changed=[],
                    total_lines_added=0,
                    total_lines_removed=0,
                    combined_unified_diff="",
                    patch_sha256=sha256_hex(""),
                    is_non_empty=False,
                )
                after_digest = before_digest

            if patch_applied and comparison.is_non_empty:
                patch_artifact = WorktreePatchArtifact(
                    worktree_path=str(worktree_dir),
                    worktree_mode=worktree_mgr.worktree_mode,
                    before_tree_digest=before_digest,
                    after_tree_digest=after_digest,
                    comparison=comparison,
                    proposed_by_agent_id=proposer_agent_id,
                )

                current_finding, ev_prop = FindingLifecycleMachine.transition(
                    current_finding,
                    FindingLifecycleState.PATCH_PROPOSED,
                    actor_id=proposer_agent_id,
                    reason=plan.rationale,
                    is_agent=True,
                    patch_ref=patch_artifact.patch_id,
                )
                events.append(ev_prop)

                # Generate deterministic regression test inside isolated worktree
                primary_patched = comparison.files_changed[0]
                reg_test = generate_regression_test(
                    current_finding,
                    patched_file_path=primary_patched,
                    worktree_dir=worktree_dir,
                    write_to_worktree=True,
                )

                # Transition to RETESTING before executing checks
                current_finding, ev_retest = FindingLifecycleMachine.transition(
                    current_finding,
                    FindingLifecycleState.RETESTING,
                    actor_id=verifier_id,
                    reason="Executing WO-07 build/type/functional and WO-08 independent security re-verification.",
                    is_agent=verifier_id.startswith("A"),
                )
                events.append(ev_retest)

                # 4. WO-07 Build / type / functional + regression checks
                if self.engineering_runner is not None:
                    eng_result = self.engineering_runner(worktree_dir, current_finding, reg_test)
                else:
                    eng_result = run_engineering_verification(
                        worktree_dir,
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=f"{current_finding.scan_id}-retest",
                        asset_id=current_finding.asset_id,
                        repo_revision=current_finding.provenance.repo_revision,
                        regression_test=reg_test,
                        sandbox=self.sandbox,
                        registry=self.engine_registry,
                        enforce_registry=self.enforce_registry,
                    )

                # 5. WO-08 Independent security re-verification
                if self.security_runner is not None:
                    sec_result = self.security_runner(worktree_dir, current_finding, proposer_agent_id, verifier_id)
                else:
                    sec_result = run_independent_security_retest(
                        worktree_dir,
                        original_finding=current_finding,
                        proposer_agent_id=proposer_agent_id,
                        verifier_id=verifier_id,
                        registry=self.engine_registry,
                        enforce_registry=self.enforce_registry,
                    )

                # 6. Perf / privacy / compat regression guardrails
                guard_result = run_regression_guardrails(worktree_dir, worktree_mgr.baseline_dir, comparison)

                all_refs = [*eng_result.evidence_refs, *sec_result.evidence_refs]
                signals = RetestClassificationInput(
                    patch_applied=True,
                    patch_non_empty=comparison.is_non_empty,
                    proposed_by_agent_id=proposer_agent_id,
                    verifier_id=verifier_id,
                    is_ai_assertion_only=is_ai_assertion_only,
                    build_state=eng_result.build_state,
                    typecheck_state=eng_result.typecheck_state,
                    functional_state=eng_result.functional_state,
                    security_state=sec_result.security_state,
                    original_finding_still_present=sec_result.original_finding_still_present,
                    new_security_findings_count=sec_result.new_security_findings_count,
                    security_engine_fallback=sec_result.fallback_used,
                    regression_test_state=eng_result.regression_test_state,
                    perf_regression_state=guard_result.perf_state,
                    privacy_regression_state=guard_result.privacy_state,
                    compat_regression_state=guard_result.compat_state,
                    retest_evidence_refs=all_refs,
                )
            else:
                signals = RetestClassificationInput(
                    patch_applied=patch_applied,
                    patch_non_empty=False,
                    proposed_by_agent_id=proposer_agent_id,
                    verifier_id=verifier_id,
                    is_ai_assertion_only=is_ai_assertion_only,
                )

            # 7. Classify retest outcome strictly
            classification = classify_retest_outcome(signals)

            retest_summary_digest = sha256_hex(
                json.dumps(
                    {
                        "finding_id": current_finding.finding_id,
                        "outcome": classification.lifecycle_outcome.value,
                        "reasons": classification.reasons,
                        "patch_sha256": comparison.patch_sha256,
                    },
                    sort_keys=True,
                )
            )
            retest_ev_ref = EvidenceReference(
                evidence_id=f"ev-wo13-{retest_summary_digest[:16]}",
                storage_uri=f"memory://remediation/{current_finding.finding_id}/{retest_summary_digest[:16]}",
                artifact_digest_sha256=retest_summary_digest,
                tier=EvidenceTier.E5_RUNTIME_TEST if classification.verified_fixed else EvidenceTier.E1_SOURCE_CODE,
                redacted_excerpt="; ".join(classification.reasons)[:300],
            )

            # Transition lifecycle state cleanly via FindingLifecycleMachine
            if current_finding.validation_state in (
                FindingLifecycleState.VALIDATED,
                FindingLifecycleState.STILL_VULNERABLE,
            ):
                # Patch failed before PATCH_PROPOSED -> VALIDATED -> INCONCLUSIVE
                if current_finding.validation_state == FindingLifecycleState.STILL_VULNERABLE:
                    # STILL_VULNERABLE cannot jump directly to INCONCLUSIVE; transition via INVESTIGATING
                    current_finding, ev_inv = FindingLifecycleMachine.transition(
                        current_finding,
                        FindingLifecycleState.INVESTIGATING,
                        actor_id=verifier_id,
                        reason="Patch could not be applied; returning to Investigating.",
                        is_agent=verifier_id.startswith("A"),
                    )
                    events.append(ev_inv)
                current_finding, ev_fin = FindingLifecycleMachine.transition(
                    current_finding,
                    FindingLifecycleState.INCONCLUSIVE,
                    actor_id=verifier_id,
                    reason="; ".join(classification.reasons),
                    new_evidence_references=[retest_ev_ref],
                    is_agent=verifier_id.startswith("A"),
                )
                events.append(ev_fin)
            elif current_finding.validation_state == FindingLifecycleState.RETESTING:
                current_finding, ev_fin = FindingLifecycleMachine.transition(
                    current_finding,
                    classification.lifecycle_outcome,
                    actor_id=verifier_id,
                    reason="; ".join(classification.reasons),
                    new_evidence_references=[retest_ev_ref],
                    is_agent=verifier_id.startswith("A"),
                )
                events.append(ev_fin)

            verification_record = VerificationRecord(
                finding_id=current_finding.finding_id,
                organization_id=organization_id,
                project_id=project_id,
                scan_id=f"{current_finding.scan_id}-retest",
                repo_revision=current_finding.provenance.repo_revision,
                outcome=classification.evidence_state,
                lifecycle_result=classification.lifecycle_outcome,
                verifier_id=verifier_id,
                is_ai_assertion=is_ai_assertion_only,
                evidence_references=[retest_ev_ref],
                notes="; ".join(classification.reasons),
            )

            # 8. Open persistent human approval request ONLY when Verified fixed
            if classification.verified_fixed and patch_artifact is not None:
                approval_request = self.approval_store.create_request(
                    organization_id=organization_id,
                    project_id=project_id,
                    assessment_id=assessment_id,
                    finding_id=current_finding.finding_id,
                    patch_id=patch_artifact.patch_id,
                    worktree_ref=patch_artifact.worktree_path,
                    proposed_by_agent_id=proposer_agent_id,
                    requested_by_actor_id=proposer_agent_id,
                )

            return RemediationPipelineResult(
                organization_id=organization_id,
                project_id=project_id,
                finding_id=current_finding.finding_id,
                initial_state=initial_state,
                final_state=current_finding.validation_state,
                root_cause=root_cause,
                patch_artifact=patch_artifact,
                regression_test=reg_test,
                engineering_checks=eng_result,
                security_retest=sec_result,
                regression_guardrails=guard_result,
                classification=classification,
                updated_finding=current_finding,
                transition_events=events,
                verification_record=verification_record,
                approval_request=approval_request,
                pr_payload=pr_payload,
                errors=errors,
            )
        finally:
            if cleanup_worktree:
                worktree_mgr.cleanup()

    def approve_and_prepare_pr(
        self,
        pipeline_result: RemediationPipelineResult,
        *,
        approver_principal: AuthenticatedPrincipal,
        repo_owner: str,
        repo_name: str,
        base_branch: str = "main",
        rationale: str = "Verified fixed in isolated worktree; approved by human security engineer.",
        db: Any = None,
    ) -> tuple[ApprovalRequest, PullRequestPayload]:
        """Record human approval (rejecting agent self-approval) and prepare PR payload."""
        if pipeline_result.final_state != FindingLifecycleState.VERIFIED_FIXED:
            raise PullRequestPreconditionError(
                f"Cannot approve/prepare PR: finding state is '{pipeline_result.final_state.value}', not 'Verified fixed'."
            )
        if pipeline_result.approval_request is None or pipeline_result.patch_artifact is None:
            raise PullRequestPreconditionError("Missing approval request or patch artifact.")

        approved = self.approval_store.approve_remediation(
            pipeline_result.approval_request.approval_id,
            approver_principal=approver_principal,
            organization_id=pipeline_result.organization_id,
            project_id=pipeline_result.project_id,
            rationale=rationale,
            db=db,
        )

        title = f"fix(security): remediate {pipeline_result.updated_finding.rule_id} ({pipeline_result.finding_id[:8]})"
        body = (
            f"## Verified Security Remediation\n"
            f"- Finding ID: `{pipeline_result.finding_id}`\n"
            f"- Lifecycle State: `{pipeline_result.final_state.value}`\n"
            f"- Approved By: `{approved.decided_by_user_id}` (`{approved.approval_id}`)\n"
            f"- Root Cause: {pipeline_result.root_cause.root_cause_summary}\n"
            f"- Verification: {', '.join(pipeline_result.classification.reasons)}\n"
        )
        payload = self.pr_adapter.prepare_pull_request(
            organization_id=pipeline_result.organization_id,
            project_id=pipeline_result.project_id,
            finding_id=pipeline_result.finding_id,
            patch_id=pipeline_result.patch_artifact.patch_id,
            lifecycle_state=pipeline_result.final_state,
            approval=approved,
            repo_owner=repo_owner,
            repo_name=repo_name,
            title=title,
            body=body,
            commit_message=title,
            unified_diff=pipeline_result.patch_artifact.comparison.combined_unified_diff,
            patch_sha256=pipeline_result.patch_artifact.comparison.patch_sha256,
            base_branch=base_branch,
        )
        return approved, payload

    def publish_approved_pr(
        self,
        pipeline_result: RemediationPipelineResult,
        *,
        approval: ApprovalRequest,
        payload: PullRequestPayload,
    ) -> GitHubPrPublishResult:
        """Publish an approved PR through GitHubAppPrAdapter (gated by live_github_writes)."""
        return self.pr_adapter.publish_pull_request(
            payload,
            approval=approval,
            lifecycle_state=pipeline_result.final_state,
        )
