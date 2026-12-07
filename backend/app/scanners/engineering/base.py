"""Base contract and normalization primitives for Engineering Assurance engines E01-E05 (WO-07).

Invariants enforced:
- Every adapter declares engine_id (E01..E05), tool_name, version, declared_inputs,
  capabilities, timeout_seconds, and failure_semantics.
- Live execution is designed for WO-03 DockerSandbox isolation and respects EngineRegistry
  capability gates when a registry is provided or enforced.
- Tool crash, timeout, non-valid exit code, or malformed output ALWAYS normalizes to
  EvidenceState.ERROR (never Pass).
- Unavailable tool or missing prerequisites ALWAYS normalizes to EvidenceState.NOT_VERIFIED
  (never Pass).
- All raw output, snippets, titles, descriptions, errors, and metadata are redacted at the
  parser boundary via app.evidence.schemas.redact_evidence_text / redact_payload.
"""
from __future__ import annotations

import json
import shlex
from abc import ABC, abstractmethod
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

import yaml
from pydantic import BaseModel, ConfigDict, Field

from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.core.tools import find_cli_tool
from app.evidence.normalizers import (
    NormalizedAdapterResult,
    canonicalize_rule_id,
    compute_finding_fingerprint,
    normalize_file_path,
)
from app.evidence.schemas import (
    AuthorizationMetadata,
    CanonicalFinding,
    CanonicalObservation,
    EvidenceReference,
    EvidenceState,
    FindingLifecycleState,
    FindingLocation,
    FindingProvenance,
    RemediationStatusRecord,
    RetentionMetadata,
    VerificationStatusRecord,
    redact_evidence_text,
    redact_payload,
    sha256_hex,
)
from app.execution.engine_registry import EngineRegistry
from app.sandbox.base import SandboxEngine, SandboxUnavailableError
from app.sandbox.docker import DockerSandbox

EngineeringEngineId = Literal["E01", "E02", "E03", "E04", "E05"]

_REPO_ROOT = Path(__file__).resolve().parents[4]
_DEFAULT_TOOLS_LOCK = _REPO_ROOT / "tools.lock"

_ERROR_STATUSES = frozenset({"FAILED", "ERROR", "TIMEOUT", "CRASH", "MALFORMED"})
_UNAVAILABLE_STATUSES = frozenset({"UNAVAILABLE", "NOT_VERIFIED", "MISSING", "DISABLED", "SKIPPED"})

_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "ERROR": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "WARNING": Severity.MEDIUM,
    "WARN": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
    "NOTE": Severity.INFO,
}

_CONFIDENCE_MAP: dict[str, Confidence] = {
    "CONFIRMED": Confidence.CONFIRMED,
    "HIGH": Confidence.HIGH,
    "MEDIUM": Confidence.MEDIUM,
    "LOW": Confidence.LOW,
    "EXPERIMENTAL": Confidence.EXPERIMENTAL,
}


class FailureSemantics(BaseModel):
    """Explicit failure-to-EvidenceState mapping required by WO-07 contract."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    on_crash: EvidenceState = EvidenceState.ERROR
    on_timeout: EvidenceState = EvidenceState.ERROR
    on_malformed_output: EvidenceState = EvidenceState.ERROR
    on_tool_unavailable: EvidenceState = EvidenceState.NOT_VERIFIED
    on_not_applicable: EvidenceState = EvidenceState.NOT_APPLICABLE
    never_pass_on_error_or_missing: Literal[True] = True


class EngineeringAdapterContract(BaseModel):
    """Immutable metadata contract exposed by every E01-E05 adapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    engine_id: EngineeringEngineId
    tool_name: str = Field(..., min_length=1)
    version: str = Field(..., min_length=1)
    declared_inputs: tuple[str, ...] = Field(..., min_length=1)
    capabilities: tuple[str, ...] = Field(..., min_length=1)
    timeout_seconds: int = Field(..., gt=0, le=3600)
    failure_semantics: FailureSemantics = Field(default_factory=FailureSemantics)
    isolation_required: bool = True
    default_tier: EvidenceTier = EvidenceTier.E1_SOURCE_CODE


class EngineeringExecutionResult(BaseModel):
    """Structured raw output captured from a sandboxed or fixture tool execution."""

    model_config = ConfigDict(extra="forbid")

    engine_id: EngineeringEngineId
    tool_name: str
    version: str
    status: Literal[
        "COMPLETED",
        "FAILED",
        "TIMEOUT",
        "UNAVAILABLE",
        "NOT_APPLICABLE",
        "MALFORMED",
    ]
    exit_code: int | None = 0
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    error_message: str | None = None
    execution_ref: str | None = None
    sandbox_backend: str = "docker"
    fallback: bool = False
    raw_payload: Any = None


@lru_cache(maxsize=4)
def load_tools_lock(lock_path: Path | None = None) -> dict[str, Any]:
    """Load and parse tools.lock YAML manifest."""
    target = lock_path or _DEFAULT_TOOLS_LOCK
    if not target.is_file():
        return {"tools": {}}
    loaded = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    if not isinstance(loaded, dict):
        return {"tools": {}}
    return loaded


def get_pinned_tool_spec(tool_key: str, lock_path: Path | None = None) -> dict[str, Any] | None:
    """Return pinned tool metadata from tools.lock if present."""
    tools = load_tools_lock(lock_path).get("tools") or {}
    entry = tools.get(tool_key)
    return dict(entry) if isinstance(entry, dict) else None


def coerce_severity(val: Any, default: Severity = Severity.MEDIUM) -> Severity:
    if isinstance(val, Severity):
        return val
    if val is None:
        return default
    return _SEVERITY_MAP.get(str(val).strip().upper(), default)


def coerce_confidence(val: Any, default: Confidence = Confidence.HIGH) -> Confidence:
    if isinstance(val, Confidence):
        return val
    if val is None:
        return default
    return _CONFIDENCE_MAP.get(str(val).strip().upper(), default)


def iter_repo_files(worktree_dir: Path, extensions: frozenset[str] | None = None) -> list[Path]:
    """Safely walk non-symlink repository files, skipping dependency/build directories."""
    ignored_dirs = {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
    root = worktree_dir.resolve()
    if not root.is_dir():
        return []
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            continue
        try:
            rel_parts = path.relative_to(root).parts
        except ValueError:
            continue
        if any(part in ignored_dirs for part in rel_parts):
            continue
        if path.is_file():
            if extensions is None or path.suffix.lower() in extensions:
                found.append(path)
    return found


class BaseEngineeringAdapter(ABC):
    """Abstract base contract for Engineering Assurance engines E01-E05."""

    engine_id: EngineeringEngineId
    tool_name: str
    tools_lock_key: str = ""
    version: str = "0.0.0"
    declared_inputs: tuple[str, ...] = ("source_tree",)
    capabilities: tuple[str, ...] = ()
    timeout_seconds: int = 120
    failure_semantics: FailureSemantics = FailureSemantics()
    valid_exit_codes: frozenset[int] = frozenset({0, 1})
    default_tier: EvidenceTier = EvidenceTier.E1_SOURCE_CODE
    validation_method: str = "engineering_assurance_adapter"
    requires_external_cli: bool = True
    allows_empty_stdout_on_zero_exit: bool = False
    cli_binary_names: tuple[str, ...] = ()

    def __init__(self, *, lock_path: Path | None = None) -> None:
        key = self.tools_lock_key or self.tool_name
        spec = get_pinned_tool_spec(key, lock_path=lock_path)
        if spec and spec.get("version"):
            self.version = str(spec["version"])
        if spec and isinstance(spec.get("timeout_seconds"), int) and spec["timeout_seconds"] > 0:
            self.timeout_seconds = int(spec["timeout_seconds"])

    def contract(self) -> EngineeringAdapterContract:
        """Return validated adapter contract declaration."""
        return EngineeringAdapterContract(
            engine_id=self.engine_id,
            tool_name=self.tool_name,
            version=self.version,
            declared_inputs=self.declared_inputs,
            capabilities=self.capabilities,
            timeout_seconds=self.timeout_seconds,
            failure_semantics=self.failure_semantics,
            isolation_required=True,
            default_tier=self.default_tier,
        )

    @abstractmethod
    def supports(self, worktree_dir: Path) -> bool:
        """Return True iff the target directory contains inputs applicable to this tool."""

    @abstractmethod
    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        """Build the sandboxed command list for live isolated execution."""

    @abstractmethod
    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        """Parse validated tool output into normalized intermediate finding records.

        Raise ValueError/TypeError/KeyError on malformed output so normalize() maps it to ERROR.
        """

    def is_tool_available(self, sandbox: SandboxEngine | None = None) -> bool:
        """Check whether the sandbox and tool binary/runtime are available."""
        if sandbox is not None:
            try:
                if not sandbox.is_available():
                    return False
            except Exception:
                return False
        if not self.requires_external_cli:
            return True
        if sandbox is not None and sandbox.name != "subprocess-dev":
            # Inside a container image, the sandbox itself supplies the pinned tool unless
            # a host probe explicitly overrides check_cli_tool.
            return True
        candidates = self.cli_binary_names or (self.tool_name,)
        return any(find_cli_tool(name) is not None for name in candidates)

    def run_in_sandbox(
        self,
        worktree_dir: Path,
        *,
        sandbox: SandboxEngine | None = None,
        registry: EngineRegistry | None = None,
        enforce_registry: bool = False,
        context: dict[str, Any] | None = None,
        limits_override: dict[str, Any] | None = None,
    ) -> EngineeringExecutionResult:
        """Execute this engineering engine inside WO-03 sandbox isolation."""
        if enforce_registry or registry is not None:
            reg = registry or EngineRegistry()
            reg.require_active(self.engine_id)

        exec_ref = f"{self.engine_id.lower()}-{self.tool_name}-{uuid4().hex[:12]}"
        if not self.supports(worktree_dir):
            return EngineeringExecutionResult(
                engine_id=self.engine_id,
                tool_name=self.tool_name,
                version=self.version,
                status="NOT_APPLICABLE",
                exit_code=0,
                execution_ref=exec_ref,
                sandbox_backend=sandbox.name if sandbox else "none",
            )

        active_sandbox = sandbox or DockerSandbox()
        try:
            available = self.is_tool_available(active_sandbox)
        except SandboxUnavailableError as exc:
            return EngineeringExecutionResult(
                engine_id=self.engine_id,
                tool_name=self.tool_name,
                version=self.version,
                status="UNAVAILABLE",
                exit_code=None,
                error_message=redact_evidence_text(str(exc)),
                execution_ref=exec_ref,
                sandbox_backend=active_sandbox.name,
            )

        if not available:
            return EngineeringExecutionResult(
                engine_id=self.engine_id,
                tool_name=self.tool_name,
                version=self.version,
                status="UNAVAILABLE",
                exit_code=None,
                error_message=f"Tool '{self.tool_name}' or sandbox '{active_sandbox.name}' unavailable.",
                execution_ref=exec_ref,
                sandbox_backend=active_sandbox.name,
            )

        cmd = self.build_command(worktree_dir, context=context)
        try:
            exit_code, stdout, stderr, duration_ms = active_sandbox.execute(
                cmd,
                worktree_dir,
                timeout_seconds=self.timeout_seconds,
                limits_override=limits_override,
            )
        except TimeoutError as exc:
            return EngineeringExecutionResult(
                engine_id=self.engine_id,
                tool_name=self.tool_name,
                version=self.version,
                status="TIMEOUT",
                exit_code=-1,
                error_message=redact_evidence_text(f"{self.tool_name} timed out: {exc}"),
                execution_ref=exec_ref,
                sandbox_backend=active_sandbox.name,
            )
        except Exception as exc:
            return EngineeringExecutionResult(
                engine_id=self.engine_id,
                tool_name=self.tool_name,
                version=self.version,
                status="FAILED",
                exit_code=-1,
                error_message=redact_evidence_text(f"{self.tool_name} sandbox execution crashed: {exc}"),
                execution_ref=exec_ref,
                sandbox_backend=active_sandbox.name,
            )

        stderr_lower = (stderr or "").lower()
        if exit_code == -1 and ("timed out" in stderr_lower or "timeout" in stderr_lower):
            return EngineeringExecutionResult(
                engine_id=self.engine_id,
                tool_name=self.tool_name,
                version=self.version,
                status="TIMEOUT",
                exit_code=exit_code,
                stdout=redact_evidence_text(stdout),
                stderr=redact_evidence_text(stderr),
                duration_ms=duration_ms,
                error_message=redact_evidence_text(stderr or f"{self.tool_name} execution timed out."),
                execution_ref=exec_ref,
                sandbox_backend=active_sandbox.name,
            )

        if exit_code == 127 or ("command not found" in stderr_lower and exit_code != 0):
            return EngineeringExecutionResult(
                engine_id=self.engine_id,
                tool_name=self.tool_name,
                version=self.version,
                status="UNAVAILABLE",
                exit_code=exit_code,
                stdout=redact_evidence_text(stdout),
                stderr=redact_evidence_text(stderr),
                duration_ms=duration_ms,
                error_message=redact_evidence_text(stderr or f"{self.tool_name} binary not found in sandbox."),
                execution_ref=exec_ref,
                sandbox_backend=active_sandbox.name,
            )

        if exit_code not in self.valid_exit_codes:
            return EngineeringExecutionResult(
                engine_id=self.engine_id,
                tool_name=self.tool_name,
                version=self.version,
                status="FAILED",
                exit_code=exit_code,
                stdout=redact_evidence_text(stdout),
                stderr=redact_evidence_text(stderr),
                duration_ms=duration_ms,
                error_message=redact_evidence_text(
                    stderr or f"{self.tool_name} exited with unexpected code {exit_code}."
                ),
                execution_ref=exec_ref,
                sandbox_backend=active_sandbox.name,
            )

        return EngineeringExecutionResult(
            engine_id=self.engine_id,
            tool_name=self.tool_name,
            version=self.version,
            status="COMPLETED",
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            execution_ref=exec_ref,
            sandbox_backend=active_sandbox.name,
        )

    def _parse_json_or_raw(self, raw_output: Any, *, exit_code: int | None = 0) -> tuple[Any, str | None]:
        """Decode raw string/bytes into JSON when possible; reject None or invalid empty payloads."""
        if raw_output is None:
            return None, f"Missing raw output payload for {self.tool_name}"
        if isinstance(raw_output, bytes):
            raw_output = raw_output.decode("utf-8", errors="replace")
        if isinstance(raw_output, str):
            stripped = raw_output.strip()
            if not stripped:
                if exit_code == 0 and self.allows_empty_stdout_on_zero_exit:
                    return "", None
                return None, f"Empty output payload for {self.tool_name}"
            if stripped.startswith(("{", "[")):
                try:
                    return json.loads(stripped), None
                except json.JSONDecodeError as exc:
                    return None, f"Malformed JSON output for {self.tool_name}: {exc}"
            return raw_output, None
        return raw_output, None

    def normalize(
        self,
        raw_output: Any,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
        exit_code: int | None = 0,
        status: str | None = None,
        error_message: str | None = None,
        engine_available: bool = True,
        applicable: bool = True,
        fallback: bool = False,
        execution_ref: str | None = None,
    ) -> NormalizedAdapterResult:
        """Normalize raw adapter output or EngineeringExecutionResult into CanonicalFindings."""
        status_upper = (status or "").strip().upper()
        stderr = ""

        if isinstance(raw_output, EngineeringExecutionResult):
            status_upper = raw_output.status.upper()
            exit_code = raw_output.exit_code
            error_message = raw_output.error_message or error_message
            fallback = bool(raw_output.fallback or fallback)
            execution_ref = raw_output.execution_ref or execution_ref
            stderr = raw_output.stderr or ""
            payload_source: Any = (
                raw_output.raw_payload if raw_output.raw_payload is not None else raw_output.stdout
            )
            if not payload_source and raw_output.stderr and status_upper == "COMPLETED":
                payload_source = raw_output.stderr
        else:
            payload_source = raw_output

        scrubbed_input = redact_payload(payload_source)
        input_digest = sha256_hex(json.dumps(scrubbed_input, sort_keys=True, default=str))

        provenance = FindingProvenance(
            engine_id=self.engine_id,
            tool_version=f"{self.tool_name}@{self.version}",
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            digest=input_digest,
            validation_method=self.validation_method,
            execution_ref=execution_ref,
            fallback=fallback,
        )

        # 1. Not applicable
        if not applicable or status_upper == "NOT_APPLICABLE":
            return NormalizedAdapterResult(
                adapter=self.tool_name,
                engine_id=self.engine_id,
                engine_version=self.version,
                evidence_state=EvidenceState.NOT_APPLICABLE,
                provenance=provenance,
                applicable_checks=0,
                assessed_checks=0,
                metadata={"tool_name": self.tool_name},
            )

        # 2. Unavailable tool / runtime -> Not Verified, NEVER Pass
        if not engine_available or status_upper in _UNAVAILABLE_STATUSES:
            msg = redact_evidence_text(
                error_message or f"Engineering tool '{self.tool_name}' ({self.engine_id}) unavailable."
            )
            return NormalizedAdapterResult(
                adapter=self.tool_name,
                engine_id=self.engine_id,
                engine_version=self.version,
                evidence_state=EvidenceState.NOT_VERIFIED,
                provenance=provenance,
                errors=[msg],
                applicable_checks=1,
                assessed_checks=0,
                metadata={"tool_name": self.tool_name},
            )

        # 3. Crash / timeout / unexpected exit code -> Error, NEVER Pass
        if (
            status_upper in _ERROR_STATUSES
            or (exit_code is not None and exit_code not in self.valid_exit_codes)
            or (error_message and status_upper not in ("", "COMPLETED", "PASS", "OK"))
        ):
            msg = redact_evidence_text(
                error_message
                or f"Engineering tool '{self.tool_name}' ({self.engine_id}) failed (status={status_upper or 'ERROR'}, exit_code={exit_code})."
            )
            return NormalizedAdapterResult(
                adapter=self.tool_name,
                engine_id=self.engine_id,
                engine_version=self.version,
                evidence_state=EvidenceState.ERROR,
                provenance=provenance,
                errors=[msg],
                applicable_checks=1,
                assessed_checks=0,
                metadata={"tool_name": self.tool_name, "exit_code": exit_code},
            )

        # 4. Parse & validate output schema (malformed -> Error, NEVER Pass)
        parsed, parse_error = self._parse_json_or_raw(payload_source, exit_code=exit_code)
        if parse_error is not None:
            return NormalizedAdapterResult(
                adapter=self.tool_name,
                engine_id=self.engine_id,
                engine_version=self.version,
                evidence_state=EvidenceState.ERROR,
                provenance=provenance,
                errors=[redact_evidence_text(parse_error)],
                applicable_checks=1,
                assessed_checks=0,
                metadata={"tool_name": self.tool_name},
            )

        try:
            records = self._extract_records(parsed, exit_code=exit_code, stderr=redact_evidence_text(stderr))
        except (ValueError, TypeError, KeyError) as exc:
            return NormalizedAdapterResult(
                adapter=self.tool_name,
                engine_id=self.engine_id,
                engine_version=self.version,
                evidence_state=EvidenceState.ERROR,
                provenance=provenance,
                errors=[redact_evidence_text(f"Malformed {self.tool_name} output: {exc}")],
                applicable_checks=1,
                assessed_checks=0,
                metadata={"tool_name": self.tool_name},
            )

        # 5. Materialize CanonicalObservations & CanonicalFindings with parser-boundary redaction
        observations: list[CanonicalObservation] = []
        findings: list[CanonicalFinding] = []
        states_seen: list[EvidenceState] = []

        for rec in records:
            clean_rec = redact_payload(rec)
            rule_id = str(clean_rec.get("rule_id") or f"{self.tool_name}.finding")
            category = str(clean_rec.get("category") or "engineering_assurance")
            cwes = [str(c) for c in (clean_rec.get("cwe_ids") or []) if c]
            controls = sorted(set(cwes + [str(c) for c in (clean_rec.get("compliance_controls") or []) if c]))

            file_path = normalize_file_path(clean_rec.get("file_path")) or "<unknown>"
            start_line = clean_rec.get("start_line")
            end_line = clean_rec.get("end_line")
            if start_line is not None:
                start_line = max(0, int(start_line))
            if end_line is not None:
                end_line = max(start_line or 0, int(end_line))

            location = FindingLocation(
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                symbol=clean_rec.get("symbol"),
            )
            canonical_rule = canonicalize_rule_id(rule_id, cwes, category)
            fingerprint = compute_finding_fingerprint(canonical_rule, asset_id, location)
            snippet = redact_evidence_text(clean_rec.get("snippet") or "")
            rec_state = clean_rec.get("evidence_state") or EvidenceState.FAIL
            if not isinstance(rec_state, EvidenceState):
                rec_state = EvidenceState(rec_state)
            states_seen.append(rec_state)

            ev_id = str(uuid4())
            rec_meta = dict(clean_rec.get("metadata") or {})
            rec_meta.setdefault("tool_name", self.tool_name)
            ev_payload = {
                "evidence_id": ev_id,
                "engine_id": self.engine_id,
                "tool_name": self.tool_name,
                "rule_id": rule_id,
                "location": location.model_dump(),
                "snippet": snippet,
                "metadata": rec_meta,
            }
            ev_digest = sha256_hex(json.dumps(ev_payload, sort_keys=True, default=str))
            ev_ref = EvidenceReference(
                evidence_id=ev_id,
                storage_uri=f"evidence://{organization_id}/{project_id}/{ev_id}",
                artifact_digest_sha256=ev_digest,
                tier=clean_rec.get("tier") or self.default_tier,
                redacted_excerpt=snippet,
            )

            rec_prov = provenance.model_copy(update={"digest": ev_digest})
            severity = coerce_severity(clean_rec.get("severity"))
            confidence = coerce_confidence(clean_rec.get("confidence"))

            obs = CanonicalObservation(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                engine_id=self.engine_id,
                engine_version=f"{self.tool_name}@{self.version}",
                rule_id=rule_id,
                category=category,
                title=str(clean_rec.get("title") or rule_id),
                description=str(clean_rec.get("description") or ""),
                severity=severity,
                confidence=confidence,
                evidence_state=rec_state,
                location=location,
                redacted_snippet=snippet,
                compliance_controls=controls,
                provenance=rec_prov,
                evidence_references=[ev_ref],
                raw_metadata=rec_meta,
            )
            observations.append(obs)

            if rec_state not in (EvidenceState.PASS, EvidenceState.NOT_APPLICABLE):
                finding = CanonicalFinding(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    category=category,
                    title=obs.title,
                    description=obs.description,
                    severity=severity,
                    confidence=confidence,
                    evidence_state=rec_state,
                    validation_state=FindingLifecycleState.DISCOVERED,
                    engine_id=self.engine_id,
                    engine_version=f"{self.tool_name}@{self.version}",
                    rule_id=rule_id,
                    canonical_rule_id=canonical_rule,
                    location=location,
                    evidence_references=[ev_ref],
                    compliance_controls=controls,
                    verification_status=VerificationStatusRecord(
                        status="unverified",
                        method=rec_prov.validation_method,
                    ),
                    remediation_status=RemediationStatusRecord(status="open"),
                    provenance=rec_prov,
                    authorization=AuthorizationMetadata(
                        organization_id=organization_id,
                        project_id=project_id,
                    ),
                    retention=RetentionMetadata(),
                    fingerprint=fingerprint,
                    raw_artifact_digest=ev_digest,
                )
                findings.append(finding)

        if not records:
            overall_state = EvidenceState.NOT_VERIFIED if fallback else EvidenceState.PASS
        elif EvidenceState.ERROR in states_seen:
            overall_state = EvidenceState.ERROR
        elif EvidenceState.FAIL in states_seen:
            overall_state = EvidenceState.FAIL
        elif EvidenceState.POTENTIAL_GAP in states_seen:
            overall_state = EvidenceState.POTENTIAL_GAP
        elif EvidenceState.NOT_VERIFIED in states_seen:
            overall_state = EvidenceState.NOT_VERIFIED
        elif EvidenceState.UPCOMING in states_seen:
            overall_state = EvidenceState.UPCOMING
        elif all(s == EvidenceState.NOT_APPLICABLE for s in states_seen):
            overall_state = EvidenceState.NOT_APPLICABLE
        else:
            overall_state = EvidenceState.NOT_VERIFIED if fallback else EvidenceState.PASS

        return NormalizedAdapterResult(
            adapter=self.tool_name,
            engine_id=self.engine_id,
            engine_version=self.version,
            evidence_state=overall_state,
            observations=observations,
            findings=findings,
            provenance=provenance,
            applicable_checks=max(1, len(records)),
            assessed_checks=(
                0 if overall_state in (EvidenceState.ERROR, EvidenceState.NOT_VERIFIED) else max(1, len(records))
            ),
            metadata={"tool_name": self.tool_name, "command_hint": shlex.join(self.build_command(Path(".")))},
        )
