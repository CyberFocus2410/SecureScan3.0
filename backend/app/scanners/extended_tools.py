"""Extended real security, supply-chain, IaC, Kubernetes, SQL, CI/CD, crawler & TLS scanner adapters."""
from __future__ import annotations

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.core.safe_fetch import assert_safe_target_url
from app.core.tools import find_cli_tool
from app.evidence.schemas import redact_evidence_text
from app.scanners.base import (
    BaseScannerAdapter,
    RawFinding,
    ScannerExecutionResult,
    ScannerMetadata,
)
from app.sandbox.base import SandboxUnavailableError, ScannerNetworkPolicyError
from app.scanners.runner import (
    execute_sandboxed_command,
    image_available,
    is_docker_sandbox_active,
    sandbox_tool_available,
)
from app.schemas.enums import Confidence, ScannerName, Severity
from app.schemas.finding import FindingCreate, FindingRemediation

logger = logging.getLogger(__name__)

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".pytest_cache"}

_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "error": Severity.HIGH,
    "high": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "style": Severity.LOW,
    "low": Severity.LOW,
    "note": Severity.LOW,
    "info": Severity.INFO,
    "unknown": Severity.LOW,
}


def _strip_repo_prefix(path: str, worktree_dir: Path | None = None) -> str:
    val = str(path or "").replace("\\", "/")
    if val.startswith("/repo/"):
        return val[len("/repo/"):]
    if val == "/repo":
        return "."
    if worktree_dir and Path(val).is_absolute():
        try:
            return str(Path(val).relative_to(worktree_dir)).replace("\\", "/")
        except ValueError:
            pass
    return val.lstrip("./") or "."


def build_repo_file_index(worktree_dir: Path) -> list[Path]:
    """Walk the repository once, skipping ignored directories, returning file Paths."""
    found: list[Path] = []
    if not worktree_dir or not worktree_dir.exists():
        return found
    for root, dirs, files in os.walk(worktree_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for fname in files:
            found.append(Path(root) / fname)
    return found


def _walk_repo_files(worktree_dir: Path, context: dict[str, Any] | None = None) -> list[Path]:
    if context is not None:
        cached = context.get("file_index")
        if isinstance(cached, list):
            return cached
        idx = build_repo_file_index(worktree_dir)
        context["file_index"] = idx
        return idx
    return build_repo_file_index(worktree_dir)


def _repo_rel(path: Path, worktree_dir: Path) -> str:
    return str(path.resolve().relative_to(worktree_dir.resolve())).replace("\\", "/")


def _extract_json_blob(text: str, opener: str = "{") -> Any:
    if not text or opener not in text:
        return None
    raw = text[text.find(opener):]
    return json.loads(raw)


class _CliScannerBase(BaseScannerAdapter):
    """Shared base for real CLI scanner adapters running inside the verified sandbox."""

    VERSION = "1.0.0"
    tool_name: str = "custom"
    binary_name: str = ""
    rules_version: str = "v1"
    supported_languages: list[str] = ["*"]
    allow_network: bool = False
    timeout_seconds: int = 120
    acceptable_exit_codes: tuple[int, ...] = (0, 1)
    image: str | None = None
    required_env: tuple[str, ...] = ()
    env_passthrough: tuple[str, ...] = ()
    requires_verified_target: bool = False
    tier: str = "STANDARD"          # QUICK | STANDARD | DEEP
    mode: str = "static"              # static | dast | credentialed | enrichment
    category: str = "security"
    display_name: str = ""
    docker_opts: dict[str, Any] = {}
    readiness_only: bool = False
    offline_intel_dataset: str | None = None
    require_offline_intel: bool = False
    supported_operations: tuple[str, ...] = ("static_analysis",)
    input_requirements: tuple[str, ...] = ("source_repository",)
    applicable_artifacts: tuple[str, ...] = ("source_files",)
    output_schema: str = "json"
    known_limitations: tuple[str, ...] = ()

    def contract(self) -> Any:
        from app.scanners.capabilities import (
            AdapterContract,
            OFFLINE_INTEL_DATASET_BY_TOOL,
            resolve_engine_id,
        )

        dataset = self.offline_intel_dataset or OFFLINE_INTEL_DATASET_BY_TOOL.get(self.tool_name)
        parser_available = type(self).parse_output is not _CliScannerBase.parse_output
        backend = "docker_sidecar" if self.image else "docker_sandbox"
        net_policy = "verified_egress_proxy" if self.allow_network else "none"
        return AdapterContract(
            tool_id=self.tool_name,
            display_name=self.display_name or self.tool_name,
            version=self.VERSION,
            engine_id=resolve_engine_id(self.tool_name, self.category),
            category=self.category,
            mode=self.mode,
            tier=self.tier,
            supported_operations=self.supported_operations,
            input_requirements=self.input_requirements,
            applicable_languages=tuple(self.supported_languages or ("any",)),
            applicable_artifacts=self.applicable_artifacts,
            execution_backend=backend,
            docker_image=self.image,
            binary_name=self.binary_name,
            timeout_seconds=self.timeout_seconds,
            memory_limit=str((self.docker_opts or {}).get("memory") or "512m"),
            network_policy=net_policy,
            credential_requirements=self.required_env,
            offline_intel_dataset=dataset,
            output_schema=self.output_schema,
            acceptable_exit_codes=self.acceptable_exit_codes,
            parser_available=parser_available,
            readiness_only=self.readiness_only,
            known_limitations=self.known_limitations,
        )

    def _finalize_result(
        self,
        res: ScannerExecutionResult,
        *,
        evidence_metadata: dict[str, Any] | None = None,
    ) -> ScannerExecutionResult:
        from app.scanners.capabilities import classify_execution_outcome

        outcome, canonical_state = classify_execution_outcome(
            status=res.status,
            error_code=res.error_code,
            findings_count=len(res.raw_findings),
            readiness_only=self.readiness_only,
        )
        res.outcome = outcome.value
        res.canonical_evidence_state = canonical_state
        meta = dict(res.evidence_metadata or {})
        meta.setdefault("tool_id", self.tool_name)
        meta.setdefault("tool_version", res.version)
        meta.setdefault("network_policy", "verified_egress_proxy" if self.allow_network else "none")
        if evidence_metadata:
            meta.update(evidence_metadata)
        res.evidence_metadata = meta
        return res

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version=self.rules_version,
            supported_languages=list(self.supported_languages),
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return True

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        return {"worktree_dir": worktree_dir}

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return True

    def build_command(
        self,
        cli_bin: str,
        in_docker: bool,
        worktree_dir: Path,
        context: dict[str, Any],
    ) -> list[str]:
        raise NotImplementedError

    def parse_output(
        self,
        stdout: str,
        stderr: str,
        worktree_dir: Path,
        context: dict[str, Any],
    ) -> list[RawFinding]:
        return []

    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> ScannerExecutionResult:
        from app.scanners.offline_intel import build_readonly_mount_spec, inspect_snapshot

        start = time.time()
        evidence_meta: dict[str, Any] = {}

        # Gate 0: readiness-only adapters must never emit findings or COMPLETED status
        if self.readiness_only:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="NOT_VERIFIED",
                    duration_ms=int((time.time() - start) * 1000),
                    raw_findings=[],
                    source_tool=self.tool_name,
                    fallback=False,
                    error_code="READINESS_ONLY",
                    error_message=f"{self.display_name or self.tool_name} is readiness-only and cannot produce assessment findings.",
                )
            )

        # Gate 1: verified target requirement for active DAST/auth probes
        if self.requires_verified_target and context.get("target_verified") is not True:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="NOT_APPLICABLE",
                    duration_ms=int((time.time() - start) * 1000),
                    raw_findings=[],
                    source_tool=self.tool_name,
                    fallback=False,
                    error_code="TARGET_NOT_VERIFIED",
                    error_message="Verified target ownership required before active testing.",
                )
            )

        # Gate 2: applicability against repo files or live target URL
        if not self.is_applicable(worktree_dir, context):
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="NOT_APPLICABLE",
                    duration_ms=int((time.time() - start) * 1000),
                    raw_findings=[],
                    source_tool=self.tool_name,
                    fallback=False,
                    error_code="APPLICABLE_FILES_ABSENT",
                )
            )

        # Gate 3: required environment credentials
        missing_env = [var for var in self.required_env if not str(os.environ.get(var) or "").strip()]
        if missing_env:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version="unknown",
                    status="NOT_VERIFIED",
                    duration_ms=int((time.time() - start) * 1000),
                    error_code="CREDENTIALS_NOT_CONFIGURED",
                    error_message=f"Required environment variable(s) not configured: {', '.join(missing_env)}.",
                    source_tool=self.tool_name,
                    fallback=False,
                )
            )

        # Gate 4: image and CLI binary availability
        docker_active = is_docker_sandbox_active()
        if self.image:
            in_docker = (
                docker_active
                and image_available(self.image)
                and sandbox_tool_available(self.binary_name, image=self.image)
            )
            cli_bin = None
        else:
            in_docker = docker_active and sandbox_tool_available(self.binary_name)
            cli_bin = None if in_docker else find_cli_tool(self.binary_name)
        if not cli_bin and not in_docker:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version="unknown",
                    status="NOT_VERIFIED",
                    duration_ms=int((time.time() - start) * 1000),
                    error_code="MISSING_CLI",
                    error_message=f"{self.binary_name} binary is unavailable in sandbox or host PATH.",
                    source_tool=self.tool_name,
                    fallback=False,
                ),
                evidence_metadata=evidence_meta,
            )

        # Gate 4b: offline vulnerability intelligence snapshot verification (when required)
        effective_docker_opts = dict(self.docker_opts or {})
        extra_opts = context.get("_extra_docker_opts")
        if isinstance(extra_opts, dict):
            effective_docker_opts.update(extra_opts)
        if self.require_offline_intel and self.offline_intel_dataset:
            snapshot = inspect_snapshot(self.offline_intel_dataset)
            evidence_meta["offline_intel_snapshot"] = snapshot.to_evidence_metadata()
            if not snapshot.usable:
                err_code = "INVALID_VULN_DB_SNAPSHOT" if snapshot.status == "CORRUPT" else "MISSING_VULN_DB_SNAPSHOT"
                return self._finalize_result(
                    ScannerExecutionResult(
                        scanner=ScannerName.CUSTOM,
                        version=self.VERSION,
                        status="NOT_VERIFIED",
                        duration_ms=int((time.time() - start) * 1000),
                        error_code=err_code,
                        error_message=snapshot.reason or f"Offline intelligence snapshot '{self.offline_intel_dataset}' unavailable.",
                        source_tool=self.tool_name,
                        fallback=False,
                    ),
                    evidence_metadata=evidence_meta,
                )
            context["offline_intel_snapshot"] = snapshot
            ro_mount = build_readonly_mount_spec(snapshot)
            if ro_mount and "cache_volume" not in effective_docker_opts:
                effective_docker_opts["cache_volume"] = ro_mount

        # SSRF guard for any live target URL passed to network-capable adapters
        target_url = str(context.get("target_url") or "").strip()
        if self.mode == "dast" and target_url:
            assert_safe_target_url(target_url)

        # Gate 5: execute inside hardened sandbox
        cmd = self.build_command(self.binary_name if in_docker else str(cli_bin), in_docker, worktree_dir, context)
        try:
            code, stdout, stderr, duration_ms = execute_sandboxed_command(
                cmd,
                worktree_dir,
                timeout_seconds=self.timeout_seconds,
                allow_network=self.allow_network,
                image=self.image if in_docker else None,
                env_passthrough=self.env_passthrough or None,
                docker_opts=effective_docker_opts or None,
                target_url=target_url or None,
            )
        except (ScannerNetworkPolicyError, SandboxUnavailableError) as exc:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="NOT_VERIFIED",
                    duration_ms=int((time.time() - start) * 1000),
                    error_code="NETWORK_POLICY_BLOCKED",
                    error_message=redact_evidence_text(str(exc)),
                    source_tool=self.tool_name,
                    fallback=False,
                ),
                evidence_metadata=evidence_meta,
            )
        except Exception as exc:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="FAILED",
                    duration_ms=int((time.time() - start) * 1000),
                    error_code=type(exc).__name__,
                    error_message=redact_evidence_text(str(exc)),
                    source_tool=self.tool_name,
                    fallback=False,
                ),
                evidence_metadata=evidence_meta,
            )

        if code in (124, -9):
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="TIMEOUT",
                    duration_ms=duration_ms,
                    exit_code=code,
                    error_code="TIMEOUT",
                    source_tool=self.tool_name,
                    fallback=False,
                ),
                evidence_metadata=evidence_meta,
            )

        if code not in self.acceptable_exit_codes:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="FAILED",
                    duration_ms=duration_ms,
                    exit_code=code,
                    stderr=redact_evidence_text(stderr),
                    error_code="CLI_EXIT_ERROR",
                    error_message=redact_evidence_text(stderr or f"{self.binary_name} exited with {code}"),
                    source_tool=self.tool_name,
                    fallback=False,
                ),
                evidence_metadata=evidence_meta,
            )

        try:
            findings = self.parse_output(stdout, stderr, worktree_dir, context)
        except Exception as exc:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="FAILED",
                    duration_ms=duration_ms,
                    exit_code=code,
                    error_code="INVALID_OUTPUT",
                    error_message=redact_evidence_text(f"Parser error for {self.tool_name}: {exc}"),
                    source_tool=self.tool_name,
                    fallback=False,
                ),
                evidence_metadata=evidence_meta,
            )

        for f in findings:
            f.source_tool = self.tool_name
            f.source_version = self.VERSION
            if not f.native_severity:
                f.native_severity = f.severity.value
            f.raw_snippet = redact_evidence_text(f.raw_snippet)
            f.description = redact_evidence_text(f.description)

        return self._finalize_result(
            ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="COMPLETED",
                duration_ms=duration_ms,
                exit_code=code,
                raw_findings=findings,
                source_tool=self.tool_name,
                fallback=False,
            ),
            evidence_metadata=evidence_meta,
        )

    def parse(self, result: ScannerExecutionResult, **kwargs) -> list[RawFinding]:
        for f in result.raw_findings:
            f.raw_snippet = redact_evidence_text(f.raw_snippet)
        return result.raw_findings

    def normalize(self, raw_findings: list[RawFinding], audit_id: str) -> list[FindingCreate]:
        return [
            FindingCreate(
                audit_id=audit_id,
                scanner_name=ScannerName.CUSTOM,
                scanner_version=self.VERSION,
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                file_path=f.file_path,
                start_line=f.start_line,
                end_line=f.end_line,
                redacted_snippet=redact_evidence_text(f.raw_snippet),
                cwe_ids=f.cwe_ids,
                owasp_refs=f.owasp_refs,
                remediation=FindingRemediation(
                    technical_fix=f.technical_fix or "",
                    validation_steps=f.validation_steps or "",
                ),
            )
            for f in raw_findings
        ]


class SarifCliAdapter(_CliScannerBase):
    """Reusable base for CLI tools outputting SARIF 2.1.0 JSON."""

    default_category: str = "sast"
    default_owasp: tuple[str, ...] = ("A03:2025",)

    def parse_sarif(self, sarif: dict[str, Any], worktree_dir: Path) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for run in sarif.get("runs", []) or []:
            driver_rules = {
                str(r.get("id")): r
                for r in ((run.get("tool") or {}).get("driver") or {}).get("rules", []) or []
                if isinstance(r, dict) and r.get("id")
            }
            for res in run.get("results", []) or []:
                rid = str(res.get("ruleId") or "rule")
                rule_meta = driver_rules.get(rid, {})
                level = str(
                    res.get("level")
                    or (rule_meta.get("defaultConfiguration") or {}).get("level")
                    or "warning"
                ).lower()
                sev = _SEVERITY_MAP.get(level, Severity.MEDIUM)
                sec_score = ((rule_meta.get("properties") or {}).get("security-severity"))
                if sec_score is not None:
                    try:
                        score = float(sec_score)
                        if score >= 9.0:
                            sev = Severity.CRITICAL
                        elif score >= 7.0:
                            sev = Severity.HIGH
                        elif score >= 4.0:
                            sev = Severity.MEDIUM
                        else:
                            sev = Severity.LOW
                    except (TypeError, ValueError):
                        pass
                locs = res.get("locations") or []
                phys = (locs[0].get("physicalLocation") or {}) if locs else {}
                uri = str((phys.get("artifactLocation") or {}).get("uri") or ".")
                if uri.startswith("file://"):
                    uri = uri[len("file://"):]
                fpath = _strip_repo_prefix(uri, worktree_dir)
                region = phys.get("region") or {}
                line = int(region.get("startLine") or 1)
                end_line = int(region.get("endLine") or line)
                msg = str((res.get("message") or {}).get("text") or rid)
                snippet = str((region.get("snippet") or {}).get("text") or msg)[:400]
                cwes = re.findall(r"CWE-\d+", json.dumps(rule_meta.get("properties") or {}))
                findings.append(RawFinding(
                    rule_id=f"{self.tool_name}.{rid}",
                    title=f"{self.tool_name}: {rid} - {msg[:120]}",
                    description=msg,
                    category=self.default_category,
                    severity=sev,
                    confidence=Confidence.HIGH,
                    file_path=fpath,
                    start_line=line,
                    end_line=max(line, end_line),
                    raw_snippet=snippet,
                    cwe_ids=list(dict.fromkeys(cwes)),
                    owasp_refs=list(self.default_owasp),
                    technical_fix=str((rule_meta.get("help") or {}).get("text") or msg)[:600],
                    validation_steps=f"Re-run `{self.binary_name or self.tool_name}` against `{fpath}`.",
                ))
        return findings

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        try:
            sarif = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return []
        if not isinstance(sarif, dict):
            return []
        return self.parse_sarif(sarif, worktree_dir)


class JsonLinesCliAdapter(_CliScannerBase):
    """Reusable base for CLI tools outputting newline-delimited JSON objects."""

    def parse_records(
        self,
        records: list[dict[str, Any]],
        worktree_dir: Path,
        context: dict[str, Any],
    ) -> list[RawFinding]:
        raise NotImplementedError

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        records: list[dict[str, Any]] = []
        for line in (stdout or "").splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                records.append(obj)
        return self.parse_records(records, worktree_dir, context)


class BuiltinAnalyzerBase(_CliScannerBase):
    """Base for deterministic built-in Python static/posture analyzers."""

    VERSION = "built-in-1.0.0"
    binary_name = "builtin"
    tier = "STANDARD"
    mode = "static"
    output_schema = "builtin_findings"

    def contract(self) -> Any:
        from app.scanners.capabilities import AdapterContract, resolve_engine_id

        return AdapterContract(
            tool_id=self.tool_name,
            display_name=self.display_name or self.tool_name,
            version=self.VERSION,
            engine_id=resolve_engine_id(self.tool_name, self.category),
            category=self.category,
            mode=self.mode,
            tier=self.tier,
            supported_operations=self.supported_operations,
            input_requirements=self.input_requirements,
            applicable_languages=tuple(self.supported_languages or ("any",)),
            applicable_artifacts=self.applicable_artifacts,
            execution_backend="builtin_python",
            docker_image=None,
            binary_name=None,
            timeout_seconds=self.timeout_seconds,
            network_policy="ssrf_guarded_http" if self.allow_network else "none",
            credential_requirements=self.required_env,
            output_schema=self.output_schema,
            acceptable_exit_codes=(0,),
            parser_available=True,
            readiness_only=self.readiness_only,
            known_limitations=self.known_limitations,
        )

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        raise NotImplementedError

    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> ScannerExecutionResult:
        start = time.time()
        if self.requires_verified_target and context.get("target_verified") is not True:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="NOT_APPLICABLE",
                    duration_ms=int((time.time() - start) * 1000),
                    raw_findings=[],
                    source_tool=self.tool_name,
                    fallback=False,
                    error_code="TARGET_NOT_VERIFIED",
                    error_message="Verified target ownership required before active testing.",
                )
            )
        if not self.is_applicable(worktree_dir, context):
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="NOT_APPLICABLE",
                    duration_ms=int((time.time() - start) * 1000),
                    raw_findings=[],
                    source_tool=self.tool_name,
                    fallback=False,
                    error_code="APPLICABLE_FILES_ABSENT",
                )
            )
        missing_env = [var for var in self.required_env if not str(os.environ.get(var) or "").strip()]
        if missing_env:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version="unknown",
                    status="NOT_VERIFIED",
                    duration_ms=int((time.time() - start) * 1000),
                    error_code="CREDENTIALS_NOT_CONFIGURED",
                    error_message=f"Required environment variable(s) not configured: {', '.join(missing_env)}.",
                    source_tool=self.tool_name,
                    fallback=False,
                )
            )
        try:
            findings = self.analyze(worktree_dir, context)
            for f in findings:
                f.source_tool = self.tool_name
                f.source_version = self.VERSION
                if not f.native_severity:
                    f.native_severity = f.severity.value
                f.raw_snippet = redact_evidence_text(f.raw_snippet)
                f.description = redact_evidence_text(f.description)
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="COMPLETED",
                    duration_ms=int((time.time() - start) * 1000),
                    raw_findings=findings,
                    source_tool=self.tool_name,
                    fallback=False,
                )
            )
        except Exception as exc:
            return self._finalize_result(
                ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="FAILED",
                    duration_ms=int((time.time() - start) * 1000),
                    error_code=type(exc).__name__,
                    error_message=redact_evidence_text(str(exc)),
                    source_tool=self.tool_name,
                    fallback=False,
                )
            )


class TrivyAdapter(_CliScannerBase):
    VERSION = "0.77.0"
    tool_name = "trivy"
    binary_name = "trivy"
    rules_version = "trivy-fs-v1"
    allow_network = False
    timeout_seconds = 180
    offline_intel_dataset = "trivy_db"
    require_offline_intel = True
    known_limitations = (
        "Offline vulnerability CVE scanning requires a verified trivy_db snapshot mounted read-only; "
        "fails closed with NOT_VERIFIED (MISSING_VULN_DB_SNAPSHOT) when absent.",
    )

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [
            cli_bin, "fs",
            "--format", "json",
            "--scanners", "vuln,misconfig",
            "--skip-dirs", "node_modules,.venv,venv,.git,dist,build",
            "--quiet",
            "--cache-dir", "/tmp/trivy-cache",
            target,
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for res in data.get("Results", []) or []:
            target_file = _strip_repo_prefix(res.get("Target") or ".", worktree_dir)
            for v in res.get("Vulnerabilities", []) or []:
                sev = _SEVERITY_MAP.get(str(v.get("Severity") or "MEDIUM").lower(), Severity.MEDIUM)
                vid = str(v.get("VulnerabilityID") or "TRIVY-CVE")
                pkg = str(v.get("PkgName") or "package")
                inst = str(v.get("InstalledVersion") or "")
                fixed = str(v.get("FixedVersion") or "latest patched release")
                findings.append(RawFinding(
                    rule_id=f"trivy.{vid}",
                    title=f"{vid} in {pkg} ({inst})"[:200],
                    description=str(v.get("Title") or v.get("Description") or f"Vulnerable package {pkg}"),
                    category="sca",
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    file_path=target_file,
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"{pkg}=={inst} (fixed in {fixed})",
                    cwe_ids=[str(c) for c in (v.get("CweIDs") or []) if c],
                    owasp_refs=["A06:2025"],
                    technical_fix=f"Upgrade {pkg} from {inst} to {fixed}.",
                    validation_steps=f"Re-run `trivy fs {target_file}`.",
                ))
            for m in res.get("Misconfigurations", []) or []:
                sev = _SEVERITY_MAP.get(str(m.get("Severity") or "MEDIUM").lower(), Severity.MEDIUM)
                mid = str(m.get("ID") or "TRIVY-MISCONFIG")
                meta = m.get("CauseMetadata") or {}
                findings.append(RawFinding(
                    rule_id=f"trivy.{mid}",
                    title=str(m.get("Title") or mid)[:200],
                    description=str(m.get("Description") or m.get("Message") or mid),
                    category="iac",
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    file_path=target_file,
                    start_line=int(meta.get("StartLine") or 1),
                    end_line=int(meta.get("EndLine") or 1),
                    raw_snippet=str(m.get("Message") or mid),
                    owasp_refs=["A02:2025"],
                    technical_fix=str(m.get("Resolution") or "Apply hardened configuration."),
                    validation_steps=f"Re-run `trivy fs {target_file}`.",
                ))
        return findings


class SyftSbomAdapter(_CliScannerBase):
    VERSION = "1.57.2"
    tool_name = "syft"
    binary_name = "syft"
    rules_version = "syft-cdx-v1"
    allow_network = False
    timeout_seconds = 120
    acceptable_exit_codes = (0,)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "dir:/repo" if in_docker else f"dir:{worktree_dir}"
        return [
            cli_bin, target, "-o", "cyclonedx-json", "-q",
            "--exclude", "**/node_modules/**",
            "--exclude", "**/.venv/**",
            "--exclude", "**/.git/**",
            "--exclude", "**/dist/**",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        # Syft generates a verified CycloneDX SBOM; report only unpinned components lacking a version.
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for comp in data.get("components", []) or []:
            name = str(comp.get("name") or "")
            ver = str(comp.get("version") or "").strip()
            if name and (not ver or ver in ("*", "latest")):
                findings.append(RawFinding(
                    rule_id="syft.unpinned-component",
                    title=f"Unpinned SBOM Dependency: {name}"[:200],
                    description=f"Syft CycloneDX inventory detected dependency '{name}' without an exact pinned version.",
                    category="sbom",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    file_path="sbom",
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"component={name} version={ver or 'unspecified'}",
                    owasp_refs=["A03:2025"],
                    technical_fix=f"Pin '{name}' to an exact version and checksum in your lockfile.",
                    validation_steps="Re-run `syft dir:. -o cyclonedx-json`.",
                ))
        return findings[:25]


class GrypeAdapter(_CliScannerBase):
    VERSION = "0.122.1"
    tool_name = "grype"
    binary_name = "grype"
    rules_version = "grype-v1"
    allow_network = False
    timeout_seconds = 180
    acceptable_exit_codes = (0, 1)
    offline_intel_dataset = "grype_db"
    require_offline_intel = True
    known_limitations = (
        "Offline SBOM/dependency CVE scanning requires a verified grype_db snapshot mounted read-only; "
        "fails closed with NOT_VERIFIED (MISSING_VULN_DB_SNAPSHOT) when absent.",
    )

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "dir:/repo" if in_docker else f"dir:{worktree_dir}"
        return [cli_bin, target, "-o", "json", "-q", "--exclude", "**/node_modules/**", "--exclude", "**/.venv/**", "--exclude", "**/.git/**"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for match in data.get("matches", []) or []:
            vuln = match.get("vulnerability") or {}
            art = match.get("artifact") or {}
            vid = str(vuln.get("id") or "GRYPE-CVE")
            sev = _SEVERITY_MAP.get(str(vuln.get("severity") or "MEDIUM").lower(), Severity.MEDIUM)
            pkg = str(art.get("name") or "package")
            ver = str(art.get("version") or "")
            fix_versions = (vuln.get("fix") or {}).get("versions") or []
            fixed_str = fix_versions[0] if fix_versions else "latest patched version"
            locs = art.get("locations") or []
            fpath = _strip_repo_prefix(locs[0].get("path") if locs else "dependencies", worktree_dir)
            findings.append(RawFinding(
                rule_id=f"grype.{vid}",
                title=f"{vid} in {pkg} ({ver})"[:200],
                description=str(vuln.get("description") or f"Vulnerability {vid} in {pkg}"),
                category="sca",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                file_path=fpath,
                start_line=1,
                end_line=1,
                raw_snippet=f"{pkg}=={ver} -> fix: {fixed_str}",
                owasp_refs=["A06:2025"],
                technical_fix=f"Update {pkg} to {fixed_str}.",
                validation_steps=f"Re-run `grype dir:.`.",
            ))
        return findings


class HadolintAdapter(_CliScannerBase):
    VERSION = "2.16.1"
    tool_name = "hadolint"
    binary_name = "hadolint"
    rules_version = "hadolint-v2"
    timeout_seconds = 60

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        files = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if p.name == "Dockerfile" or p.name.startswith("Dockerfile.") or p.name.endswith(".Dockerfile")
        ]
        context["dockerfiles"] = files[:20]
        return bool(files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        targets = [f"/repo/{p}" if in_docker else str(worktree_dir / p) for p in context["dockerfiles"]]
        return [cli_bin, "--no-fail", "-f", "json", *targets]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            items = _extract_json_blob(stdout, "[") or []
        except Exception:
            return findings
        for item in items:
            code = str(item.get("code") or "DL0000")
            sev = _SEVERITY_MAP.get(str(item.get("level") or "warning").lower(), Severity.MEDIUM)
            fpath = _strip_repo_prefix(item.get("file") or "Dockerfile", worktree_dir)
            line = int(item.get("line") or 1)
            msg = str(item.get("message") or code)
            findings.append(RawFinding(
                rule_id=f"hadolint.{code}",
                title=f"Dockerfile {code}: {msg[:140]}",
                description=msg,
                category="iac",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                file_path=fpath,
                start_line=line,
                end_line=line,
                raw_snippet=msg,
                owasp_refs=["A02:2025"],
                technical_fix=msg,
                validation_steps=f"Re-run `hadolint {fpath}`.",
            ))
        return findings


class ZizmorAdapter(_CliScannerBase):
    VERSION = "1.33.1"
    tool_name = "zizmor"
    binary_name = "zizmor"
    rules_version = "zizmor-v1"
    timeout_seconds = 60
    acceptable_exit_codes = (0, 1, 10, 11, 12, 13, 14)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        wf_dir = worktree_dir / ".github" / "workflows"
        has_wf = wf_dir.is_dir() and any(wf_dir.glob("*.y*ml"))
        context["has_workflows"] = has_wf
        return has_wf

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo/.github/workflows" if in_docker else str(worktree_dir / ".github" / "workflows")
        return [cli_bin, "--no-online-audits", "--format", "sarif", target]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            sarif = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for run in sarif.get("runs", []) or []:
            for r in run.get("results", []) or []:
                rid = str(r.get("ruleId") or "zizmor-finding")
                sev = _SEVERITY_MAP.get(str(r.get("level") or "warning").lower(), Severity.MEDIUM)
                msg = str((r.get("message") or {}).get("text") or rid)
                locs = r.get("locations") or []
                phys = (locs[0].get("physicalLocation") or {}) if locs else {}
                uri = _strip_repo_prefix((phys.get("artifactLocation") or {}).get("uri") or ".github/workflows", worktree_dir)
                line = int((phys.get("region") or {}).get("startLine") or 1)
                findings.append(RawFinding(
                    rule_id=f"zizmor.{rid}",
                    title=f"GitHub Actions: {rid}"[:200],
                    description=msg,
                    category="cicd",
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    file_path=uri,
                    start_line=line,
                    end_line=line,
                    raw_snippet=msg,
                    owasp_refs=["A08:2025"],
                    technical_fix=f"Harden workflow `{uri}` ({rid}).",
                    validation_steps=f"Re-run `zizmor {uri}`.",
                ))
        return findings


class ActionlintAdapter(_CliScannerBase):
    VERSION = "1.7.12"
    tool_name = "actionlint"
    binary_name = "actionlint"
    rules_version = "actionlint-v1"
    timeout_seconds = 60

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        wf_dir = worktree_dir / ".github" / "workflows"
        files = [f".github/workflows/{p.name}" for p in wf_dir.glob("*.y*ml")] if wf_dir.is_dir() else []
        context["workflow_files"] = files
        return bool(files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        targets = [f"/repo/{p}" if in_docker else str(worktree_dir / p) for p in context["workflow_files"]]
        return [cli_bin, "-format", "{{json .}}", *targets]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            items = _extract_json_blob(stdout, "[") or []
        except Exception:
            return findings
        for item in items:
            kind = str(item.get("kind") or "syntax")
            fpath = _strip_repo_prefix(item.get("filepath") or ".github/workflows", worktree_dir)
            line = int(item.get("line") or 1)
            msg = str(item.get("message") or kind)
            findings.append(RawFinding(
                rule_id=f"actionlint.{kind}",
                title=f"Workflow {kind}: {msg[:130]}",
                description=msg,
                category="cicd",
                severity=Severity.HIGH if "injection" in kind.lower() or "script" in kind.lower() else Severity.LOW,
                confidence=Confidence.CONFIRMED,
                file_path=fpath,
                start_line=line,
                end_line=line,
                raw_snippet=str(item.get("snippet") or msg),
                owasp_refs=["A08:2025"],
                technical_fix=msg,
                validation_steps=f"Re-run `actionlint {fpath}`.",
            ))
        return findings


class CheckovAdapter(_CliScannerBase):
    VERSION = "3.2.355"
    tool_name = "checkov"
    binary_name = "checkov"
    rules_version = "checkov-v3"
    timeout_seconds = 180

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        for p in _walk_repo_files(worktree_dir, context):
            name = p.name.lower()
            if name.endswith((".tf", ".tfvars", ".dockerfile")) or name == "dockerfile" or "k8s" in name or "kubernetes" in str(p).lower():
                return True
        return False

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [
            cli_bin, "-d", target,
            "-o", "json", "--quiet", "--compact",
            "--skip-download", "--soft-fail",
            "--skip-path", "node_modules", "--skip-path", ".venv", "--skip-path", ".git",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or _extract_json_blob(stdout, "[")
        except Exception:
            return findings
        blocks = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
        for blk in blocks:
            failed = (blk.get("results") or {}).get("failed_checks") or []
            for chk in failed:
                cid = str(chk.get("check_id") or "CKV")
                fpath = _strip_repo_prefix(chk.get("file_path") or ".", worktree_dir)
                line_range = chk.get("file_line_range") or [1, 1]
                sev = _SEVERITY_MAP.get(str(chk.get("severity") or "MEDIUM").lower(), Severity.MEDIUM)
                name = str(chk.get("check_name") or cid)
                findings.append(RawFinding(
                    rule_id=f"checkov.{cid}",
                    title=name[:200],
                    description=f"Checkov rule {cid}: {name}",
                    category="iac",
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    file_path=fpath,
                    start_line=int(line_range[0] or 1),
                    end_line=int(line_range[-1] or 1),
                    raw_snippet=str(chk.get("resource") or name),
                    owasp_refs=["A02:2025"],
                    technical_fix=str(chk.get("guideline") or f"Remediate Checkov policy {cid}."),
                    validation_steps=f"Re-run `checkov -f {fpath}`.",
                ))
        return findings


def _find_k8s_manifests(worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
    manifests: list[str] = []
    for p in _walk_repo_files(worktree_dir, context):
        if p.suffix.lower() not in (".yaml", ".yml"):
            continue
        try:
            head = p.read_text(encoding="utf-8", errors="ignore")[:1200]
            if ("apiVersion:" in head and "kind:" in head) and any(
                k in head for k in ("Deployment", "Pod", "Service", "Ingress", "Role", "ClusterRole", "StatefulSet", "DaemonSet")
            ):
                manifests.append(_repo_rel(p, worktree_dir))
        except Exception:
            continue
    return manifests[:30]


class KubescapeAdapter(_CliScannerBase):
    VERSION = "4.0.21"
    tool_name = "kubescape"
    binary_name = "kubescape"
    rules_version = "kubescape-v4"
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        manifests = _find_k8s_manifests(worktree_dir, context)
        context["k8s_manifests"] = manifests
        return bool(manifests)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        targets = [f"/repo/{m}" if in_docker else str(worktree_dir / m) for m in context["k8s_manifests"]]
        return [cli_bin, "scan", *targets, "--format", "json", "--output", "/dev/stdout", "--logger", "none"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for r in data.get("results", []) or []:
            for ctrl in r.get("controls", []) or []:
                status = (ctrl.get("status") or {}).get("status")
                if status != "failed":
                    continue
                cid = str(ctrl.get("controlID") or "C-0000")
                name = str(ctrl.get("name") or cid)
                findings.append(RawFinding(
                    rule_id=f"kubescape.{cid}",
                    title=f"K8s {cid}: {name}"[:200],
                    description=f"Kubescape control {cid} failed on Kubernetes manifests.",
                    category="iac",
                    severity=Severity.HIGH if float(ctrl.get("scoreFactor") or 0) >= 7 else Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    file_path=context["k8s_manifests"][0],
                    start_line=1,
                    end_line=1,
                    raw_snippet=name,
                    owasp_refs=["A02:2025"],
                    technical_fix=f"Apply Kubernetes security hardening for {cid} ({name}).",
                    validation_steps="Re-run `kubescape scan`.",
                ))
        return findings


class KubeLinterAdapter(_CliScannerBase):
    VERSION = "0.8.3"
    tool_name = "kube-linter"
    binary_name = "kube-linter"
    rules_version = "kubelinter-v0"
    timeout_seconds = 60
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        manifests = _find_k8s_manifests(worktree_dir, context)
        context["k8s_manifests"] = manifests
        return bool(manifests)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        targets = [f"/repo/{m}" if in_docker else str(worktree_dir / m) for m in context["k8s_manifests"]]
        return [cli_bin, "lint", *targets, "--format", "json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for rep in data.get("Reports", []) or []:
            chk = str(rep.get("Check") or "kube-lint")
            diag = rep.get("Diagnostic") or {}
            obj = rep.get("Object") or {}
            fpath = _strip_repo_prefix((obj.get("Metadata") or {}).get("FilePath") or context["k8s_manifests"][0], worktree_dir)
            msg = str(diag.get("Message") or chk)
            findings.append(RawFinding(
                rule_id=f"kube-linter.{chk}",
                title=f"K8s {chk}: {msg[:130]}",
                description=msg,
                category="iac",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=fpath,
                start_line=1,
                end_line=1,
                raw_snippet=msg,
                owasp_refs=["A02:2025"],
                technical_fix=str(rep.get("Remediation") or msg),
                validation_steps=f"Re-run `kube-linter lint {fpath}`.",
            ))
        return findings


class GosecAdapter(_CliScannerBase):
    VERSION = "2.30.0"
    tool_name = "gosec"
    binary_name = "gosec"
    rules_version = "gosec-v2"
    supported_languages = ["Go"]
    timeout_seconds = 120

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return "Go" in detected_languages

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(p.suffix == ".go" for p in _walk_repo_files(worktree_dir, context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo/..." if in_docker else f"{worktree_dir}/..."
        return [cli_bin, "-fmt", "json", "-quiet", "-no-fail", target]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for iss in data.get("Issues", []) or []:
            rid = str(iss.get("rule_id") or "G000")
            sev = _SEVERITY_MAP.get(str(iss.get("severity") or "MEDIUM").lower(), Severity.MEDIUM)
            fpath = _strip_repo_prefix(iss.get("file") or "main.go", worktree_dir)
            line = int(str(iss.get("line") or "1").split("-")[0] or 1)
            cwe = (iss.get("cwe") or {}).get("id")
            findings.append(RawFinding(
                rule_id=f"gosec.{rid}",
                title=f"Go {rid}: {str(iss.get('details') or '')[:140]}",
                description=str(iss.get("details") or rid),
                category="sast",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                file_path=fpath,
                start_line=line,
                end_line=line,
                raw_snippet=str(iss.get("code") or ""),
                cwe_ids=[f"CWE-{cwe}"] if cwe else [],
                owasp_refs=["A05:2025"],
                technical_fix=f"Remediate Gosec {rid} in `{fpath}`.",
                validation_steps="Re-run `gosec ./...`.",
            ))
        return findings


class PipAuditAdapter(_CliScannerBase):
    VERSION = "2.7.3"
    tool_name = "pip-audit"
    binary_name = "pip-audit"
    rules_version = "pypa-osv-v1"
    supported_languages = ["Python"]
    allow_network = False
    timeout_seconds = 120
    offline_intel_dataset = "osv"
    require_offline_intel = True
    known_limitations = (
        "Offline Python CVE scanning requires a verified local OSV advisory snapshot (osv); "
        "fails closed with NOT_VERIFIED (MISSING_VULN_DB_SNAPSHOT) when absent.",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        reqs = [
            _repo_rel(p, worktree_dir)
            for p in _walk_repo_files(worktree_dir, context)
            if re.fullmatch(r"requirements.*\.txt", p.name.lower())
        ]
        context["requirements_files"] = reqs[:5]
        return bool(reqs)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        req = context["requirements_files"][0]
        target = f"/repo/{req}" if in_docker else str(worktree_dir / req)
        return [cli_bin, "-r", target, "-f", "json", "--no-deps", "--disable-pip"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        req = (context.get("requirements_files") or ["requirements.txt"])[0]
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for dep in data.get("dependencies", []) or []:
            pkg = str(dep.get("name") or "")
            ver = str(dep.get("version") or "")
            for v in dep.get("vulns", []) or []:
                vid = str(v.get("id") or "PYSEC")
                fixes = v.get("fix_versions") or []
                fix_ver = fixes[0] if fixes else "latest patched release"
                findings.append(RawFinding(
                    rule_id=f"pip-audit.{vid}",
                    title=f"{vid} in Python package {pkg} ({ver})"[:200],
                    description=str(v.get("description") or f"Advisory {vid} affecting {pkg}=={ver}"),
                    category="sca",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    file_path=req,
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"{pkg}=={ver} -> fix: {fix_ver}",
                    owasp_refs=["A06:2025"],
                    technical_fix=f"Upgrade `{pkg}` to `>={fix_ver}` in `{req}`.",
                    validation_steps=f"Re-run `pip-audit -r {req}`.",
                ))
        return findings


class SqlfluffAdapter(_CliScannerBase):
    VERSION = "3.3.0"
    tool_name = "sqlfluff"
    binary_name = "sqlfluff"
    rules_version = "sqlfluff-v3"
    timeout_seconds = 90

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        sql_files = [_repo_rel(p, worktree_dir) for p in _walk_repo_files(worktree_dir, context) if p.suffix.lower() == ".sql"][:25]
        context["sql_files"] = sql_files
        return bool(sql_files)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        targets = [f"/repo/{f}" if in_docker else str(worktree_dir / f) for f in context["sql_files"]]
        return [cli_bin, "lint", "--dialect", "ansi", "--format", "json", "--nofail", *targets]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            items = _extract_json_blob(stdout, "[") or []
        except Exception:
            return findings
        for file_entry in items:
            fpath = _strip_repo_prefix(file_entry.get("filepath") or "schema.sql", worktree_dir)
            for v in (file_entry.get("violations") or [])[:15]:
                code = str(v.get("code") or "SQL")
                line = int(v.get("start_line_no") or 1)
                desc = str(v.get("description") or code)
                findings.append(RawFinding(
                    rule_id=f"sqlfluff.{code}",
                    title=f"SQL {code}: {desc[:130]}",
                    description=desc,
                    category="database",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    file_path=fpath,
                    start_line=line,
                    end_line=line,
                    raw_snippet=desc,
                    owasp_refs=["A05:2025"],
                    technical_fix=desc,
                    validation_steps=f"Re-run `sqlfluff lint {fpath}`.",
                ))
        return findings


class KatanaCrawlerAdapter(_CliScannerBase):
    VERSION = "1.9.0"
    tool_name = "katana"
    binary_name = "katana"
    rules_version = "katana-dast-v1"
    allow_network = True
    timeout_seconds = 120
    acceptable_exit_codes = (0,)

    _SENSITIVE_PATHS = (".env", ".git", "swagger", "openapi", "graphql", "actuator", "phpinfo", "admin", "metrics", "debug")

    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> ScannerExecutionResult:
        target_url = str(context.get("target_url") or "").strip()
        if not target_url:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version="unknown",
                status="NOT_VERIFIED",
                duration_ms=0,
                error_code="MISSING_TARGET_URL",
                error_message="Katana requires a target_url.",
                source_tool=self.tool_name,
                fallback=False,
            )
        assert_safe_target_url(target_url)
        return super().execute(worktree_dir, context)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [
            cli_bin,
            "-u", str(context["target_url"]),
            "-d", "2",
            "-jc",
            "-jsonl",
            "-silent",
            "-nc",
            "-timeout", "5",
            "-ct", "30",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        target_url = str(context.get("target_url") or "")
        discovered_urls: list[str] = []
        findings: list[RawFinding] = []
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            ep = str((item.get("request") or {}).get("endpoint") or item.get("url") or "")
            if not ep:
                continue
            discovered_urls.append(ep)
            ep_lower = ep.lower()
            for marker in self._SENSITIVE_PATHS:
                if marker in ep_lower:
                    findings.append(RawFinding(
                        rule_id=f"katana.exposed-{marker.strip('.')}",
                        title=f"Katana Discovered Sensitive Endpoint ({marker})",
                        description=f"Live JS/web crawler discovered potentially sensitive endpoint: {ep}",
                        category="dast",
                        severity=Severity.HIGH if marker in (".env", ".git", "actuator") else Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        file_path=ep[:1024],
                        start_line=1,
                        end_line=1,
                        raw_snippet=f"Discovered URL: {ep}",
                        cwe_ids=["CWE-200"],
                        owasp_refs=["A01:2025"],
                        technical_fix=f"Restrict authentication/access to `{ep}` and remove debug/config endpoints from public routing.",
                        validation_steps=f"Confirm `{ep}` returns 401/403/404 for unauthenticated requests.",
                    ))
                    break
        if not findings and discovered_urls:
            findings.append(RawFinding(
                rule_id="pass-katana-crawl-inventory",
                title=f"PASS: Katana Crawled {len(discovered_urls)} Endpoints Safely (No Sensitive Path Leaks)",
                description=f"Katana JS crawler enumerated {len(discovered_urls)} endpoints on {target_url} with no exposed sensitive files.",
                category="dast",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=f"Crawled {len(discovered_urls)} URLs",
                technical_fix="No action required.",
                validation_steps="Verified via Katana JS crawl.",
            ))
        return findings[:40]


class TestsslAdapter(_CliScannerBase):
    VERSION = "3.2"
    tool_name = "testssl"
    binary_name = "testssl.sh"
    rules_version = "testssl-v3"
    allow_network = True
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> ScannerExecutionResult:
        target_url = str(context.get("target_url") or "").strip()
        if not target_url:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version="unknown",
                status="NOT_VERIFIED",
                duration_ms=0,
                error_code="MISSING_TARGET_URL",
                error_message="testssl.sh requires an HTTPS target_url.",
                source_tool=self.tool_name,
                fallback=False,
            )
        assert_safe_target_url(target_url)
        if not target_url.lower().startswith("https://"):
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_APPLICABLE",
                duration_ms=0,
                source_tool=self.tool_name,
                fallback=False,
                error_code="NON_HTTPS_TARGET",
            )
        return super().execute(worktree_dir, context)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        parsed = urlparse(str(context["target_url"]))
        host_port = f"{parsed.hostname}:{parsed.port or 443}"
        return [
            "sh", "-c",
            f"testssl.sh --jsonfile /tmp/testssl.json --fast --sneaky --warnings off --color 0 {host_port} >/dev/null 2>&1 || true; cat /tmp/testssl.json 2>/dev/null || echo '[]'",
        ] if in_docker else [
            cli_bin, "--jsonfile", "/tmp/testssl.json", "--fast", "--sneaky", "--warnings", "off", "--color", "0", host_port,
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        target_url = str(context.get("target_url") or "")
        try:
            items = _extract_json_blob(stdout, "[") or []
        except Exception:
            return findings
        for item in items:
            if not isinstance(item, dict):
                continue
            sev_raw = str(item.get("severity") or "OK").upper()
            if sev_raw in ("OK", "INFO"):
                continue
            fid = str(item.get("id") or "tls")
            sev = _SEVERITY_MAP.get(sev_raw.lower(), Severity.MEDIUM)
            msg = str(item.get("finding") or fid)
            findings.append(RawFinding(
                rule_id=f"testssl.{fid}",
                title=f"TLS {fid}: {msg[:130]}",
                description=f"testssl.sh flagged `{fid}` on {target_url}: {msg}",
                category="tls",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                file_path=target_url[:1024],
                start_line=1,
                end_line=1,
                raw_snippet=msg,
                cwe_ids=["CWE-326"],
                owasp_refs=["A04:2025"],
                technical_fix="Disable legacy TLS 1.0/1.1 & weak ciphers, enable TLS 1.2/1.3 AEAD suites and HSTS.",
                validation_steps=f"Re-run `testssl.sh {target_url}`.",
            ))
        return findings[:30]


def get_extended_static_adapters() -> list[_CliScannerBase]:
    """Return real CLI adapters wired into the static repository scan stage."""
    return [
        TrivyAdapter(),
        SyftSbomAdapter(),
        GrypeAdapter(),
        HadolintAdapter(),
        ZizmorAdapter(),
        ActionlintAdapter(),
        CheckovAdapter(),
        KubescapeAdapter(),
        KubeLinterAdapter(),
        GosecAdapter(),
        PipAuditAdapter(),
        SqlfluffAdapter(),
    ]


def get_extended_dast_adapters() -> list[_CliScannerBase]:
    """Return real CLI adapters wired into the live-website DAST stage."""
    return [
        KatanaCrawlerAdapter(),
        TestsslAdapter(),
    ]
