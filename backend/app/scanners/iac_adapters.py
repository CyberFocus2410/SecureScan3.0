"""IaC & Container adapters (E12): Checkov and Hadolint (WO-08)."""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from app.core.config import settings
from app.core.tools import find_cli_tool
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.execution.engine_registry import EngineRegistry
from app.sandbox.subprocess_dev import SubprocessDevSandbox
from app.scanners.base import RawFinding, ScannerExecutionResult, ScannerMetadata
from app.scanners.cyber_adapter import CybersecurityEngineAdapter, DEFAULT_FAILURE_SEMANTICS
from app.scanners.iac_config import IacConfigScanner
from app.scanners.runner import execute_sandboxed_command
from app.schemas.enums import ScannerName


class CheckovAdapter(CybersecurityEngineAdapter):
    """Bridgecrew Checkov IaC & Dockerfile adapter (E12, pinned 3.2.355)."""

    VERSION = "3.2.355"
    engine_id = "E12"
    tool_name = "checkov"
    version = VERSION
    timeout_seconds = 180
    failure_semantics = dict(DEFAULT_FAILURE_SEMANTICS)
    binary_name = "checkov"

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version=self.VERSION,
            supported_languages=["Terraform", "Dockerfile", "Kubernetes", "YAML", "JSON"],
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return True

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        return {"worktree": str(worktree_dir)}

    @staticmethod
    def _resolve_checkov_cmd() -> list[str] | None:
        if importlib.util.find_spec("checkov.main") is not None:
            return [sys.executable, "-m", "checkov.main"]
        cli_bin = find_cli_tool("checkov") or ("checkov" if shutil.which("checkov") else None)
        if cli_bin:
            return [cli_bin]
        return None

    def execute(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> ScannerExecutionResult:
        cmd_prefix = self._resolve_checkov_cmd()
        if not cmd_prefix:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_VERIFIED",
                duration_ms=0,
                source_tool="checkov",
                error_code="TOOL_UNAVAILABLE",
                error_message="Checkov binary/module is unavailable.",
            )
        worktree_dir = worktree_dir.resolve()
        cmd = [*cmd_prefix, "-d", str(worktree_dir), "-o", "json", "--quiet", "--compact"]
        try:
            code, stdout, stderr, duration_ms = execute_sandboxed_command(
                cmd, worktree_dir, timeout_seconds=self.timeout_seconds
            )
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="TIMEOUT",
                duration_ms=self.timeout_seconds * 1000,
                source_tool="checkov",
                exit_code=124,
                error_code="TIMEOUT",
                error_message=redact_evidence_text(str(exc)),
            )
        except Exception as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="FAILED",
                duration_ms=0,
                source_tool="checkov",
                exit_code=2,
                error_code="CRASH",
                error_message=redact_evidence_text(str(exc)),
            )

        status = "TIMEOUT" if code in (124, -9) else ("COMPLETED" if code in (0, 1) else "FAILED")
        res = ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version=self.VERSION,
            status=status,
            duration_ms=duration_ms,
            stdout=redact_evidence_text(stdout),
            stderr=redact_evidence_text(stderr),
            source_tool="checkov",
            exit_code=code,
            error_message=redact_evidence_text(stderr) if status != "COMPLETED" else None,
        )
        if status == "COMPLETED":
            res.raw_findings = self.parse(res, raw_stdout=stdout)
        return res

    def parse(self, execution_result: ScannerExecutionResult, raw_stdout: str | None = None) -> list[RawFinding]:
        if execution_result.raw_findings:
            for rf in execution_result.raw_findings:
                self.redact_raw_finding(rf)
            return execution_result.raw_findings
        payload_text = raw_stdout if raw_stdout is not None else execution_result.stdout
        if not payload_text or not payload_text.strip():
            execution_result.status = "FAILED"
            execution_result.error_code = "MALFORMED_REPORT"
            return []
        norm = self.normalize_canonical(
            payload_text,
            organization_id="tmp",
            project_id="tmp",
            scan_id="tmp",
            asset_id="tmp",
        )
        if norm.evidence_state == EvidenceState.ERROR:
            execution_result.status = "FAILED"
            execution_result.error_code = "MALFORMED_REPORT"
            execution_result.error_message = "; ".join(norm.errors)
            return []
        return [
            RawFinding(
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                file_path=f.location.file_path or "iac",
                start_line=f.location.start_line or 1,
                end_line=f.location.end_line or 1,
                raw_snippet=f.evidence_references[0].redacted_excerpt if f.evidence_references else "",
                cwe_ids=f.compliance_controls,
                source_tool="checkov",
                source_version=self.VERSION,
            )
            for f in norm.findings
        ]

    def execute_canonical(
        self,
        worktree_dir: Path,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        repo_revision: str = "HEAD",
        registry: EngineRegistry | None = None,
        allow_fixture_fallback: bool = False,
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Run Checkov gated by EngineRegistry and normalize into WO-04 CanonicalFinding."""
        ok, _, msg = self.check_capability(registry, require_active=not allow_fixture_fallback)
        if not ok:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=msg,
            )

        cmd_prefix = self._resolve_checkov_cmd()
        if not cmd_prefix:
            if not allow_fixture_fallback:
                return self.not_verified_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason="Checkov binary/module unavailable; live scan Not Verified.",
                )
            fb = IacConfigScanner().execute(worktree_dir, {})
            return self.normalize_canonical(
                fb,
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                fallback=True,
                adapter_key="iac_config",
            )

        worktree_dir = worktree_dir.resolve()
        cmd = [*cmd_prefix, "-d", str(worktree_dir), "-o", "json", "--quiet", "--compact"]
        try:
            try:
                code, stdout, stderr, _ = execute_sandboxed_command(
                    cmd, worktree_dir, timeout_seconds=self.timeout_seconds
                )
            except HTTPException as http_exc:
                if (
                    http_exc.status_code == 503
                    and registry is not None
                    and registry.is_runnable(self.engine_id)
                    and settings.ENVIRONMENT.lower() != "production"
                ):
                    code, stdout, stderr, _ = SubprocessDevSandbox().execute(
                        cmd, worktree_dir, timeout_seconds=self.timeout_seconds
                    )
                else:
                    return self.not_verified_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        reason=str(http_exc.detail),
                    )
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"Checkov timed out: {exc}",
                exit_code=124,
                status="TIMEOUT",
            )
        except Exception as exc:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"Checkov crashed: {exc}",
                exit_code=2,
                status="FAILED",
            )

        if code in (124, -9) or (code == -1 and "timed out" in stderr.lower()):
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=redact_evidence_text(stderr) or "Checkov timed out.",
                exit_code=code,
                status="TIMEOUT",
            )
        if code not in (0, 1):
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=redact_evidence_text(stderr) or f"Checkov exited with code {code}.",
                exit_code=code,
                status="FAILED",
            )
        return self.normalize_canonical(
            stdout,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            exit_code=code,
            status="COMPLETED",
        )


class HadolintAdapter(CybersecurityEngineAdapter):
    """Hadolint Dockerfile static analyzer adapter (E12, pinned 2.12.0)."""

    VERSION = "2.12.0"
    engine_id = "E12"
    tool_name = "hadolint"
    version = VERSION
    timeout_seconds = 60
    failure_semantics = dict(DEFAULT_FAILURE_SEMANTICS)
    binary_name = "hadolint"

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version=self.VERSION,
            supported_languages=["Dockerfile"],
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return True

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        dockerfiles = [
            p
            for p in worktree_dir.rglob("*")
            if p.is_file()
            and (p.name.lower() in {"dockerfile", "containerfile"} or p.name.lower().startswith("dockerfile."))
        ]
        return {"dockerfiles": dockerfiles}

    def execute(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> ScannerExecutionResult:
        ctx = context or self.prepare(worktree_dir)
        dockerfiles = ctx.get("dockerfiles") or []
        if not dockerfiles:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_APPLICABLE",
                duration_ms=0,
                source_tool="hadolint",
            )
        cli_bin = find_cli_tool("hadolint")
        if not cli_bin:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_VERIFIED",
                duration_ms=0,
                source_tool="hadolint",
                error_code="TOOL_UNAVAILABLE",
                error_message="Hadolint binary is unavailable.",
            )
        cmd = [cli_bin, "-f", "json", *[str(d) for d in dockerfiles]]
        try:
            code, stdout, stderr, duration_ms = execute_sandboxed_command(
                cmd, worktree_dir, timeout_seconds=self.timeout_seconds
            )
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="TIMEOUT",
                duration_ms=self.timeout_seconds * 1000,
                source_tool="hadolint",
                exit_code=124,
                error_code="TIMEOUT",
                error_message=redact_evidence_text(str(exc)),
            )
        except Exception as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="FAILED",
                duration_ms=0,
                source_tool="hadolint",
                exit_code=2,
                error_code="CRASH",
                error_message=redact_evidence_text(str(exc)),
            )
        status = "TIMEOUT" if code in (124, -9) else ("COMPLETED" if code in (0, 1) else "FAILED")
        res = ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version=self.VERSION,
            status=status,
            duration_ms=duration_ms,
            stdout=redact_evidence_text(stdout),
            stderr=redact_evidence_text(stderr),
            source_tool="hadolint",
            exit_code=code,
            error_message=redact_evidence_text(stderr) if status != "COMPLETED" else None,
        )
        if status == "COMPLETED":
            res.raw_findings = self.parse(res, raw_stdout=stdout)
        return res

    def parse(self, execution_result: ScannerExecutionResult, raw_stdout: str | None = None) -> list[RawFinding]:
        if execution_result.raw_findings:
            for rf in execution_result.raw_findings:
                self.redact_raw_finding(rf)
            return execution_result.raw_findings
        payload_text = raw_stdout if raw_stdout is not None else execution_result.stdout
        norm = self.normalize_canonical(
            payload_text,
            organization_id="tmp",
            project_id="tmp",
            scan_id="tmp",
            asset_id="tmp",
        )
        if norm.evidence_state == EvidenceState.ERROR:
            execution_result.status = "FAILED"
            execution_result.error_code = "MALFORMED_REPORT"
            execution_result.error_message = "; ".join(norm.errors)
            return []
        return [
            RawFinding(
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                file_path=f.location.file_path or "Dockerfile",
                start_line=f.location.start_line or 1,
                end_line=f.location.end_line or 1,
                raw_snippet=f.evidence_references[0].redacted_excerpt if f.evidence_references else "",
                source_tool="hadolint",
                source_version=self.VERSION,
            )
            for f in norm.findings
        ]

    def execute_canonical(
        self,
        worktree_dir: Path,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        repo_revision: str = "HEAD",
        registry: EngineRegistry | None = None,
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Run Hadolint gated by EngineRegistry and normalize into WO-04 CanonicalFinding."""
        ok, _, msg = self.check_capability(registry, require_active=True)
        if not ok:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=msg,
            )

        ctx = self.prepare(worktree_dir)
        dockerfiles = ctx.get("dockerfiles") or []
        if not dockerfiles:
            return self.normalize_canonical(
                None,
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                applicable=False,
            )

        cli_bin = find_cli_tool("hadolint")
        if not cli_bin:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="Hadolint binary unavailable; live scan Not Verified.",
            )

        cmd = [cli_bin, "-f", "json", *[str(d) for d in dockerfiles]]
        try:
            code, stdout, stderr, _ = execute_sandboxed_command(
                cmd, worktree_dir, timeout_seconds=self.timeout_seconds
            )
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"Hadolint timed out: {exc}",
                exit_code=124,
                status="TIMEOUT",
            )
        except Exception as exc:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"Hadolint crashed: {exc}",
                exit_code=2,
                status="FAILED",
            )

        if code in (124, -9) or (code == -1 and "timed out" in stderr.lower()):
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=redact_evidence_text(stderr) or "Hadolint timed out.",
                exit_code=code,
                status="TIMEOUT",
            )
        if code not in (0, 1):
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=redact_evidence_text(stderr) or f"Hadolint exited with code {code}.",
                exit_code=code,
                status="FAILED",
            )
        return self.normalize_canonical(
            stdout,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            exit_code=code,
            status="COMPLETED",
        )
