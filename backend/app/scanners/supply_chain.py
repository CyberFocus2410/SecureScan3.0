"""Supply-chain & SBOM adapters (E11): Grype, Syft, and Trivy (WO-08)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from app.core.tools import find_cli_tool
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.execution.engine_registry import EngineRegistry
from app.scanners.base import RawFinding, ScannerExecutionResult, ScannerMetadata
from app.scanners.cyber_adapter import CybersecurityEngineAdapter, DEFAULT_FAILURE_SEMANTICS
from app.scanners.runner import execute_sandboxed_command
from app.schemas.enums import Confidence, ScannerName, Severity


class _CliSupplyChainAdapter(CybersecurityEngineAdapter):
    """Shared execution + parser-boundary normalization for E11 CLI supply-chain tools."""

    engine_id = "E11"
    failure_semantics = dict(DEFAULT_FAILURE_SEMANTICS)
    valid_exit_codes: frozenset[int] = frozenset({0, 1})

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return True

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        return {"worktree": str(worktree_dir)}

    def _build_cmd(self, cli_bin: str, worktree_dir: Path) -> list[str]:
        raise NotImplementedError

    def execute(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> ScannerExecutionResult:
        cli_bin = find_cli_tool(self.tool_name)
        if not cli_bin:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.version,
                status="NOT_VERIFIED",
                duration_ms=0,
                source_tool=self.tool_name,
                error_code="TOOL_UNAVAILABLE",
                error_message=f"{self.tool_name} binary is unavailable.",
            )
        cmd = self._build_cmd(cli_bin, worktree_dir)
        try:
            code, stdout, stderr, duration_ms = execute_sandboxed_command(
                cmd, worktree_dir, timeout_seconds=self.timeout_seconds
            )
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.version,
                status="TIMEOUT",
                duration_ms=self.timeout_seconds * 1000,
                source_tool=self.tool_name,
                exit_code=124,
                error_code="TIMEOUT",
                error_message=redact_evidence_text(str(exc)),
            )
        except Exception as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.version,
                status="FAILED",
                duration_ms=0,
                source_tool=self.tool_name,
                exit_code=2,
                error_code="CRASH",
                error_message=redact_evidence_text(str(exc)),
            )

        if code in (124, -9):
            status = "TIMEOUT"
        elif code in self.valid_exit_codes:
            status = "COMPLETED"
        else:
            status = "FAILED"

        res = ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version=self.version,
            status=status,
            duration_ms=duration_ms,
            stdout=redact_evidence_text(stdout),
            stderr=redact_evidence_text(stderr),
            source_tool=self.tool_name,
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
            execution_result.error_message = f"Empty output from {self.tool_name}"
            return []
        try:
            parsed = json.loads(payload_text)
        except json.JSONDecodeError as exc:
            execution_result.status = "FAILED"
            execution_result.error_code = "MALFORMED_REPORT"
            execution_result.error_message = f"Malformed JSON from {self.tool_name}: {exc}"
            return []
        return self._parsed_json_to_raw_findings(parsed)

    def _parsed_json_to_raw_findings(self, parsed: Any) -> list[RawFinding]:
        return []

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
        """Execute inside EngineRegistry gate and normalize into WO-04 CanonicalFinding."""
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

        cli_bin = find_cli_tool(self.tool_name)
        if not cli_bin:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"{self.tool_name} binary unavailable; live scan Not Verified.",
            )

        cmd = self._build_cmd(cli_bin, worktree_dir)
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
                reason=f"{self.tool_name} timed out: {exc}",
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
                reason=f"{self.tool_name} crashed: {exc}",
                exit_code=2,
                status="FAILED",
            )

        if code in (124, -9):
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=redact_evidence_text(stderr) or f"{self.tool_name} timed out.",
                exit_code=code,
                status="TIMEOUT",
            )
        if code not in self.valid_exit_codes:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=redact_evidence_text(stderr) or f"{self.tool_name} exited with code {code}.",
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


class GrypeAdapter(_CliSupplyChainAdapter):
    """Anchore Grype SCA vulnerability scanner adapter (E11)."""

    VERSION = "0.87.0"
    tool_name = "grype"
    binary_name = "grype"
    version = VERSION
    timeout_seconds = 180

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version="grype-db-v5",
            supported_languages=["Python", "JavaScript", "TypeScript", "Go", "Java"],
        )

    def _build_cmd(self, cli_bin: str, worktree_dir: Path) -> list[str]:
        return [cli_bin, f"dir:{worktree_dir}", "-o", "json"]

    def _parsed_json_to_raw_findings(self, parsed: Any) -> list[RawFinding]:
        norm = self.normalize_canonical(
            parsed,
            organization_id="tmp",
            project_id="tmp",
            scan_id="tmp",
            asset_id="tmp",
        )
        if norm.evidence_state == EvidenceState.ERROR:
            raise ValueError("; ".join(norm.errors))
        return [
            RawFinding(
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                file_path=f.location.file_path or "sbom",
                start_line=f.location.start_line or 1,
                end_line=f.location.end_line or 1,
                raw_snippet=f.evidence_references[0].redacted_excerpt if f.evidence_references else "",
                cwe_ids=f.compliance_controls,
                source_tool=self.tool_name,
                source_version=self.VERSION,
            )
            for f in norm.findings
        ]


class SyftAdapter(_CliSupplyChainAdapter):
    """Anchore Syft SBOM generator adapter (E11)."""

    VERSION = "1.19.0"
    tool_name = "syft"
    binary_name = "syft"
    version = VERSION
    timeout_seconds = 180
    valid_exit_codes = frozenset({0})

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version="syft-sbom-v1",
            supported_languages=["Python", "JavaScript", "TypeScript", "Go", "Java"],
        )

    def _build_cmd(self, cli_bin: str, worktree_dir: Path) -> list[str]:
        return [cli_bin, f"dir:{worktree_dir}", "-o", "syft-json"]


class TrivyAdapter(_CliSupplyChainAdapter):
    """Aqua Trivy filesystem/SCA/IaC/secret scanner adapter (E11/E12)."""

    VERSION = "0.58.0"
    tool_name = "trivy"
    binary_name = "trivy"
    version = VERSION
    timeout_seconds = 240

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version="trivy-v0.58",
            supported_languages=["Python", "JavaScript", "TypeScript", "Go", "Java", "Dockerfile", "Terraform"],
        )

    def _build_cmd(self, cli_bin: str, worktree_dir: Path) -> list[str]:
        return [cli_bin, "fs", "--format", "json", "--scanners", "vuln,misconfig,secret", str(worktree_dir)]

    def _parsed_json_to_raw_findings(self, parsed: Any) -> list[RawFinding]:
        norm = self.normalize_canonical(
            parsed,
            organization_id="tmp",
            project_id="tmp",
            scan_id="tmp",
            asset_id="tmp",
        )
        if norm.evidence_state == EvidenceState.ERROR:
            raise ValueError("; ".join(norm.errors))
        return [
            RawFinding(
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                file_path=f.location.file_path or "target",
                start_line=f.location.start_line or 1,
                end_line=f.location.end_line or 1,
                raw_snippet=f.evidence_references[0].redacted_excerpt if f.evidence_references else "",
                cwe_ids=f.compliance_controls,
                source_tool=self.tool_name,
                source_version=self.VERSION,
            )
            for f in norm.findings
        ]
