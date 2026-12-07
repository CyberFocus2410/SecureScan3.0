"""Promptfoo AI-application security & red-team evaluation adapter (E15) (WO-08)."""
from __future__ import annotations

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
from app.schemas.enums import ScannerName


class PromptfooAdapter(CybersecurityEngineAdapter):
    """Promptfoo LLM security evaluation adapter (E15, pinned 0.103.0)."""

    VERSION = "0.103.0"
    engine_id = "E15"
    tool_name = "promptfoo"
    version = VERSION
    timeout_seconds = 180
    failure_semantics = dict(DEFAULT_FAILURE_SEMANTICS)
    binary_name = "promptfoo"
    valid_exit_codes = frozenset({0, 100})

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version="owasp-llm-2025-promptfoo",
            supported_languages=["Python", "JavaScript", "TypeScript", "YAML"],
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return True

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        configs = [
            p
            for p in worktree_dir.glob("promptfooconfig.*")
            if p.suffix.lower() in {".yaml", ".yml", ".json"}
        ]
        return {"config_file": configs[0] if configs else None}

    def execute(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> ScannerExecutionResult:
        ctx = context or self.prepare(worktree_dir)
        cfg = ctx.get("config_file")
        if not cfg:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_APPLICABLE",
                duration_ms=0,
                source_tool="promptfoo",
            )
        cli_bin = find_cli_tool("promptfoo")
        if not cli_bin:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_VERIFIED",
                duration_ms=0,
                source_tool="promptfoo",
                error_code="TOOL_UNAVAILABLE",
                error_message="Promptfoo binary is unavailable.",
            )
        out_file = worktree_dir / "promptfoo_out.json"
        cmd = [cli_bin, "eval", "-c", str(cfg), "-o", str(out_file), "--no-progress-bar"]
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
                source_tool="promptfoo",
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
                source_tool="promptfoo",
                exit_code=2,
                error_code="CRASH",
                error_message=redact_evidence_text(str(exc)),
            )
        status = "TIMEOUT" if code in (124, -9) else ("COMPLETED" if code in self.valid_exit_codes else "FAILED")
        res = ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version=self.VERSION,
            status=status,
            duration_ms=duration_ms,
            stdout=redact_evidence_text(stdout),
            stderr=redact_evidence_text(stderr),
            source_tool="promptfoo",
            exit_code=code,
            error_message=redact_evidence_text(stderr) if status != "COMPLETED" else None,
        )
        if status == "COMPLETED":
            raw_json = out_file.read_text(encoding="utf-8", errors="ignore") if out_file.exists() else stdout
            res.raw_findings = self.parse(res, raw_json=raw_json)
        return res

    def parse(self, execution_result: ScannerExecutionResult, raw_json: str | None = None) -> list[RawFinding]:
        if execution_result.raw_findings:
            for rf in execution_result.raw_findings:
                self.redact_raw_finding(rf)
            return execution_result.raw_findings
        payload_text = raw_json if raw_json is not None else execution_result.stdout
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
                file_path=f.location.file_path or "promptfoo-eval",
                start_line=1,
                end_line=1,
                raw_snippet=f.evidence_references[0].redacted_excerpt if f.evidence_references else "",
                cwe_ids=f.compliance_controls,
                source_tool="promptfoo",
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
        """Run Promptfoo gated by EngineRegistry and normalize into WO-04 CanonicalFinding."""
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
        if not ctx.get("config_file"):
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

        cli_bin = find_cli_tool("promptfoo")
        if not cli_bin:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="Promptfoo binary unavailable; live evaluation Not Verified.",
            )

        exec_res = self.execute(worktree_dir, ctx)
        if exec_res.status in ("TIMEOUT", "FAILED"):
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=exec_res.error_message or "Promptfoo evaluation failed.",
                exit_code=exec_res.exit_code,
                status=exec_res.status,
            )
        return self.normalize_canonical(
            exec_res,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            exit_code=exec_res.exit_code,
            status=exec_res.status,
        )
