"""OWASP ZAP DAST adapter (E07): strictly gated by verified ownership, consent, SSRF policy, and EngineRegistry."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from app.core.errors import ConsentRequiredError, SSRFBlockedError, TargetNotVerifiedError
from app.core.safe_fetch import assert_safe_target_url
from app.core.tools import find_cli_tool
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.execution.engine_registry import EngineRegistry
from app.scanners.base import RawFinding, ScannerExecutionResult, ScannerMetadata
from app.scanners.cyber_adapter import CybersecurityEngineAdapter, DEFAULT_FAILURE_SEMANTICS
from app.scanners.runner import execute_sandboxed_command
from app.schemas.enums import Confidence, ScannerName, Severity


class ZapAdapter(CybersecurityEngineAdapter):
    """OWASP ZAP Dynamic Security adapter (E07, pinned 2.15.0).

    Mandatory safety gates:
    - Target ownership MUST be verified (`target_verified=True`).
    - Explicit legal consent MUST be recorded (`consent_recorded=True`).
    - Target URL MUST pass anti-SSRF validation (`assert_safe_target_url`).
    - EngineRegistry E07 MUST be `active` for live execution.
    """

    VERSION = "2.15.0"
    engine_id = "E07"
    tool_name = "zap"
    version = VERSION
    timeout_seconds = 300
    failure_semantics = dict(DEFAULT_FAILURE_SEMANTICS)
    binary_name = "zap.sh"

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version="zap-baseline-2.15",
            supported_languages=["HTTP", "HTML", "JavaScript", "API"],
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return True

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        return {"report_path": worktree_dir / "zap_report.json"}

    @staticmethod
    def verify_target_prerequisites(
        *,
        target_url: str,
        target_verified: bool,
        consent_recorded: bool,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
    ) -> tuple[bool, str | None]:
        """Enforce ownership, recorded consent, and anti-SSRF before any dynamic probe."""
        if not target_verified:
            msg = "Refused ZAP DAST scan: target ownership is not verified."
            if raise_on_refusal:
                raise TargetNotVerifiedError(msg)
            return False, msg
        if not consent_recorded:
            msg = "Refused ZAP DAST scan: active testing consent is not recorded."
            if raise_on_refusal:
                raise ConsentRequiredError(msg)
            return False, msg
        if not allow_loopback_fixture:
            try:
                assert_safe_target_url(target_url)
            except SSRFBlockedError as exc:
                if raise_on_refusal:
                    raise
                return False, str(exc)
        return True, None

    def execute(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> ScannerExecutionResult:
        ctx = context or {}
        target_url = str(ctx.get("target_url") or "")
        target_verified = bool(ctx.get("target_verified", False))
        consent_recorded = bool(ctx.get("consent_recorded", False))
        allow_loopback = bool(ctx.get("allow_loopback_fixture", False))
        raise_on_refusal = bool(ctx.get("raise_on_refusal", False))

        ok_pre, refusal_msg = self.verify_target_prerequisites(
            target_url=target_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allow_loopback_fixture=allow_loopback,
            raise_on_refusal=raise_on_refusal,
        )
        if not ok_pre:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_VERIFIED",
                duration_ms=0,
                source_tool="zap",
                error_code="OWNERSHIP_OR_CONSENT_UNVERIFIED",
                error_message=refusal_msg,
            )

        cli_bin = find_cli_tool("zap.sh") or find_cli_tool("zaproxy")
        if not cli_bin:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_VERIFIED",
                duration_ms=0,
                source_tool="zap",
                error_code="TOOL_UNAVAILABLE",
                error_message="OWASP ZAP binary is unavailable.",
            )

        report_path = Path(ctx.get("report_path") or (worktree_dir / "zap_report.json"))
        cmd = [cli_bin, "-cmd", "-quickurl", target_url, "-quickout", str(report_path)]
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
                source_tool="zap",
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
                source_tool="zap",
                exit_code=2,
                error_code="CRASH",
                error_message=redact_evidence_text(str(exc)),
            )

        status = "TIMEOUT" if code in (124, -9) else ("COMPLETED" if code in (0, 1, 2) else "FAILED")
        res = ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version=self.VERSION,
            status=status,
            duration_ms=duration_ms,
            stdout=redact_evidence_text(stdout),
            stderr=redact_evidence_text(stderr),
            source_tool="zap",
            exit_code=code,
            error_message=redact_evidence_text(stderr) if status != "COMPLETED" else None,
        )
        if status == "COMPLETED":
            raw_json = report_path.read_text(encoding="utf-8", errors="ignore") if report_path.exists() else stdout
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
                file_path=f.location.endpoint or f.location.file_path or "/",
                start_line=1,
                end_line=1,
                raw_snippet=f.evidence_references[0].redacted_excerpt if f.evidence_references else "",
                cwe_ids=f.compliance_controls,
                raw_metadata={"endpoint": f.location.endpoint, "method": f.location.method},
                source_tool="zap",
                source_version=self.VERSION,
            )
            for f in norm.findings
        ]

    def execute_canonical(
        self,
        worktree_dir: Path,
        *,
        target_url: str,
        target_verified: bool,
        consent_recorded: bool,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        repo_revision: str = "HEAD",
        registry: EngineRegistry | None = None,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Gate ZAP DAST behind ownership, consent, SSRF, and EngineRegistry before live execution."""
        ok_pre, refusal_msg = self.verify_target_prerequisites(
            target_url=target_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allow_loopback_fixture=allow_loopback_fixture,
            raise_on_refusal=raise_on_refusal,
        )
        if not ok_pre:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=refusal_msg or "Ownership or consent unverified.",
            )

        ok_reg, _, reg_msg = self.check_capability(registry, require_active=True)
        if not ok_reg:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=reg_msg,
            )

        exec_res = self.execute(
            worktree_dir,
            {
                "target_url": target_url,
                "target_verified": target_verified,
                "consent_recorded": consent_recorded,
                "allow_loopback_fixture": allow_loopback_fixture,
                "raise_on_refusal": raise_on_refusal,
            },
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
            error_message=exec_res.error_message,
            engine_available=exec_res.error_code != "TOOL_UNAVAILABLE",
        )
