"""Nuclei template-based vulnerability scanner adapter (inspired by usestrix/strix, capability-gated)."""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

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
from app.scanners.runner import execute_sandboxed_command, is_docker_sandbox_active, sandbox_tool_available
from app.schemas.enums import Confidence, ScannerName, Severity
from app.schemas.finding import FindingCreate, FindingRemediation

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


class NucleiAdapter(BaseScannerAdapter):
    """
    Defensive wrapper around ProjectDiscovery Nuclei for verified DAST targets.
    Honesty rule (AGENTS.md §1): returns NOT_VERIFIED when the `nuclei` binary
    is not installed; never fabricates pass or vulnerability results.
    """

    VERSION = "3.11.1"

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version="nuclei-templates",
            supported_languages=["*"],
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return True

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        return {"worktree_dir": worktree_dir}

    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> ScannerExecutionResult:
        start = time.time()
        target_url = str(context.get("target_url") or "").strip()
        if not target_url:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version="unknown",
                status="NOT_VERIFIED",
                duration_ms=0,
                error_code="MISSING_TARGET_URL",
                error_message="Nuclei requires a verified target_url.",
                source_tool="nuclei",
                fallback=False,
            )

        assert_safe_target_url(target_url)

        in_docker = is_docker_sandbox_active() and sandbox_tool_available("nuclei")
        cli_bin = None if in_docker else find_cli_tool("nuclei")
        if not cli_bin and not in_docker:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version="unknown",
                status="NOT_VERIFIED",
                duration_ms=int((time.time() - start) * 1000),
                error_code="MISSING_CLI",
                error_message="Nuclei binary is not installed in the sandbox or host environment.",
                source_tool="nuclei",
                fallback=False,
            )

        template_args = (
            [
                "-t",
                "/opt/nuclei-templates/ssl",
                "-t",
                "/opt/nuclei-templates/http/exposures/configs",
                "-t",
                "/opt/nuclei-templates/http/misconfiguration/http-missing-security-headers.yaml",
            ]
            if in_docker
            else []
        )
        cmd = [
            "nuclei" if in_docker else cli_bin,
            "-u",
            target_url,
            *template_args,
            "-jsonl",
            "-silent",
            "-nc",
            "-no-interactsh",
            "-severity",
            "critical,high,medium,low,info",
            "-rate-limit",
            "80",
            "-c",
            "25",
            "-timeout",
            "3",
        ]
        try:
            code, stdout, stderr, duration_ms = execute_sandboxed_command(
                cmd, worktree_dir, timeout_seconds=180, allow_network=True, target_url=target_url
            )
        except (ScannerNetworkPolicyError, SandboxUnavailableError) as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="NOT_VERIFIED",
                duration_ms=int((time.time() - start) * 1000),
                error_code="NETWORK_POLICY_BLOCKED",
                error_message=redact_evidence_text(str(exc)),
                source_tool="nuclei",
                fallback=False,
            )
        except Exception as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="FAILED",
                duration_ms=int((time.time() - start) * 1000),
                error_code=type(exc).__name__,
                error_message=redact_evidence_text(str(exc)),
                source_tool="nuclei",
                fallback=False,
            )

        if code in (124, -9):
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="TIMEOUT",
                duration_ms=duration_ms,
                exit_code=code,
                source_tool="nuclei",
                fallback=False,
            )

        if code not in (0, 1):
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="FAILED",
                duration_ms=duration_ms,
                exit_code=code,
                stderr=redact_evidence_text(stderr),
                error_message=redact_evidence_text(stderr),
                source_tool="nuclei",
                fallback=False,
            )

        raw_findings = self._parse_jsonl(stdout, target_url)
        return ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version=self.VERSION,
            status="COMPLETED",
            duration_ms=duration_ms,
            exit_code=code,
            raw_findings=raw_findings,
            source_tool="nuclei",
            fallback=False,
        )

    def _parse_jsonl(self, output: str, default_url: str) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for line in (output or "").splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue

            info = item.get("info") if isinstance(item.get("info"), dict) else {}
            template_id = str(item.get("template-id") or item.get("templateID") or "nuclei-finding")
            title = redact_evidence_text(str(info.get("name") or template_id))
            desc = redact_evidence_text(str(info.get("description") or f"Nuclei template match: {template_id}"))
            sev_key = str(info.get("severity") or "medium").lower()
            sev = _SEVERITY_MAP.get(sev_key, Severity.MEDIUM)
            matched_at = redact_evidence_text(str(item.get("matched-at") or item.get("host") or default_url))

            classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
            cwes = classification.get("cwe-id") or []
            if isinstance(cwes, str):
                cwes = [cwes]

            findings.append(
                RawFinding(
                    rule_id=f"nuclei.{template_id}",
                    title=title,
                    description=desc,
                    category="dast",
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    file_path=matched_at[:1024],
                    start_line=1,
                    end_line=1,
                    raw_snippet=redact_evidence_text(str(item.get("matcher-name") or matched_at)),
                    cwe_ids=[str(c) for c in cwes[:5]],
                    owasp_refs=["A05:2025"],
                    technical_fix=redact_evidence_text(str(info.get("remediation") or "Apply vendor patch or harden endpoint configuration.")),
                    validation_steps=f"Re-run Nuclei template `{template_id}` against verified staging target.",
                    source_tool="nuclei",
                    source_version=self.VERSION,
                )
            )
        return findings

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
