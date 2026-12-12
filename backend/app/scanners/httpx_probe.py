"""HTTP endpoint & security-header probe adapter (inspired by usestrix/strix httpx integration)."""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

import httpx

from app.core.safe_fetch import assert_safe_target_url, safe_fetch_response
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

_REQUIRED_SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS Header Missing", Severity.MEDIUM, "Enable Strict-Transport-Security on HTTPS responses."),
    "content-security-policy": ("Content-Security-Policy Missing", Severity.MEDIUM, "Define a restrictive Content-Security-Policy header."),
    "x-content-type-options": ("X-Content-Type-Options Missing", Severity.LOW, "Set X-Content-Type-Options: nosniff."),
    "x-frame-options": ("X-Frame-Options Missing", Severity.LOW, "Set X-Frame-Options: DENY or SAMEORIGIN."),
}


class HttpxProbeAdapter(BaseScannerAdapter):
    """
    Passive HTTP endpoint probe inspired by Strix's `httpx` recon phase.
    Uses the `httpx` CLI when installed, or falls back to a safe read-only
    Python `httpx` GET probe against the verified target URL.
    """

    VERSION = "1.13.1"

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version="httpx-passive-v1",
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
                error_message="Httpx probe requires a verified target_url.",
                source_tool="httpx_probe",
                fallback=False,
            )

        assert_safe_target_url(target_url)

        in_docker = is_docker_sandbox_active() and sandbox_tool_available("httpx")
        cli_bin = None if in_docker else find_cli_tool("httpx")
        if cli_bin or in_docker:
            cmd = [
                "httpx" if in_docker else cli_bin,
                "-u",
                target_url,
                "-json",
                "-irh",
                "-title",
                "-tech-detect",
                "-status-code",
                "-silent",
            ]
            try:
                code, stdout, stderr, duration_ms = execute_sandboxed_command(
                    cmd, worktree_dir, timeout_seconds=60, allow_network=True
                )
                if code == 0 and stdout.strip():
                    return ScannerExecutionResult(
                        scanner=ScannerName.CUSTOM,
                        version=self.VERSION,
                        status="COMPLETED",
                        duration_ms=duration_ms,
                        exit_code=code,
                        raw_findings=self._parse_cli_jsonl(stdout, target_url),
                        source_tool="httpx_probe",
                        fallback=False,
                    )
            except (ScannerNetworkPolicyError, SandboxUnavailableError) as exc:
                return ScannerExecutionResult(
                    scanner=ScannerName.CUSTOM,
                    version=self.VERSION,
                    status="NOT_VERIFIED",
                    duration_ms=int((time.time() - start) * 1000),
                    error_code="NETWORK_POLICY_BLOCKED",
                    error_message=redact_evidence_text(str(exc)),
                    source_tool="httpx_probe",
                    fallback=False,
                )
            except Exception as exc:
                logger.warning("httpx CLI probe failed (%s); falling back to Python httpx", exc)

        # Safe passive read-only Python outbound probe via trusted DNS-pinned transport
        try:
            assert_safe_target_url(target_url)
            _, _, resp_headers, _ = safe_fetch_response(
                target_url,
                timeout=8.0,
                max_redirects=0,
                return_redirect=True,
                max_response_bytes=524_288,
                reject_compressed=False,
            )
            findings = self._analyze_headers(target_url, dict(resp_headers))
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=httpx.__version__,
                status="COMPLETED",
                duration_ms=int((time.time() - start) * 1000),
                exit_code=0,
                raw_findings=findings,
                source_tool="httpx_probe",
                fallback=True,
            )
        except Exception as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=httpx.__version__,
                status="FAILED",
                duration_ms=int((time.time() - start) * 1000),
                error_code=type(exc).__name__,
                error_message=redact_evidence_text(str(exc)),
                source_tool="httpx_probe",
                fallback=True,
            )

    def _analyze_headers(self, target_url: str, headers: dict[str, str]) -> list[RawFinding]:
        lower_headers = {k.lower(): v for k, v in headers.items()}
        findings: list[RawFinding] = []
        for h_name, (title, sev, fix) in _REQUIRED_SECURITY_HEADERS.items():
            if h_name == "strict-transport-security" and not target_url.lower().startswith("https://"):
                continue
            if h_name not in lower_headers:
                findings.append(
                    RawFinding(
                        rule_id=f"httpx.missing-{h_name}",
                        title=title,
                        description=f"Response from {target_url} is missing security header `{h_name}`.",
                        category="headers",
                        severity=sev,
                        confidence=Confidence.CONFIRMED,
                        file_path=target_url[:1024],
                        start_line=1,
                        end_line=1,
                        raw_snippet=f"Missing response header: {h_name}",
                        cwe_ids=["CWE-693"],
                        owasp_refs=["A05:2025"],
                        technical_fix=fix,
                        validation_steps=f"Inspect HTTP response headers for `{h_name}`.",
                        source_tool="httpx_probe",
                        source_version=httpx.__version__,
                    )
                )
        if "server" in lower_headers or "x-powered-by" in lower_headers:
            banner = lower_headers.get("x-powered-by") or lower_headers.get("server") or ""
            findings.append(
                RawFinding(
                    rule_id="httpx.server-banner-disclosure",
                    title="Server Technology Banner Disclosed",
                    description=f"HTTP response exposes technology banner header (`{redact_evidence_text(banner)}`).",
                    category="headers",
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    file_path=target_url[:1024],
                    start_line=1,
                    end_line=1,
                    raw_snippet=redact_evidence_text(banner),
                    cwe_ids=["CWE-200"],
                    owasp_refs=["A05:2025"],
                    technical_fix="Strip or generalize `Server` and `X-Powered-By` headers at the reverse proxy.",
                    validation_steps="Confirm `Server` / `X-Powered-By` headers are omitted or generalized.",
                    source_tool="httpx_probe",
                    source_version=httpx.__version__,
                )
            )
        return findings

    def _parse_cli_jsonl(self, output: str, target_url: str) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for line in (output or "").splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            headers = item.get("header") if isinstance(item.get("header"), dict) else {}
            url = str(item.get("url") or target_url)
            if headers:
                findings.extend(self._analyze_headers(url, headers))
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
