"""Domain, TLS, DNS, and HTTP transport security adapter (E14) (WO-08)."""
from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.core.errors import ConsentRequiredError, SSRFBlockedError, TargetNotVerifiedError
from app.core.safe_fetch import assert_safe_target_url
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState
from app.execution.engine_registry import EngineRegistry
from app.scanners.base import RawFinding, ScannerExecutionResult, ScannerMetadata
from app.scanners.cyber_adapter import CybersecurityEngineAdapter, DEFAULT_FAILURE_SEMANTICS
from app.schemas.enums import Confidence, EvidenceTier, ScannerName, Severity


class DomainTransportAdapter(CybersecurityEngineAdapter):
    """TLS, DNS (SPF/DMARC/CAA), security headers, cookie flags, and CORS adapter (E14)."""

    VERSION = "1.0.0"
    engine_id = "E14"
    tool_name = "domain_transport"
    version = VERSION
    timeout_seconds = 60
    failure_semantics = dict(DEFAULT_FAILURE_SEMANTICS)
    binary_name = None

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.CUSTOM,
            version=self.VERSION,
            rules_version="asvs-9.1-14.4",
            supported_languages=["HTTP", "TLS", "DNS"],
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return True

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        return {}

    @staticmethod
    def verify_target_prerequisites(
        *,
        target_url: str,
        target_verified: bool,
        consent_recorded: bool,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
    ) -> tuple[bool, str | None]:
        """Refuse domain/transport probing when ownership, consent, or SSRF gates fail."""
        if not target_verified:
            msg = "Refused Domain/Transport probe: target ownership is not verified."
            if raise_on_refusal:
                raise TargetNotVerifiedError(msg)
            return False, msg
        if not consent_recorded:
            msg = "Refused Domain/Transport probe: recorded consent is missing."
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

    @staticmethod
    def analyze_dns_records(target_url: str, dns_records: dict[str, list[str]]) -> list[RawFinding]:
        """Evaluate supplied DNS TXT/CAA records for SPF, DMARC, and CAA hygiene."""
        findings: list[RawFinding] = []
        host = urlparse(target_url).hostname or target_url
        txt_records = [str(r) for r in (dns_records.get("TXT") or [])]
        dmarc_records = [str(r) for r in (dns_records.get("DMARC") or [])]
        caa_records = [str(r) for r in (dns_records.get("CAA") or [])]

        has_spf = any(r.lower().startswith("v=spf1") for r in txt_records)
        if not has_spf:
            findings.append(
                RawFinding(
                    rule_id="dns-missing-spf",
                    title=f"Missing SPF Record for Domain ({host})",
                    description="Domain lacks a v=spf1 TXT record, increasing exposure to email spoofing.",
                    category="dns",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    file_path=host,
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"TXT records for {host}: none with v=spf1",
                    cwe_ids=["CWE-290"],
                    owasp_refs=["A05:2021-Security Misconfiguration"],
                    source_tool="domain_transport",
                    source_version="1.0.0",
                )
            )
        elif any("+all" in r.lower() for r in txt_records if r.lower().startswith("v=spf1")):
            findings.append(
                RawFinding(
                    rule_id="dns-permissive-spf-all",
                    title=f"Overly Permissive SPF '+all' Policy ({host})",
                    description="SPF record ends with '+all', authorizing any host to send mail for this domain.",
                    category="dns",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    file_path=host,
                    start_line=1,
                    end_line=1,
                    raw_snippet="v=spf1 ... +all",
                    cwe_ids=["CWE-290"],
                    owasp_refs=["A05:2021-Security Misconfiguration"],
                    source_tool="domain_transport",
                    source_version="1.0.0",
                )
            )

        has_dmarc = any("v=dmarc1" in r.lower() for r in dmarc_records)
        if not has_dmarc:
            findings.append(
                RawFinding(
                    rule_id="dns-missing-dmarc",
                    title=f"Missing DMARC Record (_dmarc.{host})",
                    description="Domain lacks a DMARC policy record to enforce email alignment and reporting.",
                    category="dns",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    file_path=f"_dmarc.{host}",
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"_dmarc.{host}: missing v=DMARC1",
                    cwe_ids=["CWE-290"],
                    owasp_refs=["A05:2021-Security Misconfiguration"],
                    source_tool="domain_transport",
                    source_version="1.0.0",
                )
            )

        if not caa_records:
            findings.append(
                RawFinding(
                    rule_id="dns-missing-caa",
                    title=f"Missing CAA Record ({host})",
                    description="Domain lacks DNS CAA records restricting which Certificate Authorities may issue certificates.",
                    category="dns",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    file_path=host,
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"CAA records for {host}: none",
                    cwe_ids=["CWE-295"],
                    owasp_refs=["A02:2021-Cryptographic Failures"],
                    source_tool="domain_transport",
                    source_version="1.0.0",
                )
            )

        return findings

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
                source_tool=self.tool_name,
                error_code="OWNERSHIP_OR_CONSENT_UNVERIFIED",
                error_message=refusal_msg,
            )

        findings: list[RawFinding] = []
        try:
            from app.dast.headers_cors import HeadersAndCorsAnalyzer
            from app.dast.tls_scanner import TlsScanner

            if ctx.get("run_tls_probe", False):
                findings.extend(TlsScanner.audit_target_tls(target_url, port=int(ctx.get("port", 443))))
            elif urlparse(target_url).scheme.lower() == "http":
                findings.extend(TlsScanner.audit_target_tls(target_url))

            response_headers = ctx.get("response_headers")
            if isinstance(response_headers, dict):
                findings.extend(HeadersAndCorsAnalyzer.analyze_headers(target_url, response_headers))
                findings.extend(HeadersAndCorsAnalyzer.analyze_cookies(target_url, response_headers))
                findings.extend(HeadersAndCorsAnalyzer.analyze_cors(target_url, response_headers))

            dns_records = ctx.get("dns_records")
            if isinstance(dns_records, dict):
                findings.extend(self.analyze_dns_records(target_url, dns_records))
        except Exception as exc:
            return ScannerExecutionResult(
                scanner=ScannerName.CUSTOM,
                version=self.VERSION,
                status="FAILED",
                duration_ms=0,
                source_tool=self.tool_name,
                exit_code=2,
                error_code="CRASH",
                error_message=str(exc),
            )

        for rf in findings:
            rf.source_tool = self.tool_name
            rf.source_version = self.VERSION
            rf.raw_metadata.setdefault("endpoint", target_url)
            rf.raw_metadata.setdefault("tier", EvidenceTier.E5_RUNTIME_TEST)
            self.redact_raw_finding(rf)

        return ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version=self.VERSION,
            status="COMPLETED",
            duration_ms=15,
            raw_findings=findings,
            source_tool=self.tool_name,
            exit_code=0,
        )

    def parse(self, execution_result: ScannerExecutionResult, **kwargs: Any) -> list[RawFinding]:
        for rf in execution_result.raw_findings:
            self.redact_raw_finding(rf)
        return execution_result.raw_findings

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
        allow_fixture_mode: bool = False,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
        response_headers: dict[str, Any] | None = None,
        dns_records: dict[str, list[str]] | None = None,
        run_tls_probe: bool = False,
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Gate domain/transport checks behind ownership, consent, SSRF, and EngineRegistry."""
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

        if not allow_fixture_mode:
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
                "response_headers": response_headers,
                "dns_records": dns_records,
                "run_tls_probe": run_tls_probe,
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
        )
