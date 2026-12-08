"""E21 — External-Service Health, SLA, TLS & Integration Assurance adapter (WO-09).

Enforces:
- Strict anti-SSRF validation on every external service URL (`verify_network_target_prerequisites` + DNS pinning).
- Hard bounds: max service count, clamped request timeout, max response byte cap, no redirect following.
- Verified ownership + recorded consent + EngineRegistry E21 capability gate.
- Honest WO-04 normalization: timeout/crash/malformed -> Error, unverified/blocked -> Not Verified.
- Parser-boundary secret redaction (`[REDACTED:<type>]`).
"""
from __future__ import annotations

import json
import socket
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field

from app.core.domain_enums import EvidenceTier
from app.core.safe_fetch import resolve_and_pin_destination
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.execution.engine_registry import EngineRegistry
from app.scanners.api_db.base import (
    ApiDbExecutionResult,
    BaseApiDbAdapter,
    verify_network_target_prerequisites,
)
from app.scanners.api_db.e09_api_contract import ApiResponseSnapshot, _coerce_response_snapshot

HealthClientCallable = Callable[..., Any]
TlsProbeCallable = Callable[[str, int, float], dict[str, Any]]

MAX_SERVICES_PER_RUN = 25
MAX_REQUEST_TIMEOUT_SECONDS = 15.0


class ExternalServiceSpec(BaseModel):
    """Bounded external dependency health & SLA specification."""

    model_config = ConfigDict(extra="forbid")

    service_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    health_url: str = Field(..., min_length=1)
    expected_statuses: tuple[int, ...] = (200,)
    max_latency_ms: int = Field(default=2000, ge=1, le=60000)
    timeout_seconds: float = Field(default=5.0, gt=0.0, le=MAX_REQUEST_TIMEOUT_SECONDS)
    require_tls: bool = True
    min_cert_validity_days: int = Field(default=14, ge=0, le=365)
    allowed_hosts: list[str] | None = None
    required_json_keys: list[str] = Field(default_factory=list)
    max_response_bytes: int = Field(default=262_144, ge=1024, le=2_000_000)


def default_tls_probe(host: str, port: int, timeout: float) -> dict[str, Any]:
    """Bounded, read-only TLS handshake inspection for certificate & protocol hygiene."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert() or {}
            tls_version = ssock.version() or ""
            cipher = ssock.cipher()
            days_remaining: int | None = None
            if "notAfter" in cert:
                exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_remaining = int((exp - datetime.now(timezone.utc)).total_seconds() // 86400)
            return {
                "tls_version": tls_version,
                "cipher": cipher[0] if cipher else "",
                "days_remaining": days_remaining,
                "verified": True,
            }


def _bounded_ssrf_safe_health_fetch(
    spec: ExternalServiceSpec,
    *,
    allow_loopback_fixture: bool = False,
) -> ApiResponseSnapshot:
    """Perform a single bounded, non-redirecting, DNS-pinned HTTP health request."""
    origin, pinned_url, _ = resolve_and_pin_destination(
        spec.health_url,
        allowed_hosts=spec.allowed_hosts,
        allow_localhost_loopback=allow_loopback_fixture,
    )
    timeout = min(float(spec.timeout_seconds), MAX_REQUEST_TIMEOUT_SECONDS)
    headers = {
        "Host": origin.netloc.decode("ascii"),
        "User-Agent": "SecureScan-ExternalHealth/3.0",
        "Accept-Encoding": "identity",
    }
    t0 = time.monotonic()
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        with client.stream("GET", str(pinned_url), headers=headers) as resp:
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > spec.max_response_bytes:
                    raise ValueError(f"Health response exceeded max_response_bytes={spec.max_response_bytes}.")
                chunks.append(chunk)
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            raw_bytes = b"".join(chunks)
            text = raw_bytes.decode("utf-8", errors="replace")
            json_body = None
            try:
                json_body = json.loads(text) if text.strip() else None
            except json.JSONDecodeError:
                json_body = None
            return ApiResponseSnapshot(
                status_code=resp.status_code,
                headers={k.lower(): v for k, v in resp.headers.items()},
                text=text,
                json_body=json_body,
                elapsed_ms=elapsed_ms,
            )


class ExternalServiceHealthAdapter(BaseApiDbAdapter):
    """E21 bounded, SSRF-safe external-service health, SLA, and TLS assurance adapter."""

    engine_id = "E21"
    tool_name = "external_services"
    version = "1.0.0"
    timeout_seconds = 30
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e21_external_service_health"

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict):
            raise ValueError("Expected E21 external-service health JSON object.")
        if "records" in payload and isinstance(payload["records"], list):
            return list(payload["records"])
        if "services" not in payload or not isinstance(payload["services"], list):
            raise ValueError("Expected E21 payload with 'services' or 'records' list.")

        records: list[dict[str, Any]] = []
        for idx, item in enumerate(payload["services"]):
            if not isinstance(item, dict):
                raise ValueError(f"E21 service entry at index {idx} must be an object.")
            status = str(item.get("status") or "").upper()
            endpoint = str(item.get("health_url") or item.get("endpoint") or "/")
            if status in ("ERROR", "TIMEOUT", "CRASH"):
                ev_state = EvidenceState.ERROR
                sev = "HIGH"
            elif status in ("UNHEALTHY", "FAIL", "FAILED"):
                ev_state = EvidenceState.FAIL
                sev = item.get("severity") or "HIGH"
            elif status in ("OK", "PASS", "HEALTHY"):
                ev_state = EvidenceState.PASS
                sev = "INFO"
            else:
                raise ValueError(f"Unknown E21 service status '{status}'.")
            records.append(
                {
                    "rule_id": item.get("rule_id") or f"ext-service.{status.lower()}",
                    "title": item.get("title") or f"External Service {item.get('name', idx)} ({status})",
                    "description": redact_evidence_text(str(item.get("message") or f"Status={status}")),
                    "category": "external_service",
                    "severity": sev,
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint,
                    "method": "GET",
                    "snippet": redact_evidence_text(str(item.get("snippet") or f"status={status}")),
                    "evidence_state": ev_state,
                }
            )
        return records

    @staticmethod
    def _evaluate_tls_snapshot(spec: ExternalServiceSpec, tls_info: dict[str, Any]) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        if not tls_info.get("verified", True):
            records.append(
                {
                    "rule_id": "ext-service-tls-verification-failed",
                    "title": f"External Service TLS Verification Failed ({spec.name})",
                    "description": redact_evidence_text(str(tls_info.get("error") or "Certificate verification failed.")),
                    "category": "crypto",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "endpoint": spec.health_url,
                    "method": "GET",
                    "snippet": redact_evidence_text(str(tls_info.get("error") or "tls_verified=False")),
                    "cwe_ids": ["CWE-295"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )
            return records

        tls_ver = str(tls_info.get("tls_version") or "")
        if tls_ver in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
            records.append(
                {
                    "rule_id": "ext-service-tls-deprecated-protocol",
                    "title": f"Deprecated TLS Protocol {tls_ver} on External Service ({spec.name})",
                    "description": f"Service negotiated deprecated protocol {tls_ver}.",
                    "category": "crypto",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "endpoint": spec.health_url,
                    "method": "GET",
                    "snippet": f"tls_version={tls_ver}",
                    "cwe_ids": ["CWE-326"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        days = tls_info.get("days_remaining")
        if isinstance(days, int):
            if days < 0:
                records.append(
                    {
                        "rule_id": "ext-service-tls-certificate-expired",
                        "title": f"Expired TLS Certificate on External Service ({spec.name})",
                        "description": f"Certificate expired {-days} days ago.",
                        "category": "crypto",
                        "severity": "CRITICAL",
                        "confidence": "CONFIRMED",
                        "endpoint": spec.health_url,
                        "method": "GET",
                        "snippet": f"days_remaining={days}",
                        "cwe_ids": ["CWE-295"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )
            elif days < spec.min_cert_validity_days:
                records.append(
                    {
                        "rule_id": "ext-service-tls-certificate-expiring-soon",
                        "title": f"TLS Certificate Expiring Soon ({days}d) ({spec.name})",
                        "description": f"Certificate expires in {days} days (minimum policy: {spec.min_cert_validity_days} days).",
                        "category": "crypto",
                        "severity": "MEDIUM",
                        "confidence": "CONFIRMED",
                        "endpoint": spec.health_url,
                        "method": "GET",
                        "snippet": f"days_remaining={days}",
                        "cwe_ids": ["CWE-295"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )
        return records

    def execute_canonical(
        self,
        *,
        services: list[ExternalServiceSpec | dict[str, Any]] | None = None,
        raw_report: Any = None,
        target_verified: bool,
        consent_recorded: bool,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        client_fn: HealthClientCallable | None = None,
        tls_probe_fn: TlsProbeCallable | None = None,
        run_tls_probe: bool = False,
        registry: EngineRegistry | None = None,
        allow_fixture_mode: bool = False,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Run bounded, SSRF-safe external-service health/SLA/TLS checks."""
        exec_ref = f"e21-ext-{uuid4().hex[:12]}"

        if not target_verified:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="Refused E21 external-service check: target ownership is not verified.",
                execution_ref=exec_ref,
            )
        if not consent_recorded:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="Refused E21 external-service check: recorded consent is missing.",
                execution_ref=exec_ref,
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
                    execution_ref=exec_ref,
                )

        if raw_report is not None:
            return self.normalize_canonical(
                raw_report,
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                execution_ref=exec_ref,
            )

        if not services:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="No external services provided for E21 health assurance.",
                execution_ref=exec_ref,
            )

        if len(services) > MAX_SERVICES_PER_RUN:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"External service batch ({len(services)}) exceeds bounded cap ({MAX_SERVICES_PER_RUN}).",
                execution_ref=exec_ref,
            )

        parsed_specs: list[ExternalServiceSpec] = []
        for raw_svc in services:
            try:
                spec = raw_svc if isinstance(raw_svc, ExternalServiceSpec) else ExternalServiceSpec.model_validate(raw_svc)
            except Exception as exc:
                return self.error_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason=f"Malformed ExternalServiceSpec: {exc}",
                    execution_ref=exec_ref,
                )
            ok_url, url_msg = verify_network_target_prerequisites(
                action_label=f"E21 external-service probe ({spec.name})",
                target_url=spec.health_url,
                target_verified=target_verified,
                consent_recorded=consent_recorded,
                allowed_hosts=spec.allowed_hosts,
                allow_loopback_fixture=allow_loopback_fixture,
                raise_on_refusal=raise_on_refusal,
            )
            if not ok_url:
                return self.not_verified_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason=url_msg or f"SSRF or scope policy blocked '{spec.health_url}'.",
                    execution_ref=exec_ref,
                )
            parsed_specs.append(spec)

        records: list[dict[str, Any]] = []
        for spec in parsed_specs:
            parsed_url = urlparse(spec.health_url)
            svc_failed = False

            # 1. TLS policy & handshake check
            if spec.require_tls and parsed_url.scheme.lower() == "http":
                svc_failed = True
                records.append(
                    {
                        "rule_id": "ext-service-plaintext-http",
                        "title": f"External Service Health Check Uses Plaintext HTTP ({spec.name})",
                        "description": f"Service '{spec.name}' uses cleartext HTTP while require_tls=True.",
                        "category": "crypto",
                        "severity": "HIGH",
                        "confidence": "CONFIRMED",
                        "endpoint": spec.health_url,
                        "method": "GET",
                        "snippet": f"scheme=http ({spec.name})",
                        "cwe_ids": ["CWE-319"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )
            elif parsed_url.scheme.lower() == "https" and (tls_probe_fn is not None or run_tls_probe):
                probe = tls_probe_fn or default_tls_probe
                port = parsed_url.port or 443
                try:
                    tls_info = probe(parsed_url.hostname or "", port, min(float(spec.timeout_seconds), 5.0))
                except TimeoutError as exc:
                    return self.error_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        exit_code=124,
                        status="TIMEOUT",
                        reason=f"TLS probe timed out for {spec.name}: {exc}",
                        execution_ref=exec_ref,
                    )
                except ssl.SSLCertVerificationError as exc:
                    tls_info = {"verified": False, "error": str(exc)}
                except Exception as exc:
                    return self.error_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        reason=f"TLS probe failed for {spec.name}: {exc}",
                        execution_ref=exec_ref,
                    )

                tls_recs = self._evaluate_tls_snapshot(spec, tls_info)
                if tls_recs:
                    svc_failed = True
                    records.extend(tls_recs)

            # 2. Bounded HTTP Health & SLA latency probe
            try:
                t0 = time.monotonic()
                if client_fn is not None:
                    snap = _coerce_response_snapshot(client_fn("GET", spec.health_url, timeout=spec.timeout_seconds))
                    if snap.elapsed_ms == 0:
                        snap = ApiResponseSnapshot(
                            status_code=snap.status_code,
                            headers=snap.headers,
                            text=snap.text,
                            json_body=snap.json_body,
                            elapsed_ms=int((time.monotonic() - t0) * 1000),
                        )
                else:
                    snap = _bounded_ssrf_safe_health_fetch(
                        spec,
                        allow_loopback_fixture=allow_loopback_fixture,
                    )
            except (TimeoutError, httpx.TimeoutException) as exc:
                return self.error_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    exit_code=124,
                    status="TIMEOUT",
                    reason=f"Health check timed out for '{spec.name}': {exc}",
                    execution_ref=exec_ref,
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
                    reason=f"Health check failed for '{spec.name}': {exc}",
                    execution_ref=exec_ref,
                )

            if snap.status_code not in spec.expected_statuses:
                svc_failed = True
                records.append(
                    {
                        "rule_id": "ext-service-unhealthy-status",
                        "title": f"External Service Unhealthy Status {snap.status_code} ({spec.name})",
                        "description": f"Expected status in {list(spec.expected_statuses)}, got HTTP {snap.status_code}.",
                        "category": "external_service",
                        "severity": "HIGH",
                        "confidence": "CONFIRMED",
                        "endpoint": spec.health_url,
                        "method": "GET",
                        "snippet": redact_evidence_text(snap.text[:300] or f"HTTP {snap.status_code}"),
                        "cwe_ids": ["CWE-755"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )

            if snap.elapsed_ms > spec.max_latency_ms:
                svc_failed = True
                records.append(
                    {
                        "rule_id": "ext-service-sla-latency-breach",
                        "title": f"External Service SLA Latency Breach ({snap.elapsed_ms}ms > {spec.max_latency_ms}ms) ({spec.name})",
                        "description": f"Health endpoint responded in {snap.elapsed_ms}ms exceeding SLA limit {spec.max_latency_ms}ms.",
                        "category": "external_service",
                        "severity": "MEDIUM",
                        "confidence": "CONFIRMED",
                        "endpoint": spec.health_url,
                        "method": "GET",
                        "snippet": f"elapsed_ms={snap.elapsed_ms}, max_latency_ms={spec.max_latency_ms}",
                        "cwe_ids": ["CWE-400"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )

            if spec.required_json_keys:
                if not isinstance(snap.json_body, dict):
                    return self.error_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        status="MALFORMED",
                        reason=f"Malformed JSON health payload from '{spec.name}'.",
                        execution_ref=exec_ref,
                    )
                missing_keys = [k for k in spec.required_json_keys if k not in snap.json_body]
                if missing_keys:
                    svc_failed = True
                    records.append(
                        {
                            "rule_id": "ext-service-missing-health-fields",
                            "title": f"External Service Health Payload Missing Keys ({spec.name})",
                            "description": f"Missing required health JSON fields: {missing_keys}",
                            "category": "external_service",
                            "severity": "MEDIUM",
                            "confidence": "CONFIRMED",
                            "endpoint": spec.health_url,
                            "method": "GET",
                            "snippet": f"missing_keys={missing_keys}",
                            "cwe_ids": ["CWE-20"],
                            "evidence_state": EvidenceState.FAIL,
                        }
                    )

            if snap.text and redact_evidence_text(snap.text) != snap.text:
                svc_failed = True
                records.append(
                    {
                        "rule_id": "ext-service-secret-leakage",
                        "title": f"External Service Health Endpoint Leaked Credential ({spec.name})",
                        "description": "Health response contained sensitive credential material (redacted at parser boundary).",
                        "category": "data_exposure",
                        "severity": "HIGH",
                        "confidence": "CONFIRMED",
                        "endpoint": spec.health_url,
                        "method": "GET",
                        "snippet": redact_evidence_text(snap.text[:300]),
                        "cwe_ids": ["CWE-200"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )

            if not svc_failed:
                records.append(
                    {
                        "rule_id": "pass-ext-service-healthy",
                        "title": f"External Service Healthy Within SLA ({spec.name})",
                        "description": f"Health check passed (HTTP {snap.status_code}, {snap.elapsed_ms}ms <= {spec.max_latency_ms}ms).",
                        "category": "external_service",
                        "severity": "INFO",
                        "confidence": "CONFIRMED",
                        "endpoint": spec.health_url,
                        "method": "GET",
                        "snippet": f"HTTP {snap.status_code} ({snap.elapsed_ms}ms)",
                        "evidence_state": EvidenceState.PASS,
                    }
                )

        exec_res = ApiDbExecutionResult(
            engine_id=self.engine_id,
            tool_name=self.tool_name,
            version=self.version,
            status="COMPLETED",
            exit_code=0,
            execution_ref=exec_ref,
            records=records,
            metadata={"services_checked": len(parsed_specs)},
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
        )
