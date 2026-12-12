"""E18 — Web Performance & Core Web Vitals adapter (Lighthouse) (WO-10).

Enforces:
- Verified target ownership (`target_verified=True`) and recorded consent (`consent_recorded=True`)
- Anti-SSRF validation (`verify_perf_target_prerequisites`; `allow_loopback_fixture` strictly loopback-only)
- EngineRegistry E18 capability gate (unavailable/non-active by default)
- CWV (LCP, CLS, INP/TBT, FCP, TTFB) and performance score normalization to WO-04 CanonicalFinding
- Honest failure semantics: crash/timeout/malformed/runtimeError -> Error, unavailable/unverified -> Not Verified
- Parser-boundary secret redaction (`[REDACTED:<type>]`)
"""
from __future__ import annotations

import json
import subprocess
from typing import Any, Callable
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import is_production_environment
from app.core.domain_enums import EvidenceTier
from app.core.tools import find_cli_tool
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text, redact_payload
from app.execution.engine_registry import EngineRegistry
from app.scanners.perf_resilience.base import (
    BasePerfResilienceAdapter,
    verify_perf_target_prerequisites,
)

LighthouseRunnerCallable = Callable[..., Any]


class LighthouseThresholds(BaseModel):
    """Core Web Vitals and Lighthouse performance score thresholds."""

    model_config = ConfigDict(extra="forbid")

    min_performance_score: float = Field(default=0.70, ge=0.0, le=1.0)
    max_lcp_ms: float = Field(default=2500.0, gt=0.0)
    max_cls: float = Field(default=0.1, ge=0.0)
    max_inp_ms: float = Field(default=200.0, gt=0.0)
    max_fcp_ms: float = Field(default=1800.0, gt=0.0)
    max_ttfb_ms: float = Field(default=800.0, gt=0.0)


_CWV_AUDIT_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("largest-contentful-paint", "max_lcp_ms", "LCP", "ms"),
    ("cumulative-layout-shift", "max_cls", "CLS", ""),
    ("interaction-to-next-paint", "max_inp_ms", "INP", "ms"),
    ("first-contentful-paint", "max_fcp_ms", "FCP", "ms"),
    ("server-response-time", "max_ttfb_ms", "TTFB", "ms"),
)


class LighthouseAdapter(BasePerfResilienceAdapter):
    """E18 Lighthouse web performance & Core Web Vitals adapter."""

    engine_id = "E18"
    tool_name = "lighthouse"
    version = "12.2.1"
    timeout_seconds = 90
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e18_lighthouse_web_perf"

    def __init__(self, thresholds: LighthouseThresholds | None = None) -> None:
        self.thresholds = thresholds or LighthouseThresholds()

    @staticmethod
    def verify_prerequisites(
        *,
        target_url: str,
        target_verified: bool,
        consent_recorded: bool,
        allowed_hosts: list[str] | tuple[str, ...] | None = None,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
    ) -> tuple[bool, str | None]:
        """Enforce ownership, consent, and anti-SSRF before Lighthouse inspection."""
        return verify_perf_target_prerequisites(
            action_label="E18 Lighthouse web performance audit",
            target_url=target_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allowed_hosts=allowed_hosts,
            allow_loopback_fixture=allow_loopback_fixture,
            raise_on_refusal=raise_on_refusal,
        )

    def _extract_records(
        self,
        payload: Any,
        *,
        thresholds: LighthouseThresholds | None = None,
    ) -> list[dict[str, Any]]:
        if not isinstance(payload, dict):
            raise ValueError("Expected Lighthouse LHR JSON object.")
        if "records" in payload and isinstance(payload["records"], list):
            return list(payload["records"])

        runtime_err = payload.get("runtimeError")
        if runtime_err:
            if isinstance(runtime_err, dict):
                code = str(runtime_err.get("code") or "RUNTIME_ERROR")
                msg = redact_evidence_text(str(runtime_err.get("message") or code))
                raise ValueError(f"Lighthouse runtimeError ({code}): {msg}")
            raise ValueError(f"Lighthouse runtimeError: {redact_evidence_text(str(runtime_err))}")

        categories = payload.get("categories")
        audits = payload.get("audits")
        if not isinstance(categories, dict) or not isinstance(audits, dict):
            raise ValueError("Lighthouse LHR payload missing required 'categories' or 'audits' objects.")

        perf_cat = categories.get("performance")
        if not isinstance(perf_cat, dict):
            raise ValueError("Lighthouse LHR payload missing 'categories.performance'.")

        raw_score = perf_cat.get("score")
        if raw_score is None or isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            raise ValueError("Lighthouse performance score is missing or non-numeric.")
        perf_score = float(raw_score)
        if perf_score < 0.0 or perf_score > 1.0:
            raise ValueError(f"Lighthouse performance score {perf_score} out of [0.0, 1.0] bounds.")

        active_thresholds = thresholds or self.thresholds
        endpoint = redact_evidence_text(
            str(payload.get("finalDisplayedUrl") or payload.get("finalUrl") or payload.get("requestedUrl") or "/")
        )

        records: list[dict[str, Any]] = []
        cwv_summary: dict[str, Any] = {"performance_score": perf_score}

        if perf_score < active_thresholds.min_performance_score:
            sev = "HIGH" if perf_score < 0.50 else "MEDIUM"
            records.append(
                {
                    "rule_id": "lighthouse.performance-score-below-threshold",
                    "title": (
                        f"Lighthouse Performance Score {int(round(perf_score * 100))}/100 "
                        f"Below Threshold {int(round(active_thresholds.min_performance_score * 100))}/100"
                    ),
                    "description": (
                        f"Measured Lighthouse performance score {perf_score:.2f} is below policy minimum "
                        f"{active_thresholds.min_performance_score:.2f}."
                    ),
                    "category": "performance",
                    "severity": sev,
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint,
                    "method": "GET",
                    "snippet": f"performance_score={perf_score:.2f}, min={active_thresholds.min_performance_score:.2f}",
                    "cwe_ids": ["CWE-400"],
                    "evidence_state": EvidenceState.FAIL,
                    "metadata": {"performance_score": perf_score},
                }
            )

        for audit_key, thresh_attr, label, unit in _CWV_AUDIT_SPECS:
            audit_obj = audits.get(audit_key)
            if audit_obj is None and audit_key == "interaction-to-next-paint":
                audit_obj = audits.get("total-blocking-time")
            if audit_obj is None:
                continue
            if not isinstance(audit_obj, dict):
                raise ValueError(f"Lighthouse audit '{audit_key}' must be an object.")
            num_val = audit_obj.get("numericValue")
            if num_val is None:
                continue
            if isinstance(num_val, bool) or not isinstance(num_val, (int, float)):
                raise ValueError(f"Lighthouse audit '{audit_key}' has non-numeric numericValue.")
            val = float(num_val)
            limit = float(getattr(active_thresholds, thresh_attr))
            cwv_summary[label.lower()] = val
            if val > limit:
                sev = "HIGH" if val > (limit * 2.0) else "MEDIUM"
                display_snippet = redact_evidence_text(
                    str(audit_obj.get("displayValue") or f"{label}={val:.2f}{unit} (limit={limit:.2f}{unit})")
                )
                records.append(
                    {
                        "rule_id": f"lighthouse.cwv.{label.lower()}-exceeded",
                        "title": f"Core Web Vital {label} Exceeded Threshold ({val:.2f}{unit} > {limit:.2f}{unit})",
                        "description": redact_evidence_text(
                            str(audit_obj.get("description") or f"{label} measured {val:.2f}{unit}, limit {limit:.2f}{unit}.")
                        ),
                        "category": "performance",
                        "severity": sev,
                        "confidence": "CONFIRMED",
                        "endpoint": endpoint,
                        "method": "GET",
                        "snippet": display_snippet,
                        "cwe_ids": ["CWE-400"],
                        "evidence_state": EvidenceState.FAIL,
                        "metadata": {"metric": label, "value": val, "threshold": limit, "unit": unit},
                    }
                )

        if not records:
            records.append(
                {
                    "rule_id": "pass-lighthouse-performance-cwv",
                    "title": f"Lighthouse Performance & CWV Passed (score={int(round(perf_score * 100))}/100)",
                    "description": "Lighthouse performance score and evaluated Core Web Vitals met policy thresholds.",
                    "category": "performance",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint,
                    "method": "GET",
                    "snippet": redact_evidence_text(json.dumps(cwv_summary, sort_keys=True)),
                    "evidence_state": EvidenceState.PASS,
                    "metadata": cwv_summary,
                }
            )

        return records

    def execute_canonical(
        self,
        *,
        target_url: str,
        raw_report: Any = None,
        target_verified: bool,
        consent_recorded: bool,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        thresholds: LighthouseThresholds | dict[str, Any] | None = None,
        runner_fn: LighthouseRunnerCallable | None = None,
        allowed_hosts: list[str] | tuple[str, ...] | None = None,
        registry: EngineRegistry | None = None,
        allow_fixture_mode: bool = False,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Run Lighthouse web performance audit (or normalize LHR JSON) into WO-04 findings."""
        exec_ref = f"e18-lighthouse-{uuid4().hex[:12]}"

        ok_pre, pre_msg = self.verify_prerequisites(
            target_url=target_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allowed_hosts=allowed_hosts,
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
                reason=pre_msg or "Refused E18 Lighthouse audit prerequisites.",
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

        if thresholds is not None:
            try:
                active_thresholds = (
                    thresholds
                    if isinstance(thresholds, LighthouseThresholds)
                    else LighthouseThresholds.model_validate(thresholds)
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
                    status="MALFORMED",
                    reason=f"Malformed LighthouseThresholds: {exc}",
                    execution_ref=exec_ref,
                )
        else:
            active_thresholds = self.thresholds

        payload_to_normalize = raw_report
        if payload_to_normalize is None:
            if runner_fn is not None:
                try:
                    payload_to_normalize = runner_fn(target_url, timeout_seconds=self.timeout_seconds)
                except FileNotFoundError as exc:
                    return self.not_verified_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        reason=f"Lighthouse binary unavailable: {exc}",
                        execution_ref=exec_ref,
                    )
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
                        reason=f"Lighthouse audit timed out: {exc}",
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
                        reason=f"Lighthouse execution failed: {exc}",
                        execution_ref=exec_ref,
                    )
            else:
                if is_production_environment():
                    return self.not_verified_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        reason="Direct host Lighthouse subprocess execution is disabled in production; isolated sandbox runner required.",
                        execution_ref=exec_ref,
                    )
                cli_path = find_cli_tool("lighthouse")
                if not cli_path:
                    return self.not_verified_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        reason="Lighthouse CLI is unavailable in the execution environment.",
                        execution_ref=exec_ref,
                    )
                try:
                    proc = subprocess.run(
                        [
                            cli_path,
                            target_url,
                            "--output=json",
                            "--quiet",
                            "--chrome-flags=--headless --no-sandbox",
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=self.timeout_seconds,
                    )
                except subprocess.TimeoutExpired as exc:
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
                        reason=f"Lighthouse CLI timed out after {self.timeout_seconds}s: {exc}",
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
                        reason=f"Lighthouse CLI failed: {exc}",
                        execution_ref=exec_ref,
                    )
                if proc.returncode not in self.valid_exit_codes:
                    return self.error_result(
                        organization_id=organization_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        asset_id=asset_id,
                        repo_revision=repo_revision,
                        environment=environment,
                        scope=scope,
                        exit_code=proc.returncode,
                        status="FAILED",
                        reason=f"Lighthouse exited with code {proc.returncode}: {proc.stderr[:400]}",
                        execution_ref=exec_ref,
                    )
                payload_to_normalize = proc.stdout

        # Parse & extract using active_thresholds before delegating to normalize_canonical
        if isinstance(payload_to_normalize, (str, bytes)):
            parsed, parse_err = self._parse_raw_payload(payload_to_normalize)
            if parse_err is not None:
                return self.error_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    status="MALFORMED",
                    reason=parse_err,
                    execution_ref=exec_ref,
                )
            payload_to_normalize = parsed

        if payload_to_normalize is None:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                status="MALFORMED",
                reason="Lighthouse produced no output payload.",
                execution_ref=exec_ref,
            )

        try:
            records = self._extract_records(payload_to_normalize, thresholds=active_thresholds)
        except (ValueError, TypeError, KeyError) as exc:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                status="MALFORMED",
                reason=f"Malformed lighthouse output: {exc}",
                execution_ref=exec_ref,
            )

        return self.normalize_canonical(
            {"records": records},
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            execution_ref=exec_ref,
            extra_metadata=redact_payload({"target_url": target_url}),
        )
