"""E17 — Load & Capacity Testing adapters (k6 / Locust compatible) (WO-10).

Enforces:
- Verified target ownership (`target_verified=True`) and recorded consent (`consent_recorded=True`)
- Anti-SSRF validation (`verify_perf_target_prerequisites` + pinned destination; `allow_loopback_fixture`
  strictly restricted to canonical loopback hosts)
- Approved traffic limits (`max_rps`, `max_vus`, `max_duration_seconds`, `max_total_requests`)
  AND platform hard caps (`HARD_MAX_RPS`, `HARD_MAX_VUS`, `HARD_MAX_DURATION_SECONDS`, `HARD_MAX_REQUESTS`)
- Instant mid-run cancellation via `cancel_token` (`threading.Event`) stopping load generation immediately
- EngineRegistry E17 capability gate (unavailable/non-active by default)
- Parser-boundary secret redaction (`[REDACTED:<type>]`)
"""
from __future__ import annotations

import math
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Literal
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field

from app.core.domain_enums import EvidenceTier
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text, redact_payload
from app.execution.engine_registry import EngineRegistry
from app.scanners.perf_resilience.base import (
    BasePerfResilienceAdapter,
    LoadLimitExceededError,
    PerfResilienceExecutionResult,
    resolve_perf_destination,
    verify_perf_target_prerequisites,
)

LoadClientCallable = Callable[..., Any]

# Platform-wide non-overridable hard ceilings for E17 load generation.
HARD_MAX_RPS: float = 100.0
HARD_MAX_VUS: int = 50
HARD_MAX_DURATION_SECONDS: float = 60.0
HARD_MAX_REQUESTS: int = 5000
MAX_RESPONSE_BYTES: int = 1_048_576


class ApprovedTrafficLimits(BaseModel):
    """Per-engagement approved traffic envelope, bounded by platform hard caps."""

    model_config = ConfigDict(extra="forbid")

    max_rps: float = Field(default=20.0, gt=0.0)
    max_vus: int = Field(default=10, ge=1)
    max_duration_seconds: float = Field(default=10.0, gt=0.0)
    max_total_requests: int = Field(default=500, ge=1)


class LoadTestSpec(BaseModel):
    """Load test request & SLA specification for E17 (k6 / Locust)."""

    model_config = ConfigDict(extra="forbid")

    target_url: str = Field(..., min_length=1)
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] = "GET"
    target_rps: float = Field(default=5.0, gt=0.0)
    vus: int = Field(default=2, ge=1)
    duration_seconds: float = Field(default=2.0, gt=0.0)
    request_timeout_seconds: float = Field(default=5.0, gt=0.0, le=30.0)
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: Any = None
    allowed_hosts: list[str] | None = None
    p95_latency_threshold_ms: float = Field(default=1000.0, gt=0.0)
    max_error_rate: float = Field(default=0.05, ge=0.0, le=1.0)
    expected_statuses: tuple[int, ...] = (200, 201, 204)


@dataclass(frozen=True)
class _SampleResult:
    status_code: int | None
    latency_ms: float
    error: str | None = None
    timed_out: bool = False
    secret_leaked: bool = False
    redacted_excerpt: str = ""


def validate_load_limits(
    spec: LoadTestSpec,
    approved_limits: ApprovedTrafficLimits | None = None,
) -> tuple[bool, str | None]:
    """Validate requested traffic parameters against hard platform caps and approved limits."""
    if spec.target_rps > HARD_MAX_RPS:
        return False, f"Requested target_rps={spec.target_rps} exceeds hard cap ({HARD_MAX_RPS})."
    if spec.vus > HARD_MAX_VUS:
        return False, f"Requested vus={spec.vus} exceeds hard cap ({HARD_MAX_VUS})."
    if spec.duration_seconds > HARD_MAX_DURATION_SECONDS:
        return (
            False,
            f"Requested duration_seconds={spec.duration_seconds} exceeds hard cap ({HARD_MAX_DURATION_SECONDS}).",
        )
    estimated_requests = int(math.ceil(spec.target_rps * spec.duration_seconds))
    if estimated_requests > HARD_MAX_REQUESTS:
        return (
            False,
            f"Estimated total requests ({estimated_requests}) exceeds hard cap ({HARD_MAX_REQUESTS}).",
        )

    if approved_limits is not None:
        if approved_limits.max_rps > HARD_MAX_RPS:
            return False, f"Approved max_rps={approved_limits.max_rps} exceeds hard cap ({HARD_MAX_RPS})."
        if approved_limits.max_vus > HARD_MAX_VUS:
            return False, f"Approved max_vus={approved_limits.max_vus} exceeds hard cap ({HARD_MAX_VUS})."
        if approved_limits.max_duration_seconds > HARD_MAX_DURATION_SECONDS:
            return (
                False,
                f"Approved max_duration_seconds={approved_limits.max_duration_seconds} "
                f"exceeds hard cap ({HARD_MAX_DURATION_SECONDS}).",
            )
        if approved_limits.max_total_requests > HARD_MAX_REQUESTS:
            return (
                False,
                f"Approved max_total_requests={approved_limits.max_total_requests} "
                f"exceeds hard cap ({HARD_MAX_REQUESTS}).",
            )
        if spec.target_rps > approved_limits.max_rps:
            return (
                False,
                f"Requested target_rps={spec.target_rps} exceeds approved limit ({approved_limits.max_rps}).",
            )
        if spec.vus > approved_limits.max_vus:
            return False, f"Requested vus={spec.vus} exceeds approved limit ({approved_limits.max_vus})."
        if spec.duration_seconds > approved_limits.max_duration_seconds:
            return (
                False,
                f"Requested duration_seconds={spec.duration_seconds} exceeds approved limit "
                f"({approved_limits.max_duration_seconds}).",
            )
        if estimated_requests > approved_limits.max_total_requests:
            return (
                False,
                f"Estimated total requests ({estimated_requests}) exceeds approved limit "
                f"({approved_limits.max_total_requests}).",
            )

    return True, None


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    low = int(math.floor(rank))
    high = int(math.ceil(rank))
    if low == high:
        return float(sorted_vals[low])
    frac = rank - low
    return float(sorted_vals[low] + frac * (sorted_vals[high] - sorted_vals[low]))


def _coerce_sample_from_client(resp: Any, elapsed_ms: float) -> _SampleResult:
    if isinstance(resp, dict):
        if "status_code" not in resp:
            raise ValueError("Load test client_fn dict missing 'status_code'.")
        status_code = int(resp["status_code"])
        text = str(resp.get("text") or "")
    elif hasattr(resp, "status_code"):
        status_code = int(resp.status_code)
        text = str(getattr(resp, "text", "") or "")
    else:
        raise ValueError(f"Unsupported response object from client_fn: {type(resp).__name__}")
    scrubbed = redact_evidence_text(text[:500])
    return _SampleResult(
        status_code=status_code,
        latency_ms=elapsed_ms,
        secret_leaked=(bool(text) and redact_evidence_text(text) != text),
        redacted_excerpt=scrubbed,
    )


class _BaseLoadTestingAdapter(BasePerfResilienceAdapter):
    """Shared E17 bounded load testing engine with hard caps and instant cancellation."""

    engine_id = "E17"
    timeout_seconds = 90
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e17_bounded_load_testing"

    @staticmethod
    def verify_prerequisites(
        *,
        target_url: str,
        target_verified: bool,
        consent_recorded: bool,
        spec: LoadTestSpec | dict[str, Any] | None = None,
        approved_limits: ApprovedTrafficLimits | dict[str, Any] | None = None,
        allowed_hosts: list[str] | tuple[str, ...] | None = None,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
    ) -> tuple[bool, str | None]:
        """Enforce ownership, consent, anti-SSRF, and traffic hard caps before load generation."""
        ok_net, net_msg = verify_perf_target_prerequisites(
            action_label="E17 load test",
            target_url=target_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allowed_hosts=allowed_hosts,
            allow_loopback_fixture=allow_loopback_fixture,
            raise_on_refusal=raise_on_refusal,
        )
        if not ok_net:
            return False, net_msg

        if spec is not None:
            parsed_spec = spec if isinstance(spec, LoadTestSpec) else LoadTestSpec.model_validate(spec)
            parsed_limits = (
                approved_limits
                if isinstance(approved_limits, ApprovedTrafficLimits) or approved_limits is None
                else ApprovedTrafficLimits.model_validate(approved_limits)
            )
            ok_lim, lim_msg = validate_load_limits(parsed_spec, parsed_limits)
            if not ok_lim:
                if raise_on_refusal:
                    raise LoadLimitExceededError(lim_msg or "Load limits exceeded.")
                return False, lim_msg

        return True, None

    def _run_bounded_load(
        self,
        spec: LoadTestSpec,
        *,
        approved_limits: ApprovedTrafficLimits,
        allow_loopback_fixture: bool,
        cancel_token: threading.Event | None,
        client_fn: LoadClientCallable | None,
    ) -> tuple[list[_SampleResult], dict[str, Any]]:
        cancel_event = cancel_token if cancel_token is not None else threading.Event()
        max_requests = min(
            HARD_MAX_REQUESTS,
            approved_limits.max_total_requests,
            max(1, int(math.ceil(spec.target_rps * spec.duration_seconds))),
        )

        if cancel_event.is_set():
            return [], {
                "cancelled": True,
                "total_requests": 0,
                "successful_requests": 0,
                "failed_requests": 0,
                "error_rate": 0.0,
                "actual_rps": 0.0,
                "elapsed_seconds": 0.0,
                "p50_ms": 0.0,
                "p95_ms": 0.0,
                "p99_ms": 0.0,
                "max_ms": 0.0,
                "max_requests_cap": max_requests,
            }

        origin = None
        pinned_url = None
        worker_count = min(spec.vus, max_requests)
        shared_client: httpx.Client | None = None
        if client_fn is None:
            origin, pinned_url, _ = resolve_perf_destination(
                spec.target_url,
                allowed_hosts=spec.allowed_hosts,
                allow_loopback_fixture=allow_loopback_fixture,
            )
            client_kwargs: dict[str, Any] = {
                "timeout": spec.request_timeout_seconds,
                "follow_redirects": False,
                "trust_env": False,
                "limits": httpx.Limits(
                    max_connections=worker_count,
                    max_keepalive_connections=worker_count,
                ),
            }
            if origin.scheme == "http":
                client_kwargs["verify"] = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            shared_client = httpx.Client(**client_kwargs)

        interval = 1.0 / float(spec.target_rps)
        start_mono = time.monotonic()
        deadline = start_mono + float(spec.duration_seconds)

        state_lock = threading.Lock()
        issued_count = 0
        next_slot = start_mono
        samples: list[_SampleResult] = []
        samples_lock = threading.Lock()

        def _claim_slot() -> tuple[bool, float]:
            nonlocal issued_count, next_slot
            with state_lock:
                if cancel_event.is_set():
                    return False, 0.0
                now = time.monotonic()
                if now >= deadline or issued_count >= max_requests:
                    return False, 0.0
                slot_time = max(now, next_slot)
                if slot_time >= deadline:
                    return False, 0.0
                issued_count += 1
                next_slot = slot_time + interval
                return True, slot_time

        def _worker() -> None:
            while not cancel_event.is_set():
                claimed, slot_time = _claim_slot()
                if not claimed:
                    break
                wait_for = slot_time - time.monotonic()
                if wait_for > 0:
                    if cancel_event.wait(timeout=wait_for):
                        break
                if cancel_event.is_set() or time.monotonic() >= deadline:
                    break

                req_start = time.monotonic()
                try:
                    if client_fn is not None:
                        resp = client_fn(
                            spec.method,
                            spec.target_url,
                            headers=dict(spec.headers),
                            json_body=spec.json_body,
                            timeout=spec.request_timeout_seconds,
                        )
                        elapsed_ms = (time.monotonic() - req_start) * 1000.0
                        sample = _coerce_sample_from_client(resp, elapsed_ms)
                    else:
                        assert shared_client is not None and origin is not None and pinned_url is not None
                        req_headers = dict(spec.headers)
                        req_headers.setdefault("Host", origin.netloc.decode("ascii"))
                        req_headers.setdefault("User-Agent", f"SecureScan-LoadTest/{self.tool_name}")
                        req_headers.setdefault("Accept-Encoding", "identity")
                        remaining = max(0.05, deadline - time.monotonic())
                        per_req_timeout = min(spec.request_timeout_seconds, remaining)
                        with shared_client.stream(
                            spec.method,
                            str(pinned_url),
                            headers=req_headers,
                            json=spec.json_body,
                            timeout=per_req_timeout,
                        ) as resp:
                            chunks: list[bytes] = []
                            total_bytes = 0
                            for chunk in resp.iter_bytes():
                                if cancel_event.is_set():
                                    break
                                total_bytes += len(chunk)
                                if total_bytes > MAX_RESPONSE_BYTES:
                                    raise ValueError(
                                        f"Response exceeded MAX_RESPONSE_BYTES={MAX_RESPONSE_BYTES}."
                                    )
                                chunks.append(chunk)
                            elapsed_ms = (time.monotonic() - req_start) * 1000.0
                            text = b"".join(chunks).decode("utf-8", errors="replace")
                            sample = _SampleResult(
                                status_code=resp.status_code,
                                latency_ms=elapsed_ms,
                                secret_leaked=(bool(text) and redact_evidence_text(text) != text),
                                redacted_excerpt=redact_evidence_text(text[:500]),
                            )
                except (TimeoutError, httpx.TimeoutException) as exc:
                    elapsed_ms = (time.monotonic() - req_start) * 1000.0
                    sample = _SampleResult(
                        status_code=None,
                        latency_ms=elapsed_ms,
                        error=redact_evidence_text(str(exc) or "request timed out"),
                        timed_out=True,
                    )
                except Exception as exc:
                    elapsed_ms = (time.monotonic() - req_start) * 1000.0
                    sample = _SampleResult(
                        status_code=None,
                        latency_ms=elapsed_ms,
                        error=redact_evidence_text(str(exc) or type(exc).__name__),
                    )

                with samples_lock:
                    samples.append(sample)

        threads = [
            threading.Thread(
                target=_worker,
                name=f"e17-vu-{idx}",
                daemon=True,
            )
            for idx in range(worker_count)
        ]
        try:
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        finally:
            if shared_client is not None:
                shared_client.close()

        elapsed_seconds = max(0.001, time.monotonic() - start_mono)
        latencies = sorted(s.latency_ms for s in samples)
        total_requests = len(samples)
        successful = sum(
            1 for s in samples if s.error is None and s.status_code in spec.expected_statuses
        )
        failed = total_requests - successful
        error_rate = (failed / total_requests) if total_requests > 0 else 0.0

        summary = {
            "cancelled": cancel_event.is_set(),
            "total_requests": total_requests,
            "successful_requests": successful,
            "failed_requests": failed,
            "error_rate": round(error_rate, 4),
            "actual_rps": round(total_requests / elapsed_seconds, 3),
            "elapsed_seconds": round(elapsed_seconds, 4),
            "p50_ms": round(_percentile(latencies, 50.0), 2),
            "p95_ms": round(_percentile(latencies, 95.0), 2),
            "p99_ms": round(_percentile(latencies, 99.0), 2),
            "max_ms": round(max(latencies) if latencies else 0.0, 2),
            "max_requests_cap": max_requests,
            "approved_limits": approved_limits.model_dump(),
        }
        return samples, summary

    def execute_canonical(
        self,
        *,
        spec: LoadTestSpec | dict[str, Any] | None = None,
        target_url: str | None = None,
        raw_report: Any = None,
        target_verified: bool,
        consent_recorded: bool,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        approved_limits: ApprovedTrafficLimits | dict[str, Any] | None = None,
        cancel_token: threading.Event | None = None,
        client_fn: LoadClientCallable | None = None,
        registry: EngineRegistry | None = None,
        allow_fixture_mode: bool = False,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Execute bounded load test (or normalize raw k6/Locust report) into WO-04 findings."""
        exec_ref = f"e17-{self.tool_name}-{uuid4().hex[:12]}"

        parsed_spec: LoadTestSpec | None = None
        if spec is not None:
            try:
                parsed_spec = spec if isinstance(spec, LoadTestSpec) else LoadTestSpec.model_validate(spec)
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
                    reason=f"Malformed LoadTestSpec: {exc}",
                    execution_ref=exec_ref,
                )
        elif target_url is not None:
            try:
                parsed_spec = LoadTestSpec(target_url=target_url)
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
                    reason=f"Malformed target_url for LoadTestSpec: {exc}",
                    execution_ref=exec_ref,
                )

        try:
            parsed_limits = (
                approved_limits
                if isinstance(approved_limits, ApprovedTrafficLimits)
                else (
                    ApprovedTrafficLimits.model_validate(approved_limits)
                    if approved_limits is not None
                    else ApprovedTrafficLimits()
                )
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
                reason=f"Malformed ApprovedTrafficLimits: {exc}",
                execution_ref=exec_ref,
            )

        effective_url = (
            parsed_spec.target_url
            if parsed_spec is not None
            else (raw_report.get("target_url", "") if isinstance(raw_report, dict) else "")
        )
        ok_pre, pre_msg = self.verify_prerequisites(
            target_url=effective_url or (target_url or ""),
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            spec=parsed_spec,
            approved_limits=parsed_limits,
            allowed_hosts=parsed_spec.allowed_hosts if parsed_spec else None,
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
                reason=pre_msg or "Refused E17 load test prerequisites.",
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

        if parsed_spec is None:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="E17 load test requires a LoadTestSpec, target_url, or raw_report.",
                execution_ref=exec_ref,
            )

        samples, summary = self._run_bounded_load(
            parsed_spec,
            approved_limits=parsed_limits,
            allow_loopback_fixture=allow_loopback_fixture,
            cancel_token=cancel_token,
            client_fn=client_fn,
        )

        endpoint_url = urlparse(parsed_spec.target_url).path or "/"
        records: list[dict[str, Any]] = []

        if any(s.secret_leaked for s in samples):
            leaked_sample = next(s for s in samples if s.secret_leaked)
            records.append(
                {
                    "rule_id": "load-test-secret-leakage",
                    "title": "Load Test Response Exposed Credential Material",
                    "description": "Target returned credential material during load execution (redacted at parser boundary).",
                    "category": "data_exposure",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint_url,
                    "method": parsed_spec.method,
                    "snippet": leaked_sample.redacted_excerpt,
                    "cwe_ids": ["CWE-200"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        if summary["cancelled"]:
            records.append(
                {
                    "rule_id": "load-test-cancelled-mid-run",
                    "title": f"Load Test Cancelled Mid-Run ({summary['total_requests']} requests completed)",
                    "description": (
                        f"Load test stopped via cancel_token after {summary['total_requests']} requests "
                        f"in {summary['elapsed_seconds']}s."
                    ),
                    "category": "performance",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint_url,
                    "method": parsed_spec.method,
                    "snippet": f"cancelled=True, total_requests={summary['total_requests']}",
                    "evidence_state": EvidenceState.NOT_VERIFIED,
                }
            )
            exec_res = PerfResilienceExecutionResult(
                engine_id=self.engine_id,
                tool_name=self.tool_name,
                version=self.version,
                status="CANCELLED",
                exit_code=None,
                error_message="Load test cancelled mid-run via cancel_token.",
                execution_ref=exec_ref,
                duration_ms=int(summary["elapsed_seconds"] * 1000),
                records=records,
                metadata=summary,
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

        if summary["total_requests"] == 0:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="Load test executed zero requests.",
                execution_ref=exec_ref,
                metadata=summary,
            )

        # If every single request crashed or timed out with no HTTP response -> ERROR
        if all(s.error is not None for s in samples):
            all_timed_out = all(s.timed_out for s in samples)
            first_err = samples[0].error or "Target unreachable during load test."
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                exit_code=124 if all_timed_out else 2,
                status="TIMEOUT" if all_timed_out else "FAILED",
                reason=f"All {summary['total_requests']} load test requests failed: {first_err}",
                execution_ref=exec_ref,
                metadata=summary,
            )

        failed_sla = False
        if summary["error_rate"] > parsed_spec.max_error_rate:
            failed_sla = True
            records.append(
                {
                    "rule_id": "load-test-error-rate-exceeded",
                    "title": f"Load Test Error Rate {summary['error_rate']:.2%} Exceeded Threshold {parsed_spec.max_error_rate:.2%}",
                    "description": (
                        f"{summary['failed_requests']}/{summary['total_requests']} requests failed "
                        f"at {summary['actual_rps']} RPS."
                    ),
                    "category": "performance",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint_url,
                    "method": parsed_spec.method,
                    "snippet": f"error_rate={summary['error_rate']}, failed={summary['failed_requests']}/{summary['total_requests']}",
                    "cwe_ids": ["CWE-400"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        if summary["p95_ms"] > parsed_spec.p95_latency_threshold_ms:
            failed_sla = True
            records.append(
                {
                    "rule_id": "load-test-latency-sla-breach",
                    "title": f"Load Test P95 Latency {summary['p95_ms']}ms Exceeded SLA {parsed_spec.p95_latency_threshold_ms}ms",
                    "description": (
                        f"Measured p95={summary['p95_ms']}ms, p99={summary['p99_ms']}ms, "
                        f"max={summary['max_ms']}ms over {summary['total_requests']} requests."
                    ),
                    "category": "performance",
                    "severity": "MEDIUM",
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint_url,
                    "method": parsed_spec.method,
                    "snippet": f"p95_ms={summary['p95_ms']}, threshold_ms={parsed_spec.p95_latency_threshold_ms}",
                    "cwe_ids": ["CWE-400"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        if not failed_sla and not any(r.get("evidence_state") == EvidenceState.FAIL for r in records):
            records.append(
                {
                    "rule_id": "pass-load-test-within-limits",
                    "title": f"Bounded Load Test Passed ({summary['total_requests']} reqs, p95={summary['p95_ms']}ms)",
                    "description": (
                        f"Completed {summary['total_requests']} requests at {summary['actual_rps']} RPS "
                        f"(error_rate={summary['error_rate']:.2%}, p95={summary['p95_ms']}ms)."
                    ),
                    "category": "performance",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint_url,
                    "method": parsed_spec.method,
                    "snippet": (
                        f"total={summary['total_requests']}, rps={summary['actual_rps']}, "
                        f"p95_ms={summary['p95_ms']}, error_rate={summary['error_rate']}"
                    ),
                    "evidence_state": EvidenceState.PASS,
                }
            )

        exec_res = PerfResilienceExecutionResult(
            engine_id=self.engine_id,
            tool_name=self.tool_name,
            version=self.version,
            status="COMPLETED",
            exit_code=0,
            execution_ref=exec_ref,
            duration_ms=int(summary["elapsed_seconds"] * 1000),
            records=records,
            metadata=summary,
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


class K6Adapter(_BaseLoadTestingAdapter):
    """E17 k6 load testing adapter."""

    tool_name = "k6"
    version = "0.55.0"

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict):
            raise ValueError("Expected k6 JSON summary object.")
        if "records" in payload and isinstance(payload["records"], list):
            return list(payload["records"])

        metrics = payload.get("metrics")
        if not isinstance(metrics, dict) or not metrics:
            raise ValueError("Expected k6 summary JSON containing 'metrics' or 'records'.")

        endpoint = str(payload.get("target_url") or "/")
        records: list[dict[str, Any]] = []

        # Evaluate explicit k6 thresholds if present
        for metric_name, metric_obj in metrics.items():
            if not isinstance(metric_obj, dict):
                raise ValueError(f"k6 metric '{metric_name}' must be an object.")
            thresholds = metric_obj.get("thresholds")
            if isinstance(thresholds, dict):
                for expr, info in thresholds.items():
                    ok = info.get("ok") if isinstance(info, dict) else bool(info)
                    if ok is False:
                        records.append(
                            {
                                "rule_id": f"k6.threshold.{metric_name}",
                                "title": f"k6 Threshold Failed ({metric_name}: {expr})",
                                "description": redact_evidence_text(
                                    f"k6 metric '{metric_name}' breached threshold '{expr}'."
                                ),
                                "category": "performance",
                                "severity": "HIGH" if "failed" in metric_name else "MEDIUM",
                                "confidence": "CONFIRMED",
                                "endpoint": endpoint,
                                "snippet": redact_evidence_text(f"{metric_name}: {expr} ok=False"),
                                "cwe_ids": ["CWE-400"],
                                "evidence_state": EvidenceState.FAIL,
                            }
                        )

        http_failed = metrics.get("http_req_failed", {}).get("values", {})
        if isinstance(http_failed, dict) and "rate" in http_failed:
            rate = float(http_failed["rate"])
            if rate > 0.05 and not any(r["rule_id"] == "k6.threshold.http_req_failed" for r in records):
                records.append(
                    {
                        "rule_id": "k6.http_req_failed.rate",
                        "title": f"k6 High HTTP Failure Rate ({rate:.2%})",
                        "description": f"k6 reported http_req_failed rate={rate:.4f}.",
                        "category": "performance",
                        "severity": "HIGH",
                        "confidence": "CONFIRMED",
                        "endpoint": endpoint,
                        "snippet": f"http_req_failed.rate={rate}",
                        "cwe_ids": ["CWE-400"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )

        if not records:
            req_count = metrics.get("http_reqs", {}).get("values", {}).get("count", 0)
            p95 = metrics.get("http_req_duration", {}).get("values", {}).get("p(95)", 0.0)
            if not req_count and not metrics.get("http_req_duration"):
                raise ValueError("k6 metrics object missing recognizable http_reqs/http_req_duration data.")
            records.append(
                {
                    "rule_id": "pass-k6-thresholds-met",
                    "title": f"k6 Load Test Thresholds Met (requests={req_count}, p95={p95}ms)",
                    "description": "All k6 thresholds and error checks passed.",
                    "category": "performance",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint,
                    "snippet": f"requests={req_count}, p95={p95}ms",
                    "evidence_state": EvidenceState.PASS,
                }
            )
        return records


class LocustAdapter(_BaseLoadTestingAdapter):
    """E17 Locust load testing adapter."""

    tool_name = "locust"
    version = "2.32.4"

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict):
            raise ValueError("Expected Locust JSON stats object.")
        if "records" in payload and isinstance(payload["records"], list):
            return list(payload["records"])

        stats = payload.get("stats")
        if not isinstance(stats, list) or not stats:
            raise ValueError("Expected Locust report containing non-empty 'stats' list or 'records'.")

        records: list[dict[str, Any]] = []
        max_error_rate = float(payload.get("max_error_rate", 0.05))
        max_p95_ms = float(payload.get("p95_latency_threshold_ms", 1000.0))

        for idx, entry in enumerate(stats):
            if not isinstance(entry, dict):
                raise ValueError(f"Locust stats entry at index {idx} must be an object.")
            name = str(entry.get("name") or "/")
            method = str(entry.get("method") or "GET").upper()
            num_requests = int(entry.get("num_requests", 0))
            num_failures = int(entry.get("num_failures", 0))
            p95 = float(entry.get("ninety_fifth_response_time") or entry.get("p95_response_time") or 0.0)
            if num_requests <= 0:
                continue
            err_rate = num_failures / num_requests
            if err_rate > max_error_rate:
                records.append(
                    {
                        "rule_id": "locust.error_rate_exceeded",
                        "title": f"Locust High Error Rate on {method} {name} ({err_rate:.2%})",
                        "description": f"{num_failures}/{num_requests} requests failed.",
                        "category": "performance",
                        "severity": "HIGH",
                        "confidence": "CONFIRMED",
                        "endpoint": name,
                        "method": method,
                        "snippet": redact_evidence_text(f"num_failures={num_failures}, num_requests={num_requests}"),
                        "cwe_ids": ["CWE-400"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )
            elif p95 > max_p95_ms:
                records.append(
                    {
                        "rule_id": "locust.p95_latency_exceeded",
                        "title": f"Locust P95 Latency Exceeded on {method} {name} ({p95}ms)",
                        "description": f"P95 response time {p95}ms exceeded threshold {max_p95_ms}ms.",
                        "category": "performance",
                        "severity": "MEDIUM",
                        "confidence": "CONFIRMED",
                        "endpoint": name,
                        "method": method,
                        "snippet": f"p95_ms={p95}, threshold_ms={max_p95_ms}",
                        "cwe_ids": ["CWE-400"],
                        "evidence_state": EvidenceState.FAIL,
                    }
                )
            else:
                records.append(
                    {
                        "rule_id": "pass-locust-endpoint-sla",
                        "title": f"Locust Endpoint SLA Met ({method} {name})",
                        "description": f"{num_requests} requests, {num_failures} failures, p95={p95}ms.",
                        "category": "performance",
                        "severity": "INFO",
                        "confidence": "CONFIRMED",
                        "endpoint": name,
                        "method": method,
                        "snippet": f"requests={num_requests}, p95_ms={p95}",
                        "evidence_state": EvidenceState.PASS,
                    }
                )

        if not records:
            raise ValueError("Locust stats contained zero executed requests.")
        return records


LoadTestingAdapter = K6Adapter
