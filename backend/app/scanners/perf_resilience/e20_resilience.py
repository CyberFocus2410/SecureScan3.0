"""E20 — Resilience & Recovery checks (Circuit-breaker, Retry/Backoff, Graceful Degradation, Recovery) (WO-10).

Enforces:
- Verified target ownership (`target_verified=True`) and recorded consent (`consent_recorded=True`)
- Anti-SSRF validation (`verify_perf_target_prerequisites` + pinned destination; `allow_loopback_fixture`
  strictly restricted to canonical loopback hosts)
- EngineRegistry E20 capability gate (unavailable/non-active by default)
- Bounded circuit-breaker, retry/exponential backoff, graceful-degradation, and recovery verification
- Honest failure semantics: crash/timeout/malformed -> Error, unverified/unavailable/cancelled -> Not Verified
- Parser-boundary secret redaction (`[REDACTED:<type>]`)
"""
from __future__ import annotations

import json
import re
import ssl
import threading
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Callable
from urllib.parse import urljoin
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field

from app.core.domain_enums import EvidenceTier
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text, redact_payload
from app.execution.engine_registry import EngineRegistry
from app.scanners.perf_resilience.base import (
    BasePerfResilienceAdapter,
    PerfResilienceExecutionResult,
    resolve_perf_destination,
    verify_perf_target_prerequisites,
)

ResilienceClientCallable = Callable[..., Any]

MAX_RESPONSE_BYTES: int = 524_288
_RETRYABLE_STATUSES: frozenset[int] = frozenset({429, 502, 503, 504})
_STACK_TRACE_RE = re.compile(
    r"(Traceback \(most recent call last\)|sqlalchemy\.exc\.|psycopg2\.|sqlite3\.OperationalError|at .+\.py:\d+)",
    re.IGNORECASE,
)


class CircuitState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitOpenError(RuntimeError):
    """Raised when a CircuitBreaker is OPEN and short-circuits an outbound call."""


class ResiliencePolicyConfig(BaseModel):
    """Bounded configuration for E20 circuit-breaker, retry/backoff, degradation, and recovery checks."""

    model_config = ConfigDict(extra="forbid")

    failure_threshold: int = Field(default=3, ge=1, le=20)
    recovery_timeout_seconds: float = Field(default=0.1, gt=0.0, le=30.0)
    half_open_max_calls: int = Field(default=1, ge=1, le=5)
    max_retries: int = Field(default=3, ge=0, le=10)
    base_backoff_seconds: float = Field(default=0.01, ge=0.0, le=5.0)
    max_backoff_seconds: float = Field(default=0.1, ge=0.0, le=10.0)
    backoff_multiplier: float = Field(default=2.0, ge=1.0, le=4.0)
    request_timeout_seconds: float = Field(default=3.0, gt=0.0, le=15.0)
    expected_healthy_statuses: tuple[int, ...] = (200,)
    expected_degraded_statuses: tuple[int, ...] = (200, 206, 429, 503)
    circuit_probe_path: str = "/fault"
    retry_path: str = "/retry"
    degraded_path: str = "/degraded"
    recovery_path: str = "/health"


class CircuitBreaker:
    """Thread-safe bounded circuit breaker with CLOSED -> OPEN -> HALF_OPEN -> CLOSED transitions."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_timeout_seconds: float = 0.1,
        half_open_max_calls: int = 1,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1.")
        if recovery_timeout_seconds <= 0:
            raise ValueError("recovery_timeout_seconds must be > 0.")
        if half_open_max_calls < 1:
            raise ValueError("half_open_max_calls must be >= 1.")

        self.failure_threshold = failure_threshold
        self.recovery_timeout_seconds = recovery_timeout_seconds
        self.half_open_max_calls = half_open_max_calls
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._half_open_successes = 0
        self._half_open_inflight = 0
        self._opened_at: float | None = None
        self.short_circuited_count = 0
        self.transitions: list[str] = []

    @property
    def state(self) -> CircuitState:
        with self._lock:
            self._maybe_transition_to_half_open()
            return self._state

    def _maybe_transition_to_half_open(self) -> None:
        if (
            self._state == CircuitState.OPEN
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self.recovery_timeout_seconds
        ):
            self._state = CircuitState.HALF_OPEN
            self._half_open_successes = 0
            self._half_open_inflight = 0
            self.transitions.append("open->half_open")

    def allow_request(self) -> bool:
        with self._lock:
            self._maybe_transition_to_half_open()
            if self._state == CircuitState.CLOSED:
                return True
            if self._state == CircuitState.OPEN:
                self.short_circuited_count += 1
                return False
            if self._half_open_inflight < self.half_open_max_calls:
                self._half_open_inflight += 1
                return True
            self.short_circuited_count += 1
            return False

    def record_success(self) -> CircuitState:
        with self._lock:
            if self._state == CircuitState.HALF_OPEN:
                self._half_open_inflight = max(0, self._half_open_inflight - 1)
                self._half_open_successes += 1
                if self._half_open_successes >= self.half_open_max_calls:
                    self._state = CircuitState.CLOSED
                    self._consecutive_failures = 0
                    self._opened_at = None
                    self.transitions.append("half_open->closed")
            else:
                self._consecutive_failures = 0
            return self._state

    def record_failure(self) -> CircuitState:
        with self._lock:
            if self._state == CircuitState.HALF_OPEN:
                self._half_open_inflight = max(0, self._half_open_inflight - 1)
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()
                self.transitions.append("half_open->open")
            elif self._state == CircuitState.CLOSED:
                self._consecutive_failures += 1
                if self._consecutive_failures >= self.failure_threshold:
                    self._state = CircuitState.OPEN
                    self._opened_at = self._clock()
                    self.transitions.append("closed->open")
            return self._state

    def call(self, fn: Callable[[], Any]) -> Any:
        if not self.allow_request():
            raise CircuitOpenError("Circuit breaker is OPEN; outbound call short-circuited.")
        try:
            result = fn()
        except Exception:
            self.record_failure()
            raise
        self.record_success()
        return result


@dataclass(frozen=True)
class _ProbeResponse:
    status_code: int
    headers: dict[str, str]
    text: str
    json_body: Any = None
    elapsed_ms: float = 0.0


def _coerce_probe_response(resp: Any, elapsed_ms: float = 0.0) -> _ProbeResponse:
    if isinstance(resp, _ProbeResponse):
        return resp
    if isinstance(resp, dict):
        if "status_code" not in resp:
            raise ValueError("Resilience client_fn dict missing 'status_code'.")
        headers = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
        json_body = resp.get("json_body", resp.get("json"))
        text = str(resp.get("text") or (json.dumps(json_body) if json_body is not None else ""))
        return _ProbeResponse(
            status_code=int(resp["status_code"]),
            headers=headers,
            text=text,
            json_body=json_body,
            elapsed_ms=float(resp.get("elapsed_ms") or elapsed_ms),
        )
    if hasattr(resp, "status_code"):
        headers = {str(k).lower(): str(v) for k, v in getattr(resp, "headers", {}).items()}
        text = str(getattr(resp, "text", "") or "")
        json_body = None
        if hasattr(resp, "json") and callable(resp.json):
            try:
                json_body = resp.json()
            except Exception:
                json_body = None
        return _ProbeResponse(
            status_code=int(resp.status_code),
            headers=headers,
            text=text,
            json_body=json_body,
            elapsed_ms=elapsed_ms,
        )
    raise ValueError(f"Unsupported response object from client_fn: {type(resp).__name__}")


def _build_pinned_probe_client(
    base_url: str,
    *,
    allowed_hosts: list[str] | tuple[str, ...] | None,
    allow_loopback_fixture: bool,
    timeout_seconds: float,
) -> tuple[ResilienceClientCallable, Callable[[], None]]:
    """Create a bounded, SSRF-pinned HTTP probe caller reusing one non-redirecting client."""
    origin_base, _, _ = resolve_perf_destination(
        base_url,
        allowed_hosts=allowed_hosts,
        allow_loopback_fixture=allow_loopback_fixture,
    )
    client_kwargs: dict[str, Any] = {
        "timeout": timeout_seconds,
        "follow_redirects": False,
        "trust_env": False,
    }
    if origin_base.scheme == "http":
        client_kwargs["verify"] = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    shared_client = httpx.Client(**client_kwargs)

    def _call(method: str, full_url: str, *, timeout: float | None = None) -> _ProbeResponse:
        origin, pinned_url, _ = resolve_perf_destination(
            full_url,
            allowed_hosts=allowed_hosts,
            allow_loopback_fixture=allow_loopback_fixture,
        )
        req_headers = {
            "Host": origin.netloc.decode("ascii"),
            "User-Agent": "SecureScan-Resilience/3.0",
            "Accept-Encoding": "identity",
        }
        t0 = time.monotonic()
        with shared_client.stream(
            method.upper(),
            str(pinned_url),
            headers=req_headers,
            timeout=timeout or timeout_seconds,
        ) as resp:
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > MAX_RESPONSE_BYTES:
                    raise ValueError(f"Resilience probe response exceeded {MAX_RESPONSE_BYTES} bytes.")
                chunks.append(chunk)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            text = b"".join(chunks).decode("utf-8", errors="replace")
            json_body = None
            try:
                json_body = json.loads(text) if text.strip() else None
            except json.JSONDecodeError:
                json_body = None
            return _ProbeResponse(
                status_code=resp.status_code,
                headers={k.lower(): v for k, v in resp.headers.items()},
                text=text,
                json_body=json_body,
                elapsed_ms=elapsed_ms,
            )

    return _call, shared_client.close


class ResilienceRecoveryAdapter(BasePerfResilienceAdapter):
    """E20 Resilience & Recovery assurance adapter."""

    engine_id = "E20"
    tool_name = "resilience_recovery"
    version = "1.0.0"
    timeout_seconds = 60
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e20_resilience_recovery"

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
        """Enforce ownership, consent, and anti-SSRF before resilience probing."""
        return verify_perf_target_prerequisites(
            action_label="E20 resilience & recovery probe",
            target_url=target_url,
            target_verified=target_verified,
            consent_recorded=consent_recorded,
            allowed_hosts=allowed_hosts,
            allow_loopback_fixture=allow_loopback_fixture,
            raise_on_refusal=raise_on_refusal,
        )

    def _extract_records(self, payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict):
            raise ValueError("Expected E20 resilience JSON object.")
        if "records" in payload and isinstance(payload["records"], list):
            return list(payload["records"])

        checks = payload.get("checks")
        if not isinstance(checks, list) or not checks:
            raise ValueError("Expected E20 resilience payload with non-empty 'checks' or 'records' list.")

        records: list[dict[str, Any]] = []
        for idx, item in enumerate(checks):
            if not isinstance(item, dict):
                raise ValueError(f"E20 check entry at index {idx} must be an object.")
            check_name = str(item.get("name") or item.get("check") or "").strip()
            status = str(item.get("status") or "").strip().upper()
            if not check_name or not status:
                raise ValueError(f"E20 check entry at index {idx} missing 'name' or 'status'.")

            if status in ("ERROR", "TIMEOUT", "CRASH"):
                ev_state = EvidenceState.ERROR
                sev = "HIGH"
            elif status in ("FAIL", "FAILED"):
                ev_state = EvidenceState.FAIL
                sev = str(item.get("severity") or "HIGH")
            elif status in ("PASS", "OK", "PASSED"):
                ev_state = EvidenceState.PASS
                sev = "INFO"
            elif status in ("NOT_VERIFIED", "UNVERIFIED"):
                ev_state = EvidenceState.NOT_VERIFIED
                sev = "INFO"
            else:
                raise ValueError(f"Unknown E20 check status '{status}'.")

            endpoint = redact_evidence_text(str(item.get("endpoint") or payload.get("target_url") or "/"))
            records.append(
                {
                    "rule_id": item.get("rule_id") or f"resilience.{check_name}",
                    "title": redact_evidence_text(str(item.get("title") or f"Resilience Check {check_name} ({status})")),
                    "description": redact_evidence_text(str(item.get("message") or f"{check_name}: status={status}")),
                    "category": "resilience",
                    "severity": sev,
                    "confidence": "CONFIRMED",
                    "endpoint": endpoint,
                    "method": "GET",
                    "snippet": redact_evidence_text(str(item.get("snippet") or f"{check_name}={status}")),
                    "cwe_ids": item.get("cwe_ids") or ([] if ev_state == EvidenceState.PASS else ["CWE-755"]),
                    "evidence_state": ev_state,
                }
            )
        return records

    @staticmethod
    def _build_url(base_url: str, path: str) -> str:
        clean_base = base_url.rstrip("/") + "/"
        clean_path = path.lstrip("/")
        return urljoin(clean_base, clean_path) if clean_path else base_url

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
        policy: ResiliencePolicyConfig | dict[str, Any] | None = None,
        client_fn: ResilienceClientCallable | None = None,
        cancel_token: threading.Event | None = None,
        allowed_hosts: list[str] | tuple[str, ...] | None = None,
        registry: EngineRegistry | None = None,
        allow_fixture_mode: bool = False,
        allow_loopback_fixture: bool = False,
        raise_on_refusal: bool = False,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Execute circuit-breaker, retry/backoff, graceful-degradation, and recovery checks."""
        exec_ref = f"e20-resilience-{uuid4().hex[:12]}"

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
                reason=pre_msg or "Refused E20 resilience probe prerequisites.",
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

        try:
            cfg = (
                policy
                if isinstance(policy, ResiliencePolicyConfig)
                else (ResiliencePolicyConfig.model_validate(policy) if policy is not None else ResiliencePolicyConfig())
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
                reason=f"Malformed ResiliencePolicyConfig: {exc}",
                execution_ref=exec_ref,
            )

        cancel_event = cancel_token if cancel_token is not None else threading.Event()
        if cancel_event.is_set():
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="E20 resilience probe cancelled before start.",
                execution_ref=exec_ref,
                metadata={"cancelled": True},
            )

        close_caller: Callable[[], None] | None = None
        if client_fn is not None:
            caller = client_fn
        else:
            caller, close_caller = _build_pinned_probe_client(
                target_url,
                allowed_hosts=allowed_hosts,
                allow_loopback_fixture=allow_loopback_fixture,
                timeout_seconds=cfg.request_timeout_seconds,
            )

        try:
            return self._execute_resilience_probes(
                caller=caller,
                cfg=cfg,
                cancel_event=cancel_event,
                target_url=target_url,
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                exec_ref=exec_ref,
            )
        finally:
            if close_caller is not None:
                close_caller()

    def _execute_resilience_probes(
        self,
        *,
        caller: ResilienceClientCallable,
        cfg: ResiliencePolicyConfig,
        cancel_event: threading.Event,
        target_url: str,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        repo_revision: str,
        environment: str,
        scope: str,
        exec_ref: str,
    ) -> NormalizedAdapterResult:

        def _invoke(method: str, url: str) -> _ProbeResponse:
            t0 = time.monotonic()
            raw = caller(method, url, timeout=cfg.request_timeout_seconds)
            return _coerce_probe_response(raw, (time.monotonic() - t0) * 1000.0)

        breaker = CircuitBreaker(
            failure_threshold=cfg.failure_threshold,
            recovery_timeout_seconds=cfg.recovery_timeout_seconds,
            half_open_max_calls=cfg.half_open_max_calls,
        )
        records: list[dict[str, Any]] = []
        telemetry: dict[str, Any] = {}

        # --- Check 1: Circuit Breaker Trip & Short-Circuit ---
        fault_url = self._build_url(target_url, cfg.circuit_probe_path)
        cb_probes_sent = 0
        try:
            for _ in range(cfg.failure_threshold):
                if cancel_event.is_set():
                    break
                if not breaker.allow_request():
                    break
                cb_probes_sent += 1
                snap = _invoke("GET", fault_url)
                if snap.text and redact_evidence_text(snap.text) != snap.text:
                    records.append(
                        {
                            "rule_id": "resilience.secret-leakage-on-fault",
                            "title": "Fault Response Leaked Credential Material",
                            "description": "Fault endpoint leaked raw credential material (redacted at parser boundary).",
                            "category": "data_exposure",
                            "severity": "HIGH",
                            "confidence": "CONFIRMED",
                            "endpoint": fault_url,
                            "method": "GET",
                            "snippet": redact_evidence_text(snap.text[:300]),
                            "cwe_ids": ["CWE-200"],
                            "evidence_state": EvidenceState.FAIL,
                        }
                    )
                if snap.status_code >= 500 or snap.status_code == 429:
                    breaker.record_failure()
                else:
                    breaker.record_success()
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
                reason=f"Circuit-breaker probe timed out: {exc}",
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
                reason=f"Circuit-breaker probe failed: {exc}",
                execution_ref=exec_ref,
            )

        if cancel_event.is_set():
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="E20 resilience probe cancelled mid-run.",
                execution_ref=exec_ref,
                metadata={"cancelled": True},
            )

        short_circuited = not breaker.allow_request()
        telemetry["circuit_breaker"] = {
            "state_after_faults": breaker.state.value,
            "probes_sent": cb_probes_sent,
            "short_circuited": short_circuited,
            "short_circuited_count": breaker.short_circuited_count,
            "transitions": list(breaker.transitions),
        }
        if breaker.state == CircuitState.OPEN and short_circuited:
            records.append(
                {
                    "rule_id": "pass-resilience-circuit-breaker",
                    "title": f"Circuit Breaker Tripped to OPEN After {cb_probes_sent} Failures & Short-Circuited",
                    "description": "Circuit breaker opened at threshold and prevented cascading outbound requests.",
                    "category": "resilience",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "endpoint": fault_url,
                    "method": "GET",
                    "snippet": f"transitions={breaker.transitions}, short_circuited={short_circuited}",
                    "evidence_state": EvidenceState.PASS,
                }
            )
        else:
            records.append(
                {
                    "rule_id": "resilience.circuit-breaker-not-tripped",
                    "title": f"Circuit Breaker Did Not Open (state={breaker.state.value})",
                    "description": f"Fault endpoint did not trigger circuit breaker OPEN state within {cfg.failure_threshold} probes.",
                    "category": "resilience",
                    "severity": "MEDIUM",
                    "confidence": "HIGH",
                    "endpoint": fault_url,
                    "method": "GET",
                    "snippet": f"state={breaker.state.value}, probes_sent={cb_probes_sent}",
                    "cwe_ids": ["CWE-400"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        # --- Check 2: Bounded Retry & Exponential Backoff ---
        retry_url = self._build_url(target_url, cfg.retry_path)
        retry_attempts = 0
        retry_delays: list[float] = []
        retry_statuses: list[int] = []
        retry_succeeded = False
        try:
            for attempt in range(cfg.max_retries + 1):
                if cancel_event.is_set():
                    break
                retry_attempts += 1
                snap = _invoke("GET", retry_url)
                retry_statuses.append(snap.status_code)
                if snap.text and redact_evidence_text(snap.text) != snap.text:
                    records.append(
                        {
                            "rule_id": "resilience.secret-leakage-on-retry",
                            "title": "Retry Probe Response Leaked Credential Material",
                            "description": "Retry endpoint leaked raw credential material (redacted at parser boundary).",
                            "category": "data_exposure",
                            "severity": "HIGH",
                            "confidence": "CONFIRMED",
                            "endpoint": retry_url,
                            "method": "GET",
                            "snippet": redact_evidence_text(snap.text[:300]),
                            "cwe_ids": ["CWE-200"],
                            "evidence_state": EvidenceState.FAIL,
                        }
                    )
                if snap.status_code in cfg.expected_healthy_statuses:
                    retry_succeeded = True
                    break
                if snap.status_code not in _RETRYABLE_STATUSES or attempt == cfg.max_retries:
                    break
                delay = min(
                    cfg.max_backoff_seconds,
                    cfg.base_backoff_seconds * (cfg.backoff_multiplier ** attempt),
                )
                retry_delays.append(round(delay, 5))
                if delay > 0 and cancel_event.wait(timeout=delay):
                    break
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
                reason=f"Retry/backoff probe timed out: {exc}",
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
                reason=f"Retry/backoff probe failed: {exc}",
                execution_ref=exec_ref,
            )

        if cancel_event.is_set():
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="E20 resilience probe cancelled during retry/backoff check.",
                execution_ref=exec_ref,
                metadata={"cancelled": True},
            )

        monotonic_backoff = all(
            retry_delays[i] <= retry_delays[i + 1] for i in range(len(retry_delays) - 1)
        ) and all(d <= cfg.max_backoff_seconds for d in retry_delays)
        telemetry["retry_backoff"] = {
            "attempts": retry_attempts,
            "statuses": retry_statuses,
            "delays_seconds": retry_delays,
            "monotonic_capped_backoff": monotonic_backoff,
            "recovered_within_budget": retry_succeeded,
        }
        if retry_succeeded and monotonic_backoff:
            records.append(
                {
                    "rule_id": "pass-resilience-retry-backoff",
                    "title": f"Bounded Retry & Exponential Backoff Succeeded ({retry_attempts} attempts)",
                    "description": f"Transient responses recovered within max_retries={cfg.max_retries} with capped backoff.",
                    "category": "resilience",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "endpoint": retry_url,
                    "method": "GET",
                    "snippet": f"statuses={retry_statuses}, delays={retry_delays}",
                    "evidence_state": EvidenceState.PASS,
                }
            )
        else:
            records.append(
                {
                    "rule_id": "resilience.retry-budget-exhausted",
                    "title": f"Retry Budget Exhausted Without Recovery ({retry_attempts} attempts)",
                    "description": (
                        f"Target failed to recover within max_retries={cfg.max_retries}; "
                        f"statuses={retry_statuses}."
                    ),
                    "category": "resilience",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "endpoint": retry_url,
                    "method": "GET",
                    "snippet": f"statuses={retry_statuses}, delays={retry_delays}",
                    "cwe_ids": ["CWE-400", "CWE-755"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        # --- Check 3: Graceful Degradation ---
        degraded_url = self._build_url(target_url, cfg.degraded_path)
        try:
            deg_snap = _invoke("GET", degraded_url)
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
                reason=f"Graceful degradation probe timed out: {exc}",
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
                reason=f"Graceful degradation probe failed: {exc}",
                execution_ref=exec_ref,
            )

        has_stack_trace = bool(_STACK_TRACE_RE.search(deg_snap.text or ""))
        has_secret_leak = bool(deg_snap.text) and redact_evidence_text(deg_snap.text) != deg_snap.text
        degraded_status_ok = deg_snap.status_code in cfg.expected_degraded_statuses
        telemetry["graceful_degradation"] = {
            "status_code": deg_snap.status_code,
            "degraded_status_ok": degraded_status_ok,
            "has_stack_trace": has_stack_trace,
            "has_secret_leak": has_secret_leak,
        }
        if has_secret_leak:
            records.append(
                {
                    "rule_id": "resilience.degraded-secret-leakage",
                    "title": "Degraded Response Leaked Credential Material",
                    "description": "Degraded fallback endpoint exposed raw credential material (redacted at parser boundary).",
                    "category": "data_exposure",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "endpoint": degraded_url,
                    "method": "GET",
                    "snippet": redact_evidence_text(deg_snap.text[:300]),
                    "cwe_ids": ["CWE-200"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )
        if has_stack_trace or not degraded_status_ok:
            records.append(
                {
                    "rule_id": "resilience.ungraceful-degradation",
                    "title": f"Ungraceful Degradation Response (HTTP {deg_snap.status_code})",
                    "description": (
                        "Service returned unhandled error or stack trace instead of graceful fallback."
                        if has_stack_trace
                        else f"Degraded status HTTP {deg_snap.status_code} not in {list(cfg.expected_degraded_statuses)}."
                    ),
                    "category": "resilience",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "endpoint": degraded_url,
                    "method": "GET",
                    "snippet": redact_evidence_text((deg_snap.text or f"HTTP {deg_snap.status_code}")[:300]),
                    "cwe_ids": ["CWE-209" if has_stack_trace else "CWE-755"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )
        elif not has_secret_leak:
            records.append(
                {
                    "rule_id": "pass-resilience-graceful-degradation",
                    "title": f"Graceful Degradation Verified (HTTP {deg_snap.status_code})",
                    "description": "Degraded endpoint returned controlled fallback without stack traces or secret leaks.",
                    "category": "resilience",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "endpoint": degraded_url,
                    "method": "GET",
                    "snippet": redact_evidence_text((deg_snap.text or f"HTTP {deg_snap.status_code}")[:200]),
                    "evidence_state": EvidenceState.PASS,
                }
            )

        # --- Check 4: Recovery Verification (OPEN -> HALF_OPEN -> CLOSED) ---
        if breaker.state == CircuitState.OPEN:
            if cancel_event.wait(timeout=cfg.recovery_timeout_seconds + 0.01):
                return self.not_verified_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason="E20 resilience probe cancelled before recovery check.",
                    execution_ref=exec_ref,
                    metadata={"cancelled": True},
                )

        recovery_url = self._build_url(target_url, cfg.recovery_path)
        try:
            half_open_state = breaker.state
            rec_permitted = breaker.allow_request()
            rec_snap = _invoke("GET", recovery_url) if rec_permitted else None
        except (TimeoutError, httpx.TimeoutException) as exc:
            breaker.record_failure()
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
                reason=f"Recovery probe timed out: {exc}",
                execution_ref=exec_ref,
            )
        except Exception as exc:
            breaker.record_failure()
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"Recovery probe failed: {exc}",
                execution_ref=exec_ref,
            )

        recovered_ok = rec_snap is not None and rec_snap.status_code in cfg.expected_healthy_statuses
        if recovered_ok:
            breaker.record_success()
        else:
            breaker.record_failure()

        if rec_snap is not None and rec_snap.text and redact_evidence_text(rec_snap.text) != rec_snap.text:
            records.append(
                {
                    "rule_id": "resilience.recovery-secret-leakage",
                    "title": "Recovery Probe Leaked Credential Material",
                    "description": "Recovery endpoint exposed raw credential material (redacted at parser boundary).",
                    "category": "data_exposure",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "endpoint": recovery_url,
                    "method": "GET",
                    "snippet": redact_evidence_text(rec_snap.text[:300]),
                    "cwe_ids": ["CWE-200"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        telemetry["recovery"] = {
            "pre_probe_breaker_state": half_open_state.value,
            "post_probe_breaker_state": breaker.state.value,
            "status_code": rec_snap.status_code if rec_snap else None,
            "recovered_ok": recovered_ok,
            "transitions": list(breaker.transitions),
        }
        if recovered_ok and breaker.state == CircuitState.CLOSED:
            records.append(
                {
                    "rule_id": "pass-resilience-recovery",
                    "title": f"Service & Circuit Breaker Recovery Verified (HTTP {rec_snap.status_code})",
                    "description": "Service recovered to healthy status and circuit breaker closed cleanly.",
                    "category": "resilience",
                    "severity": "INFO",
                    "confidence": "CONFIRMED",
                    "endpoint": recovery_url,
                    "method": "GET",
                    "snippet": f"transitions={breaker.transitions}, status={rec_snap.status_code}",
                    "evidence_state": EvidenceState.PASS,
                }
            )
        else:
            records.append(
                {
                    "rule_id": "resilience.recovery-failed",
                    "title": "Service Failed Recovery Probe",
                    "description": (
                        f"Recovery probe returned HTTP {rec_snap.status_code if rec_snap else 'blocked'}; "
                        f"breaker state={breaker.state.value}."
                    ),
                    "category": "resilience",
                    "severity": "HIGH",
                    "confidence": "CONFIRMED",
                    "endpoint": recovery_url,
                    "method": "GET",
                    "snippet": f"breaker_state={breaker.state.value}, status={rec_snap.status_code if rec_snap else None}",
                    "cwe_ids": ["CWE-755"],
                    "evidence_state": EvidenceState.FAIL,
                }
            )

        exec_res = PerfResilienceExecutionResult(
            engine_id=self.engine_id,
            tool_name=self.tool_name,
            version=self.version,
            status="COMPLETED",
            exit_code=0,
            execution_ref=exec_ref,
            records=records,
            metadata=telemetry,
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
