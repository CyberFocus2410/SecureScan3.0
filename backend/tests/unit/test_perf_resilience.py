"""Unit tests for WO-10 Performance & Resilience engines (E17-E20)."""
from __future__ import annotations

import json
import shutil
import threading
from pathlib import Path

import pytest

from app.core.errors import ConsentRequiredError, SSRFBlockedError, TargetNotVerifiedError
from app.core.security import assert_no_raw_secret
from app.evidence.correlator import check_provenance_coverage
from app.evidence.schemas import CanonicalFinding, EvidenceState
from app.execution.engine_registry import EngineRegistry, EngineState
from app.scanners.perf_resilience import (
    HARD_MAX_DURATION_SECONDS,
    HARD_MAX_REQUESTS,
    HARD_MAX_RPS,
    HARD_MAX_VUS,
    PERF_RESILIENCE_ADAPTER_CLASSES,
    ApprovedTrafficLimits,
    AxeCoreAdapter,
    CircuitBreaker,
    CircuitOpenError,
    CircuitState,
    K6Adapter,
    LighthouseAdapter,
    LighthouseThresholds,
    LoadLimitExceededError,
    LoadTestSpec,
    LocustAdapter,
    ResiliencePolicyConfig,
    ResilienceRecoveryAdapter,
)

pytestmark = pytest.mark.perf_resilience

SYNTHETIC_SECRETS = (
    "AKIAIOSFODNN7EXAMPLE9999",
    "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig1234567890",
    "Sup3rSecretDbPass99",
)


def _ctx() -> dict[str, str]:
    return {
        "organization_id": "org-wo10",
        "project_id": "proj-wo10",
        "scan_id": "scan-wo10",
        "asset_id": "asset-wo10",
        "repo_revision": "deadbeef1234",
    }


def _active_registry(tmp_path: Path, engine_id: str) -> EngineRegistry:
    reg_copy = tmp_path / f"registry_{engine_id}.json"
    shutil.copyfile(EngineRegistry().path, reg_copy)
    reg = EngineRegistry(reg_copy)
    reg.set_state(engine_id, EngineState.ACTIVE)
    return reg


@pytest.mark.parametrize("tool_name,adapter_cls", list(PERF_RESILIENCE_ADAPTER_CLASSES.items()))
def test_wo10_adapters_declare_contract_and_block_unactivated_registry(
    tmp_path: Path, tool_name: str, adapter_cls
) -> None:
    adapter = adapter_cls()
    assert adapter.engine_id in {"E17", "E18", "E19", "E20"}
    assert adapter.tool_name == tool_name
    assert adapter.timeout_seconds > 0
    assert adapter.failure_semantics["crash"] == EvidenceState.ERROR.value
    assert adapter.failure_semantics["timeout"] == EvidenceState.ERROR.value
    assert adapter.failure_semantics["malformed_output"] == EvidenceState.ERROR.value
    assert adapter.failure_semantics["target_unverified"] == EvidenceState.NOT_VERIFIED.value
    assert adapter.failure_semantics["consent_missing"] == EvidenceState.NOT_VERIFIED.value
    assert adapter.failure_semantics["ssrf_blocked"] == EvidenceState.NOT_VERIFIED.value

    default_reg = EngineRegistry()
    assert not default_reg.is_runnable(adapter.engine_id)
    assert default_reg.get(adapter.engine_id).state == EngineState.UNAVAILABLE

    res = adapter.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        registry=default_reg,
        **_ctx(),
    )
    assert res.evidence_state == EvidenceState.NOT_VERIFIED
    assert res.evidence_state != EvidenceState.PASS

    active_reg = _active_registry(tmp_path, adapter.engine_id)
    assert active_reg.is_runnable(adapter.engine_id)


@pytest.mark.parametrize("adapter_cls", [K6Adapter, LocustAdapter, LighthouseAdapter, AxeCoreAdapter, ResilienceRecoveryAdapter])
@pytest.mark.parametrize(
    "bad_kwargs,exc_type",
    [
        ({"target_url": "https://app.example.com", "target_verified": False, "consent_recorded": True}, TargetNotVerifiedError),
        ({"target_url": "https://app.example.com", "target_verified": True, "consent_recorded": False}, ConsentRequiredError),
        ({"target_url": "http://169.254.169.254/latest/meta-data/", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
        ({"target_url": "http://10.0.0.5:8080/health", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
        ({"target_url": "http://192.168.1.50/api", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
        ({"target_url": "http://127.0.0.1:8000/", "target_verified": True, "consent_recorded": True, "allow_loopback_fixture": False}, SSRFBlockedError),
        ({"target_url": "http://localhost:8000/", "target_verified": True, "consent_recorded": True, "allow_loopback_fixture": False}, SSRFBlockedError),
        ({"target_url": "http://10.0.0.5:8080/", "target_verified": True, "consent_recorded": True, "allow_loopback_fixture": True}, SSRFBlockedError),
        ({"target_url": "http://2130706433/", "target_verified": True, "consent_recorded": True, "allow_loopback_fixture": True}, SSRFBlockedError),
        ({"target_url": "http://0x7f000001/", "target_verified": True, "consent_recorded": True, "allow_loopback_fixture": True}, SSRFBlockedError),
        ({"target_url": "https://portal.gov.in/api", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
        ({"target_url": "https://user:secretpass@app.example.com/", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
        ({"target_url": "ftp://app.example.com/resource", "target_verified": True, "consent_recorded": True}, SSRFBlockedError),
    ],
)
def test_e17_to_e20_refuse_unverified_unconsented_and_ssrf_targets(
    adapter_cls, bad_kwargs: dict, exc_type: type[Exception]
) -> None:
    adapter = adapter_cls()
    res = adapter.execute_canonical(allow_fixture_mode=True, **bad_kwargs, **_ctx())
    assert res.evidence_state == EvidenceState.NOT_VERIFIED
    assert res.evidence_state != EvidenceState.PASS

    with pytest.raises(exc_type):
        adapter.execute_canonical(allow_fixture_mode=True, raise_on_refusal=True, **bad_kwargs, **_ctx())


@pytest.mark.parametrize(
    "spec_overrides,limits_overrides",
    [
        ({"target_rps": HARD_MAX_RPS + 1.0}, {}),
        ({"vus": HARD_MAX_VUS + 1}, {}),
        ({"duration_seconds": HARD_MAX_DURATION_SECONDS + 1.0}, {}),
        ({"target_rps": 90.0, "duration_seconds": 60.0}, {}),  # 5400 > HARD_MAX_REQUESTS (5000)
        ({"target_rps": 25.0}, {"max_rps": 10.0}),
        ({"vus": 12}, {"max_vus": 5}),
        ({"duration_seconds": 15.0}, {"max_duration_seconds": 5.0}),
        ({"target_rps": 10.0, "duration_seconds": 10.0}, {"max_total_requests": 50}),
        ({"target_rps": 5.0}, {"max_rps": HARD_MAX_RPS + 10.0}),
        ({"vus": 2}, {"max_vus": HARD_MAX_VUS + 5}),
        ({"duration_seconds": 1.0}, {"max_duration_seconds": HARD_MAX_DURATION_SECONDS + 5.0}),
        ({"target_rps": 1.0, "duration_seconds": 1.0}, {"max_total_requests": HARD_MAX_REQUESTS + 1}),
    ],
)
def test_e17_enforces_approved_limits_and_hard_caps(spec_overrides: dict, limits_overrides: dict) -> None:
    calls = 0

    def _never_called(*args, **kwargs):
        nonlocal calls
        calls += 1
        return {"status_code": 200, "text": "ok"}

    spec_kwargs = {"target_url": "http://127.0.0.1:9999/health", "target_rps": 5.0, "vus": 2, "duration_seconds": 1.0}
    spec_kwargs.update(spec_overrides)
    spec = LoadTestSpec(**spec_kwargs)
    limits = ApprovedTrafficLimits(**limits_overrides)

    adapter = K6Adapter()
    res = adapter.execute_canonical(
        spec=spec,
        approved_limits=limits,
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        allow_loopback_fixture=True,
        client_fn=_never_called,
        **_ctx(),
    )
    assert res.evidence_state == EvidenceState.NOT_VERIFIED
    assert calls == 0

    with pytest.raises(LoadLimitExceededError):
        adapter.execute_canonical(
            spec=spec,
            approved_limits=limits,
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            allow_loopback_fixture=True,
            raise_on_refusal=True,
            client_fn=_never_called,
            **_ctx(),
        )
    assert calls == 0


def test_e17_k6_and_locust_report_normalization_failure_semantics_and_redaction() -> None:
    k6 = K6Adapter()
    locust = LocustAdapter()

    # Passing k6 report
    k6_pass = k6.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        raw_report={
            "target_url": "https://app.example.com/api",
            "metrics": {
                "http_reqs": {"values": {"count": 120}},
                "http_req_duration": {"values": {"p(95)": 145.2}, "thresholds": {"p(95)<500": {"ok": True}}},
                "http_req_failed": {"values": {"rate": 0.0}, "thresholds": {"rate<0.05": {"ok": True}}},
            },
        },
        **_ctx(),
    )
    assert k6_pass.evidence_state == EvidenceState.PASS
    assert len(k6_pass.findings) == 0

    # Failing k6 report with secret in threshold/target
    k6_fail = k6.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        raw_report={
            "target_url": f"https://app.example.com/api?token={SYNTHETIC_SECRETS[1]}",
            "metrics": {
                "http_req_duration": {"values": {"p(95)": 1800.0}, "thresholds": {"p(95)<500": {"ok": False}}},
                "http_req_failed": {"values": {"rate": 0.25}, "thresholds": {"rate<0.05": {"ok": False}}},
            },
        },
        **_ctx(),
    )
    assert k6_fail.evidence_state == EvidenceState.FAIL
    assert len(k6_fail.findings) == 2
    assert check_provenance_coverage(k6_fail.findings).coverage_ratio == 1.0
    assert_no_raw_secret(k6_fail.model_dump(mode="json"), SYNTHETIC_SECRETS[1])

    # Failing Locust report
    locust_fail = locust.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        raw_report={
            "stats": [
                {"name": "/orders", "method": "POST", "num_requests": 100, "num_failures": 20, "ninety_fifth_response_time": 420.0},
                {"name": "/slow", "method": "GET", "num_requests": 50, "num_failures": 0, "ninety_fifth_response_time": 2500.0},
            ]
        },
        **_ctx(),
    )
    assert locust_fail.evidence_state == EvidenceState.FAIL
    assert {f.rule_id for f in locust_fail.findings} == {"locust.error_rate_exceeded", "locust.p95_latency_exceeded"}

    # Malformed -> ERROR, crash/timeout -> ERROR
    assert (
        k6.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            raw_report="{not valid json",
            **_ctx(),
        ).evidence_state
        == EvidenceState.ERROR
    )
    assert (
        locust.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            raw_report={"stats": []},
            **_ctx(),
        ).evidence_state
        == EvidenceState.ERROR
    )
    assert (
        k6.execute_canonical(
            spec=LoadTestSpec(target_url="https://app.example.com", target_rps=5.0, vus=1, duration_seconds=0.2),
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            client_fn=lambda *a, **k: (_ for _ in ()).throw(TimeoutError("k6 timeout")),
            **_ctx(),
        ).evidence_state
        == EvidenceState.ERROR
    )
    assert (
        k6.execute_canonical(
            spec=LoadTestSpec(target_url="https://app.example.com", target_rps=5.0, vus=1, duration_seconds=0.2),
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            client_fn=lambda *a, **k: (_ for _ in ()).throw(RuntimeError(f"crash token={SYNTHETIC_SECRETS[0]}")),
            **_ctx(),
        ).evidence_state
        == EvidenceState.ERROR
    )


def test_e18_lighthouse_cwv_normalization_failure_semantics_and_redaction(monkeypatch) -> None:
    adapter = LighthouseAdapter(thresholds=LighthouseThresholds())

    # 1. Failing LHR with CWV breaches + embedded secrets
    lhr_fail = {
        "requestedUrl": f"https://app.example.com/?api_key={SYNTHETIC_SECRETS[0]}",
        "finalDisplayedUrl": f"https://app.example.com/home?jwt={SYNTHETIC_SECRETS[2]}",
        "categories": {"performance": {"score": 0.42}},
        "audits": {
            "largest-contentful-paint": {"numericValue": 4800.0, "displayValue": "4.8 s", "description": f"LCP leaked {SYNTHETIC_SECRETS[1]}"},
            "cumulative-layout-shift": {"numericValue": 0.35, "displayValue": "0.35"},
            "interaction-to-next-paint": {"numericValue": 450.0, "displayValue": "450 ms"},
            "first-contentful-paint": {"numericValue": 2400.0, "displayValue": "2.4 s"},
            "server-response-time": {"numericValue": 1200.0, "displayValue": "1,200 ms"},
        },
    }
    res_fail = adapter.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        raw_report=lhr_fail,
        **_ctx(),
    )
    assert res_fail.evidence_state == EvidenceState.FAIL
    rule_ids = {f.rule_id for f in res_fail.findings}
    assert {
        "lighthouse.performance-score-below-threshold",
        "lighthouse.cwv.lcp-exceeded",
        "lighthouse.cwv.cls-exceeded",
        "lighthouse.cwv.inp-exceeded",
        "lighthouse.cwv.fcp-exceeded",
        "lighthouse.cwv.ttfb-exceeded",
    }.issubset(rule_ids)
    assert all(isinstance(f, CanonicalFinding) and f.category == "performance" for f in res_fail.findings)
    assert check_provenance_coverage(res_fail.findings).coverage_ratio == 1.0
    dumped = res_fail.model_dump(mode="json")
    for secret in SYNTHETIC_SECRETS[:3]:
        assert_no_raw_secret(dumped, secret)

    # 2. Passing LHR
    lhr_pass = {
        "finalDisplayedUrl": "https://app.example.com/home",
        "categories": {"performance": {"score": 0.96}},
        "audits": {
            "largest-contentful-paint": {"numericValue": 1200.0},
            "cumulative-layout-shift": {"numericValue": 0.02},
            "interaction-to-next-paint": {"numericValue": 80.0},
            "first-contentful-paint": {"numericValue": 900.0},
            "server-response-time": {"numericValue": 150.0},
        },
    }
    res_pass = adapter.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        raw_report=lhr_pass,
        **_ctx(),
    )
    assert res_pass.evidence_state == EvidenceState.PASS
    assert len(res_pass.findings) == 0

    # 3. Error semantics: runtimeError, null score, malformed JSON, timeout, crash
    for bad_lhr in (
        {"runtimeError": {"code": "ERRORED_DOCUMENT_REQUEST", "message": f"500 secret={SYNTHETIC_SECRETS[3]}"}},
        {"categories": {"performance": {"score": None}}, "audits": {}},
        "{invalid-json",
        {"unexpected": "shape"},
    ):
        err_res = adapter.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            raw_report=bad_lhr,
            **_ctx(),
        )
        assert err_res.evidence_state == EvidenceState.ERROR
        assert_no_raw_secret(err_res.model_dump(mode="json"), SYNTHETIC_SECRETS[3])

    assert (
        adapter.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            runner_fn=lambda *a, **k: (_ for _ in ()).throw(TimeoutError("lighthouse timed out")),
            **_ctx(),
        ).evidence_state
        == EvidenceState.ERROR
    )
    assert (
        adapter.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            runner_fn=lambda *a, **k: (_ for _ in ()).throw(RuntimeError("chromium segfault")),
            **_ctx(),
        ).evidence_state
        == EvidenceState.ERROR
    )

    # 4. Unavailable CLI -> NOT_VERIFIED
    monkeypatch.setattr("app.scanners.perf_resilience.e18_lighthouse.find_cli_tool", lambda _: None)
    unavail_res = adapter.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        **_ctx(),
    )
    assert unavail_res.evidence_state == EvidenceState.NOT_VERIFIED


def test_e19_axe_core_wcag_normalization_failure_semantics_and_redaction(monkeypatch) -> None:
    adapter = AxeCoreAdapter()

    # 1. WCAG violations + secret redaction
    axe_fail = {
        "url": f"https://app.example.com/login?token={SYNTHETIC_SECRETS[1]}",
        "passes": [{"id": "html-has-lang"}],
        "violations": [
            {
                "id": "color-contrast",
                "impact": "serious",
                "tags": ["wcag2aa", "wcag143"],
                "help": "Elements must meet minimum color contrast ratio thresholds",
                "description": f"Contrast failure with secret={SYNTHETIC_SECRETS[3]}",
                "helpUrl": "https://dequeuniversity.com/rules/axe/4.10/color-contrast",
                "nodes": [
                    {
                        "target": ["#submit-btn"],
                        "html": f"<button data-key='{SYNTHETIC_SECRETS[0]}'>Login</button>",
                        "failureSummary": "Fix any of the following: Element has insufficient color contrast",
                    }
                ],
            },
            {
                "id": "image-alt",
                "impact": "critical",
                "tags": ["wcag2a", "wcag111"],
                "help": "Images must have alternative text",
                "description": "Ensures <img> elements have alternative text",
                "nodes": [{"target": ["img.hero"], "html": "<img src='hero.png'>", "failureSummary": "Missing alt"}],
            },
        ],
    }
    res_fail = adapter.execute_canonical(
        target_url="https://app.example.com/login",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        raw_report=axe_fail,
        **_ctx(),
    )
    assert res_fail.evidence_state == EvidenceState.FAIL
    assert len(res_fail.findings) == 2
    assert all(f.category == "accessibility" for f in res_fail.findings)
    assert {f.rule_id for f in res_fail.findings} == {"axe.color-contrast", "axe.image-alt"}
    controls = {c for f in res_fail.findings for c in f.compliance_controls}
    assert {"WCAG:wcag2aa", "WCAG:wcag143", "WCAG:wcag2a", "WCAG:wcag111"}.issubset(controls)
    assert check_provenance_coverage(res_fail.findings).coverage_ratio == 1.0
    dumped = res_fail.model_dump(mode="json")
    for secret in (SYNTHETIC_SECRETS[0], SYNTHETIC_SECRETS[1], SYNTHETIC_SECRETS[3]):
        assert_no_raw_secret(dumped, secret)

    # 2. Passing axe report
    res_pass = adapter.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        raw_report={"url": "https://app.example.com", "violations": [], "passes": [{"id": "document-title"}]},
        **_ctx(),
    )
    assert res_pass.evidence_state == EvidenceState.PASS

    # 3. Zero evaluated rules -> NOT_VERIFIED (never Pass)
    res_empty = adapter.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        raw_report={"url": "https://app.example.com", "violations": [], "passes": []},
        **_ctx(),
    )
    assert res_empty.evidence_state == EvidenceState.NOT_VERIFIED

    # 4. Crash / timeout / malformed -> ERROR
    for bad_axe in (
        {"error": f"Evaluation crashed: {SYNTHETIC_SECRETS[2]}"},
        {"passes": []},  # missing violations
        "{bad json",
    ):
        err = adapter.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            raw_report=bad_axe,
            **_ctx(),
        )
        assert err.evidence_state == EvidenceState.ERROR
        assert_no_raw_secret(err.model_dump(mode="json"), SYNTHETIC_SECRETS[2])

    assert (
        adapter.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            runner_fn=lambda *a, **k: (_ for _ in ()).throw(TimeoutError("axe timeout")),
            **_ctx(),
        ).evidence_state
        == EvidenceState.ERROR
    )
    assert (
        adapter.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            runner_fn=lambda *a, **k: (_ for _ in ()).throw(RuntimeError("browser crashed")),
            **_ctx(),
        ).evidence_state
        == EvidenceState.ERROR
    )

    # 5. Unavailable CLI -> NOT_VERIFIED
    monkeypatch.setattr("app.scanners.perf_resilience.e19_axe_core.find_cli_tool", lambda _: None)
    assert (
        adapter.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            **_ctx(),
        ).evidence_state
        == EvidenceState.NOT_VERIFIED
    )


def test_e20_circuit_breaker_state_machine_and_resilience_adapter() -> None:
    now = [0.0]
    cb = CircuitBreaker(failure_threshold=2, recovery_timeout_seconds=5.0, half_open_max_calls=1, clock=lambda: now[0])
    assert cb.state == CircuitState.CLOSED

    with pytest.raises(RuntimeError):
        cb.call(lambda: (_ for _ in ()).throw(RuntimeError("fail 1")))
    assert cb.state == CircuitState.CLOSED

    with pytest.raises(RuntimeError):
        cb.call(lambda: (_ for _ in ()).throw(RuntimeError("fail 2")))
    assert cb.state == CircuitState.OPEN

    with pytest.raises(CircuitOpenError):
        cb.call(lambda: "should-not-run")
    assert cb.short_circuited_count == 1

    # Advance past recovery timeout -> HALF_OPEN -> failure re-opens
    now[0] = 6.0
    assert cb.state == CircuitState.HALF_OPEN
    with pytest.raises(RuntimeError):
        cb.call(lambda: (_ for _ in ()).throw(RuntimeError("half-open fail")))
    assert cb.state == CircuitState.OPEN

    # Advance again -> HALF_OPEN -> success closes
    now[0] = 12.0
    assert cb.state == CircuitState.HALF_OPEN
    assert cb.call(lambda: "recovered") == "recovered"
    assert cb.state == CircuitState.CLOSED

    # Adapter test: passing resilience checks via client_fn
    retry_calls = 0

    def _resilient_client(method: str, url: str, *, timeout: float | None = None):
        nonlocal retry_calls
        if url.endswith("/fault"):
            return {"status_code": 503, "text": "upstream overloaded"}
        if url.endswith("/retry"):
            retry_calls += 1
            if retry_calls < 3:
                return {"status_code": 503, "text": "transient"}
            return {"status_code": 200, "text": "ok"}
        if url.endswith("/degraded"):
            return {"status_code": 503, "headers": {"Retry-After": "5"}, "json": {"status": "degraded", "fallback": True}}
        if url.endswith("/health"):
            return {"status_code": 200, "json": {"status": "healthy"}}
        return {"status_code": 404, "text": "not found"}

    adapter = ResilienceRecoveryAdapter()
    policy = ResiliencePolicyConfig(
        failure_threshold=3,
        recovery_timeout_seconds=0.05,
        max_retries=3,
        base_backoff_seconds=0.005,
        max_backoff_seconds=0.02,
    )
    res_pass = adapter.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        policy=policy,
        client_fn=_resilient_client,
        **_ctx(),
    )
    assert res_pass.evidence_state == EvidenceState.PASS
    assert res_pass.metadata["circuit_breaker"]["short_circuited"] is True
    assert res_pass.metadata["retry_backoff"]["recovered_within_budget"] is True
    assert res_pass.metadata["recovery"]["post_probe_breaker_state"] == "closed"

    # Failing resilience checks + secret redaction (stack trace + secret leak + unrecovered)
    def _unresilient_client(method: str, url: str, *, timeout: float | None = None):
        if url.endswith("/fault"):
            return {"status_code": 500, "text": f"secret={SYNTHETIC_SECRETS[0]}"}
        if url.endswith("/retry"):
            return {"status_code": 503, "text": f"Bearer {SYNTHETIC_SECRETS[2]}"}
        if url.endswith("/degraded"):
            return {"status_code": 500, "text": f"Traceback (most recent call last):\n  File 'app.py', line 1\n  key={SYNTHETIC_SECRETS[1]}"}
        return {"status_code": 500, "text": "still down"}

    res_fail = adapter.execute_canonical(
        target_url="https://app.example.com",
        target_verified=True,
        consent_recorded=True,
        allow_fixture_mode=True,
        policy=policy,
        client_fn=_unresilient_client,
        **_ctx(),
    )
    assert res_fail.evidence_state == EvidenceState.FAIL
    rule_ids = {f.rule_id for f in res_fail.findings}
    assert "resilience.retry-budget-exhausted" in rule_ids
    assert "resilience.ungraceful-degradation" in rule_ids
    assert "resilience.recovery-failed" in rule_ids
    dumped = res_fail.model_dump(mode="json")
    for secret in SYNTHETIC_SECRETS[:3]:
        assert_no_raw_secret(dumped, secret)

    # Error / timeout / malformed / pre-cancelled
    assert (
        adapter.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            policy=policy,
            client_fn=lambda *a, **k: (_ for _ in ()).throw(TimeoutError("probe timed out")),
            **_ctx(),
        ).evidence_state
        == EvidenceState.ERROR
    )
    assert (
        adapter.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            raw_report="{bad json",
            **_ctx(),
        ).evidence_state
        == EvidenceState.ERROR
    )
    cancelled_ev = threading.Event()
    cancelled_ev.set()
    assert (
        adapter.execute_canonical(
            target_url="https://app.example.com",
            target_verified=True,
            consent_recorded=True,
            allow_fixture_mode=True,
            cancel_token=cancelled_ev,
            **_ctx(),
        ).evidence_state
        == EvidenceState.NOT_VERIFIED
    )
