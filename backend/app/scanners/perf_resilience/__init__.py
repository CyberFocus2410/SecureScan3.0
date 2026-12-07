"""WO-10 Performance & Resilience engines (E17 Load Testing, E18 Lighthouse, E19 axe-core, E20 Resilience)."""
from __future__ import annotations

from app.scanners.perf_resilience.base import (
    DEFAULT_PERF_RESILIENCE_FAILURE_SEMANTICS,
    LOOPBACK_FIXTURE_HOSTS,
    BasePerfResilienceAdapter,
    LoadLimitExceededError,
    PerfResilienceEngineId,
    PerfResilienceExecutionResult,
    PerfResilienceFailureSemantics,
    resolve_perf_destination,
    verify_perf_target_prerequisites,
)
from app.scanners.perf_resilience.e17_load_testing import (
    HARD_MAX_DURATION_SECONDS,
    HARD_MAX_REQUESTS,
    HARD_MAX_RPS,
    HARD_MAX_VUS,
    MAX_RESPONSE_BYTES,
    ApprovedTrafficLimits,
    K6Adapter,
    LoadTestingAdapter,
    LoadTestSpec,
    LocustAdapter,
    validate_load_limits,
)
from app.scanners.perf_resilience.e18_lighthouse import (
    LighthouseAdapter,
    LighthouseThresholds,
)
from app.scanners.perf_resilience.e19_axe_core import AxeCoreAdapter
from app.scanners.perf_resilience.e20_resilience import (
    CircuitBreaker,
    CircuitOpenError,
    CircuitState,
    ResiliencePolicyConfig,
    ResilienceRecoveryAdapter,
)

PERF_RESILIENCE_ADAPTER_CLASSES: dict[str, type[BasePerfResilienceAdapter]] = {
    "k6": K6Adapter,
    "locust": LocustAdapter,
    "lighthouse": LighthouseAdapter,
    "axe-core": AxeCoreAdapter,
    "resilience_recovery": ResilienceRecoveryAdapter,
}

__all__ = [
    "ApprovedTrafficLimits",
    "AxeCoreAdapter",
    "BasePerfResilienceAdapter",
    "CircuitBreaker",
    "CircuitOpenError",
    "CircuitState",
    "DEFAULT_PERF_RESILIENCE_FAILURE_SEMANTICS",
    "HARD_MAX_DURATION_SECONDS",
    "HARD_MAX_REQUESTS",
    "HARD_MAX_RPS",
    "HARD_MAX_VUS",
    "K6Adapter",
    "LOOPBACK_FIXTURE_HOSTS",
    "LighthouseAdapter",
    "LighthouseThresholds",
    "LoadLimitExceededError",
    "LoadTestSpec",
    "LoadTestingAdapter",
    "LocustAdapter",
    "MAX_RESPONSE_BYTES",
    "PERF_RESILIENCE_ADAPTER_CLASSES",
    "PerfResilienceEngineId",
    "PerfResilienceExecutionResult",
    "PerfResilienceFailureSemantics",
    "ResiliencePolicyConfig",
    "ResilienceRecoveryAdapter",
    "resolve_perf_destination",
    "validate_load_limits",
    "verify_perf_target_prerequisites",
]
