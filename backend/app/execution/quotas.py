"""Per-tenant execution quotas and abuse limits (WO-03)."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import threading
import time


class QuotaExceededExecutionError(RuntimeError):
    """Raised when a tenant exceeds concurrent or hourly execution quotas."""


@dataclass(frozen=True)
class TenantQuotaPolicy:
    max_concurrent_jobs: int = 3
    max_jobs_per_hour: int = 30
    max_disk_mb: int = 512
    max_cpu_seconds: int = 300


class TenantQuotaManager:
    """Thread-safe per-tenant execution quota enforcer."""

    def __init__(self, default_policy: TenantQuotaPolicy | None = None) -> None:
        self.default_policy = default_policy or TenantQuotaPolicy()
        self._lock = threading.Lock()
        self._active_jobs: dict[str, set[str]] = defaultdict(set)
        self._hourly_history: dict[str, list[float]] = defaultdict(list)

    def acquire(self, tenant_id: str, job_id: str, policy: TenantQuotaPolicy | None = None) -> None:
        pol = policy or self.default_policy
        now = time.time()
        cutoff = now - 3600.0
        with self._lock:
            active = self._active_jobs[tenant_id]
            if job_id not in active and len(active) >= pol.max_concurrent_jobs:
                raise QuotaExceededExecutionError(
                    f"Tenant '{tenant_id}' reached concurrent job limit ({pol.max_concurrent_jobs})."
                )
            history = [t for t in self._hourly_history[tenant_id] if t > cutoff]
            self._hourly_history[tenant_id] = history
            if len(history) >= pol.max_jobs_per_hour:
                raise QuotaExceededExecutionError(
                    f"Tenant '{tenant_id}' reached hourly job limit ({pol.max_jobs_per_hour})."
                )
            active.add(job_id)
            history.append(now)

    def release(self, tenant_id: str, job_id: str) -> None:
        with self._lock:
            self._active_jobs[tenant_id].discard(job_id)

    def active_count(self, tenant_id: str) -> int:
        with self._lock:
            return len(self._active_jobs[tenant_id])
