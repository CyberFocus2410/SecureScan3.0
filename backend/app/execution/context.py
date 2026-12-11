"""Authoritative execution ownership context propagated across worker threads and containers (WP-01A)."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import re
from typing import Any, Iterator

_SAFE_OWNER_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,96}$")

_CURRENT_EXECUTION_CONTEXT: ContextVar[ExecutionContext | None] = ContextVar(
    "securescan_execution_context",
    default=None,
)


class ExecutionContextError(ValueError):
    """Raised when required authoritative execution ownership metadata is missing or invalid."""


@dataclass(frozen=True)
class ExecutionContext:
    """Trusted ownership context bound to a worker attempt and propagated into managed workloads."""

    job_id: str
    worker_id: str
    lease_id: str
    attempt: int
    organization_id: str | None = None
    project_id: str | None = None

    def validate(self) -> "ExecutionContext":
        for field_name, val in (
            ("job_id", self.job_id),
            ("worker_id", self.worker_id),
            ("lease_id", self.lease_id),
        ):
            text = str(val or "").strip()
            if not text or not _SAFE_OWNER_TOKEN_RE.fullmatch(text):
                raise ExecutionContextError(
                    f"Invalid execution ownership field '{field_name}'."
                )
        if not isinstance(self.attempt, int) or self.attempt < 1:
            raise ExecutionContextError("Execution attempt must be an integer >= 1.")
        return self

    def to_container_labels(self) -> dict[str, str]:
        self.validate()
        return {
            "securescan.managed": "true",
            "securescan.job_id": self.job_id.strip(),
            "securescan.worker_id": self.worker_id.strip(),
            "securescan.lease_id": self.lease_id.strip(),
            "securescan.attempt": str(self.attempt),
        }

    def to_limits_metadata(self) -> dict[str, Any]:
        self.validate()
        return {
            "job_id": self.job_id.strip(),
            "worker_id": self.worker_id.strip(),
            "lease_id": self.lease_id.strip(),
            "attempt": self.attempt,
        }


def get_current_execution_context() -> ExecutionContext | None:
    """Return the active authoritative execution context if bound."""
    return _CURRENT_EXECUTION_CONTEXT.get()


def require_execution_context() -> ExecutionContext:
    """Return and validate the active execution context, failing closed if absent."""
    ctx = _CURRENT_EXECUTION_CONTEXT.get()
    if ctx is None:
        raise ExecutionContextError(
            "Missing authoritative ExecutionContext for isolated workload execution."
        )
    return ctx.validate()


@contextmanager
def bind_execution_context(ctx: ExecutionContext) -> Iterator[ExecutionContext]:
    """Bind a validated ExecutionContext to the current execution flow cleanly."""
    ctx.validate()
    token = _CURRENT_EXECUTION_CONTEXT.set(ctx)
    try:
        yield ctx
    finally:
        _CURRENT_EXECUTION_CONTEXT.reset(token)


def derive_job_execution_context(
    *,
    job_id: str,
    worker_id: str,
    lease_id: str,
    attempt: int,
    organization_id: str | None = None,
    project_id: str | None = None,
) -> ExecutionContext:
    """Construct and validate a trusted ExecutionContext from persisted job/lease state."""
    return ExecutionContext(
        job_id=str(job_id).strip(),
        worker_id=str(worker_id).strip(),
        lease_id=str(lease_id).strip(),
        attempt=int(attempt),
        organization_id=organization_id,
        project_id=project_id,
    ).validate()
