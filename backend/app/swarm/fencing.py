"""Authoritative persisted Swarm execution leases and transactional fenced persistence (WP-05B Tasks 01-05).

Provides SQLite- and PostgreSQL-compatible single-owner execution ownership and conditional
transactional writes so concurrent cancellation or lease revocation can never be overwritten
by stale workers or late inference responses.

Note on concurrency scope (Task 05):
SwarmResourceGovernor uses a process-local threading.Lock; distributed multi-worker fan-out
for a single Swarm run is intentionally NOT supported. Exclusive single-owner run leases
(enforced via UNIQUE(run_id) on swarm_execution_leases and conditional UPDATE fencing)
guarantee at most one active owner per Swarm run.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import os
import socket
from typing import Any, Literal
import uuid

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.persistence import SwarmExecutionLeaseModel, SwarmTaskModel


def _utcnow_naive() -> datetime:
    """Naive UTC timestamp compatible with both SQLite DateTime and PostgreSQL TIMESTAMP."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def default_worker_id() -> str:
    """Return a deterministic execution-owner identifier bound to the current host/process."""
    return f"swarm-worker:{socket.gethostname()}:{os.getpid()}"


class SwarmLeaseFencingError(PermissionError):
    """Raised when authoritative Swarm execution ownership is missing, conflicted, expired, or revoked."""


@dataclass(frozen=True)
class SwarmExecutionLeaseHandle:
    """Immutable authoritative lease handle bound to a single Swarm run attempt."""

    run_id: str
    organization_id: str
    project_id: str
    worker_id: str
    lease_token: str
    attempt: int
    expires_at: datetime


class SwarmFencedPersistence:
    """Centralized transactional fencing primitive for all current-run Swarm mutations."""

    @staticmethod
    def acquire_new_run_and_lease(
        db: Session,
        *,
        run_id: str,
        organization_id: str,
        project_id: str,
        worker_id: str,
        initial_payload: dict[str, Any],
        created_by_user_id: str | None,
        ttl_seconds: float = 300.0,
    ) -> tuple[SwarmTaskModel, SwarmExecutionLeaseHandle]:
        """Atomically create a running SwarmTaskModel and its unique active execution lease."""
        if not worker_id or not worker_id.strip():
            raise SwarmLeaseFencingError("LEASE_OWNER_REQUIRED: Non-empty worker_id is required.")
        now = _utcnow_naive()
        expires_at = now + timedelta(seconds=max(1.0, float(ttl_seconds)))
        lease_token = uuid.uuid4().hex

        run_row = SwarmTaskModel(
            id=run_id,
            organization_id=organization_id,
            project_id=project_id,
            agent_id="A01",
            task_type="swarm_run",
            status="running",
            payload_json=dict(initial_payload),
            result_json={},
            created_by_user_id=created_by_user_id,
            created_at=now,
            updated_at=now,
        )
        lease_row = SwarmExecutionLeaseModel(
            id=str(uuid.uuid4()),
            run_id=run_id,
            organization_id=organization_id,
            project_id=project_id,
            worker_id=worker_id,
            lease_token=lease_token,
            attempt=1,
            state="active",
            expires_at=expires_at,
            revoked_at=None,
            created_at=now,
            updated_at=now,
        )
        try:
            db.add(run_row)
            db.flush()
            db.add(lease_row)
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise SwarmLeaseFencingError(
                f"LEASE_CONFLICT: Exclusive execution lease already exists for run '{run_id}'."
            ) from exc

        return run_row, SwarmExecutionLeaseHandle(
            run_id=run_id,
            organization_id=organization_id,
            project_id=project_id,
            worker_id=worker_id,
            lease_token=lease_token,
            attempt=1,
            expires_at=expires_at,
        )

    @staticmethod
    def acquire_lease_for_existing_run(
        db: Session,
        *,
        run_id: str,
        organization_id: str,
        project_id: str,
        worker_id: str,
        ttl_seconds: float = 300.0,
    ) -> SwarmExecutionLeaseHandle:
        """Atomically acquire or reclaim an expired lease for an eligible non-terminal Swarm run.

        Enforces exclusive single-owner execution: two workers cannot concurrently hold active
        leases for the same run_id, and revoked/released/terminal runs cannot be re-acquired.
        """
        if not worker_id or not worker_id.strip():
            raise SwarmLeaseFencingError("LEASE_OWNER_REQUIRED: Non-empty worker_id is required.")
        now = _utcnow_naive()
        expires_at = now + timedelta(seconds=max(1.0, float(ttl_seconds)))
        new_token = uuid.uuid4().hex

        # Verify parent run is still eligible (pending or running) via conditional touch
        run_ok = (
            db.query(SwarmTaskModel)
            .filter(
                SwarmTaskModel.id == run_id,
                SwarmTaskModel.organization_id == organization_id,
                SwarmTaskModel.project_id == project_id,
                SwarmTaskModel.task_type == "swarm_run",
                SwarmTaskModel.status.in_(("pending", "running")),
            )
            .update({SwarmTaskModel.status: "running", SwarmTaskModel.updated_at: now}, synchronize_session=False)
        )
        if run_ok != 1:
            db.rollback()
            raise SwarmLeaseFencingError(
                f"LEASE_ACQUISITION_DENIED: Run '{run_id}' is missing or already in a terminal state."
            )

        existing = (
            db.query(SwarmExecutionLeaseModel)
            .filter(
                SwarmExecutionLeaseModel.run_id == run_id,
                SwarmExecutionLeaseModel.organization_id == organization_id,
                SwarmExecutionLeaseModel.project_id == project_id,
            )
            .first()
        )
        if existing is None:
            lease_row = SwarmExecutionLeaseModel(
                id=str(uuid.uuid4()),
                run_id=run_id,
                organization_id=organization_id,
                project_id=project_id,
                worker_id=worker_id,
                lease_token=new_token,
                attempt=1,
                state="active",
                expires_at=expires_at,
                revoked_at=None,
                created_at=now,
                updated_at=now,
            )
            try:
                db.add(lease_row)
                db.commit()
            except IntegrityError as exc:
                db.rollback()
                raise SwarmLeaseFencingError(
                    f"LEASE_CONFLICT: Competing worker acquired lease for run '{run_id}'."
                ) from exc
            return SwarmExecutionLeaseHandle(
                run_id=run_id,
                organization_id=organization_id,
                project_id=project_id,
                worker_id=worker_id,
                lease_token=new_token,
                attempt=1,
                expires_at=expires_at,
            )

        # Conditional reclaim ONLY if expired (never steal active unexpired or revoked/released lease)
        reclaimed = (
            db.query(SwarmExecutionLeaseModel)
            .filter(
                SwarmExecutionLeaseModel.run_id == run_id,
                SwarmExecutionLeaseModel.organization_id == organization_id,
                SwarmExecutionLeaseModel.project_id == project_id,
                (
                    (SwarmExecutionLeaseModel.state == "expired")
                    | ((SwarmExecutionLeaseModel.state == "active") & (SwarmExecutionLeaseModel.expires_at <= now))
                ),
            )
            .update(
                {
                    SwarmExecutionLeaseModel.worker_id: worker_id,
                    SwarmExecutionLeaseModel.lease_token: new_token,
                    SwarmExecutionLeaseModel.attempt: SwarmExecutionLeaseModel.attempt + 1,
                    SwarmExecutionLeaseModel.state: "active",
                    SwarmExecutionLeaseModel.expires_at: expires_at,
                    SwarmExecutionLeaseModel.revoked_at: None,
                    SwarmExecutionLeaseModel.updated_at: now,
                },
                synchronize_session=False,
            )
        )
        if reclaimed != 1:
            db.rollback()
            raise SwarmLeaseFencingError(
                f"LEASE_CONFLICT: Run '{run_id}' already has an active, revoked, or released lease."
            )
        db.commit()
        refreshed = (
            db.query(SwarmExecutionLeaseModel)
            .filter(SwarmExecutionLeaseModel.run_id == run_id)
            .first()
        )
        attempt_num = int(refreshed.attempt) if refreshed is not None else 1
        return SwarmExecutionLeaseHandle(
            run_id=run_id,
            organization_id=organization_id,
            project_id=project_id,
            worker_id=worker_id,
            lease_token=new_token,
            attempt=attempt_num,
            expires_at=expires_at,
        )

    @staticmethod
    def _fence_touch_in_tx(db: Session, handle: SwarmExecutionLeaseHandle, *, now: datetime) -> None:
        """Conditionally verify and row-lock active lease + running run inside the active transaction."""
        lease_ok = (
            db.query(SwarmExecutionLeaseModel)
            .filter(
                SwarmExecutionLeaseModel.run_id == handle.run_id,
                SwarmExecutionLeaseModel.organization_id == handle.organization_id,
                SwarmExecutionLeaseModel.project_id == handle.project_id,
                SwarmExecutionLeaseModel.lease_token == handle.lease_token,
                SwarmExecutionLeaseModel.attempt == handle.attempt,
                SwarmExecutionLeaseModel.state == "active",
                SwarmExecutionLeaseModel.expires_at > now,
            )
            .update({SwarmExecutionLeaseModel.updated_at: now}, synchronize_session=False)
        )
        if lease_ok != 1:
            db.rollback()
            raise SwarmLeaseFencingError(
                f"LEASE_FENCING_VIOLATION: Lease for run '{handle.run_id}' (attempt {handle.attempt}) is invalid, expired, or revoked."
            )
        run_ok = (
            db.query(SwarmTaskModel)
            .filter(
                SwarmTaskModel.id == handle.run_id,
                SwarmTaskModel.organization_id == handle.organization_id,
                SwarmTaskModel.project_id == handle.project_id,
                SwarmTaskModel.task_type == "swarm_run",
                SwarmTaskModel.status == "running",
            )
            .update({SwarmTaskModel.updated_at: now}, synchronize_session=False)
        )
        if run_ok != 1:
            db.rollback()
            raise SwarmLeaseFencingError(
                f"LEASE_FENCING_VIOLATION: Run '{handle.run_id}' is no longer in 'running' state."
            )

    @staticmethod
    def assert_active_lease(db: Session, handle: SwarmExecutionLeaseHandle | None) -> None:
        """Verify authoritative persisted lease ownership before slow inference or tool dispatch."""
        if not isinstance(handle, SwarmExecutionLeaseHandle):
            raise SwarmLeaseFencingError("LEASE_FENCING_VIOLATION: Authoritative SwarmExecutionLeaseHandle required.")
        now = _utcnow_naive()
        lease_row = (
            db.query(SwarmExecutionLeaseModel)
            .filter(
                SwarmExecutionLeaseModel.run_id == handle.run_id,
                SwarmExecutionLeaseModel.organization_id == handle.organization_id,
                SwarmExecutionLeaseModel.project_id == handle.project_id,
                SwarmExecutionLeaseModel.lease_token == handle.lease_token,
                SwarmExecutionLeaseModel.attempt == handle.attempt,
                SwarmExecutionLeaseModel.state == "active",
                SwarmExecutionLeaseModel.expires_at > now,
            )
            .first()
        )
        if lease_row is None:
            raise SwarmLeaseFencingError(
                f"LEASE_FENCING_VIOLATION: Persisted lease for run '{handle.run_id}' (attempt {handle.attempt}) is inactive, expired, or revoked."
            )
        run_row = (
            db.query(SwarmTaskModel)
            .filter(
                SwarmTaskModel.id == handle.run_id,
                SwarmTaskModel.organization_id == handle.organization_id,
                SwarmTaskModel.project_id == handle.project_id,
                SwarmTaskModel.task_type == "swarm_run",
                SwarmTaskModel.status == "running",
            )
            .first()
        )
        if run_row is None:
            raise SwarmLeaseFencingError(
                f"LEASE_FENCING_VIOLATION: Run '{handle.run_id}' is no longer running (cancelled or finalized)."
            )

    @staticmethod
    def fenced_update_plan(
        db: Session,
        handle: SwarmExecutionLeaseHandle,
        *,
        payload_json: dict[str, Any],
    ) -> None:
        """Persist validated plan payload inside a lease-fenced conditional transaction."""
        now = _utcnow_naive()
        SwarmFencedPersistence._fence_touch_in_tx(db, handle, now=now)
        updated = (
            db.query(SwarmTaskModel)
            .filter(
                SwarmTaskModel.id == handle.run_id,
                SwarmTaskModel.organization_id == handle.organization_id,
                SwarmTaskModel.project_id == handle.project_id,
                SwarmTaskModel.task_type == "swarm_run",
                SwarmTaskModel.status == "running",
            )
            .update({SwarmTaskModel.payload_json: dict(payload_json), SwarmTaskModel.updated_at: now}, synchronize_session=False)
        )
        if updated != 1:
            db.rollback()
            raise SwarmLeaseFencingError(f"LEASE_FENCING_VIOLATION: Failed fenced plan update for run '{handle.run_id}'.")
        db.commit()

    @staticmethod
    def fenced_persist_step(
        db: Session,
        handle: SwarmExecutionLeaseHandle,
        *,
        task_row: SwarmTaskModel,
        memory_write_fn=None,
        comm_emit_fn=None,
    ) -> None:
        """Atomically persist step task, memory, and communication records under transactional lease fencing."""
        now = _utcnow_naive()
        SwarmFencedPersistence._fence_touch_in_tx(db, handle, now=now)
        try:
            if memory_write_fn is not None:
                memory_write_fn()
            if comm_emit_fn is not None:
                comm_emit_fn()
            db.add(task_row)
            db.commit()
        except Exception:
            db.rollback()
            raise

    @staticmethod
    def fenced_finalize_run(
        db: Session,
        handle: SwarmExecutionLeaseHandle,
        *,
        next_status: Literal["completed", "failed", "cancelled"],
        result_json: dict[str, Any],
    ) -> None:
        """Atomically transition an active running Swarm run to a terminal state and release its lease."""
        now = _utcnow_naive()
        lease_released = (
            db.query(SwarmExecutionLeaseModel)
            .filter(
                SwarmExecutionLeaseModel.run_id == handle.run_id,
                SwarmExecutionLeaseModel.organization_id == handle.organization_id,
                SwarmExecutionLeaseModel.project_id == handle.project_id,
                SwarmExecutionLeaseModel.lease_token == handle.lease_token,
                SwarmExecutionLeaseModel.attempt == handle.attempt,
                SwarmExecutionLeaseModel.state == "active",
                SwarmExecutionLeaseModel.expires_at > now,
            )
            .update(
                {SwarmExecutionLeaseModel.state: "released", SwarmExecutionLeaseModel.updated_at: now},
                synchronize_session=False,
            )
        )
        if lease_released != 1:
            db.rollback()
            raise SwarmLeaseFencingError(
                f"LEASE_FENCING_VIOLATION: Cannot finalize run '{handle.run_id}'; lease was revoked, expired, or superseded."
            )
        run_updated = (
            db.query(SwarmTaskModel)
            .filter(
                SwarmTaskModel.id == handle.run_id,
                SwarmTaskModel.organization_id == handle.organization_id,
                SwarmTaskModel.project_id == handle.project_id,
                SwarmTaskModel.task_type == "swarm_run",
                SwarmTaskModel.status == "running",
            )
            .update(
                {
                    SwarmTaskModel.status: next_status,
                    SwarmTaskModel.result_json: dict(result_json),
                    SwarmTaskModel.updated_at: now,
                },
                synchronize_session=False,
            )
        )
        if run_updated != 1:
            db.rollback()
            raise SwarmLeaseFencingError(
                f"LEASE_FENCING_VIOLATION: Cannot finalize run '{handle.run_id}'; run already transitioned to terminal state."
            )
        db.commit()

    @staticmethod
    def fenced_record_cancelled_accounting(
        db: Session,
        *,
        run_id: str,
        organization_id: str,
        project_id: str,
        resource_usage: dict[str, Any],
    ) -> None:
        """Record factual resource consumption on an already-cancelled run WITHOUT reopening its status (Task 04)."""
        now = _utcnow_naive()
        row = (
            db.query(SwarmTaskModel)
            .filter(
                SwarmTaskModel.id == run_id,
                SwarmTaskModel.organization_id == organization_id,
                SwarmTaskModel.project_id == project_id,
                SwarmTaskModel.task_type == "swarm_run",
                SwarmTaskModel.status == "cancelled",
            )
            .first()
        )
        if row is None:
            return
        merged = dict(row.result_json or {})
        merged["status"] = "cancelled"
        merged["resource_usage"] = dict(resource_usage)
        db.query(SwarmTaskModel).filter(
            SwarmTaskModel.id == run_id,
            SwarmTaskModel.organization_id == organization_id,
            SwarmTaskModel.project_id == project_id,
            SwarmTaskModel.task_type == "swarm_run",
            SwarmTaskModel.status == "cancelled",
        ).update({SwarmTaskModel.result_json: merged, SwarmTaskModel.updated_at: now}, synchronize_session=False)
        db.commit()

    @staticmethod
    def atomic_cancel_run(
        db: Session,
        *,
        run_id: str,
        organization_id: str,
        project_id: str,
    ) -> dict[str, Any]:
        """Atomically transition an eligible pending/running run to cancelled and revoke its active lease (Task 03)."""
        now = _utcnow_naive()
        cancelled_rows = (
            db.query(SwarmTaskModel)
            .filter(
                SwarmTaskModel.id == run_id,
                SwarmTaskModel.organization_id == organization_id,
                SwarmTaskModel.project_id == project_id,
                SwarmTaskModel.task_type == "swarm_run",
                SwarmTaskModel.status.in_(("pending", "running")),
            )
            .update({SwarmTaskModel.status: "cancelled", SwarmTaskModel.updated_at: now}, synchronize_session=False)
        )
        db.query(SwarmExecutionLeaseModel).filter(
            SwarmExecutionLeaseModel.run_id == run_id,
            SwarmExecutionLeaseModel.organization_id == organization_id,
            SwarmExecutionLeaseModel.project_id == project_id,
            SwarmExecutionLeaseModel.state == "active",
        ).update(
            {
                SwarmExecutionLeaseModel.state: "revoked",
                SwarmExecutionLeaseModel.revoked_at: now,
                SwarmExecutionLeaseModel.updated_at: now,
            },
            synchronize_session=False,
        )
        if cancelled_rows == 1:
            db.commit()
            return {"run_id": run_id, "status": "cancelled", "cancelled": True, "lease_revoked": True}

        db.rollback()
        existing = (
            db.query(SwarmTaskModel)
            .filter(
                SwarmTaskModel.id == run_id,
                SwarmTaskModel.organization_id == organization_id,
                SwarmTaskModel.project_id == project_id,
                SwarmTaskModel.task_type == "swarm_run",
            )
            .first()
        )
        if existing is None:
            raise KeyError("Swarm run not found in authorized project scope.")
        if existing.status == "cancelled":
            return {"run_id": run_id, "status": "cancelled", "cancelled": True, "already_terminal": True}
        # Completed or failed runs are immutable terminal states (Task 03)
        return {
            "run_id": run_id,
            "status": existing.status,
            "cancelled": False,
            "reason": f"TERMINAL_STATE_IMMUTABLE: Cannot cancel run already in '{existing.status}' state.",
        }
