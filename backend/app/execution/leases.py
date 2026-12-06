"""Job lease acquisition, heartbeat renewal, fencing, and stale-job reaper (WO-03)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import time
import uuid

from app.execution.scheduler import ExecutionScheduler, JobState


@dataclass(frozen=True)
class JobLease:
    lease_id: str
    job_id: str
    worker_id: str
    expires_at: float


class LeaseConflictError(RuntimeError):
    """Raised when a job is already leased or lease fencing fails."""


class LeaseManager:
    """Atomic lease manager backed by ExecutionScheduler's SQLite store."""

    def __init__(self, scheduler: ExecutionScheduler) -> None:
        self.scheduler = scheduler

    def acquire_lease(
        self,
        job_id: str,
        *,
        worker_id: str,
        ttl_seconds: float = 30.0,
    ) -> JobLease:
        now = time.time()
        expires_at = now + ttl_seconds
        lease_id = str(uuid.uuid4())
        ts = datetime.utcnow().isoformat() + "Z"
        with self.scheduler._lock, self.scheduler._conn() as conn:
            cur = conn.execute(
                """
                UPDATE execution_jobs
                SET state = ?, lease_id = ?, worker_id = ?, lease_expires_at = ?,
                    attempt = attempt + 1, updated_at = ?
                WHERE job_id = ?
                  AND cancel_requested = 0
                  AND (state = ? OR (state IN (?, ?) AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?))
                """,
                (
                    JobState.LEASED.value,
                    lease_id,
                    worker_id,
                    expires_at,
                    ts,
                    job_id,
                    JobState.QUEUED.value,
                    JobState.LEASED.value,
                    JobState.RUNNING.value,
                    now,
                ),
            )
            conn.commit()
            if cur.rowcount != 1:
                raise LeaseConflictError(f"Job '{job_id}' is not available for lease acquisition.")
        return JobLease(lease_id=lease_id, job_id=job_id, worker_id=worker_id, expires_at=expires_at)

    def renew_lease(self, lease: JobLease, *, ttl_seconds: float = 30.0) -> JobLease:
        now = time.time()
        new_exp = now + ttl_seconds
        ts = datetime.utcnow().isoformat() + "Z"
        with self.scheduler._lock, self.scheduler._conn() as conn:
            cur = conn.execute(
                """
                UPDATE execution_jobs
                SET lease_expires_at = ?, updated_at = ?
                WHERE job_id = ? AND lease_id = ? AND lease_expires_at > ? AND cancel_requested = 0
                """,
                (new_exp, ts, lease.job_id, lease.lease_id, now),
            )
            conn.commit()
            if cur.rowcount != 1:
                raise LeaseConflictError(f"Lease '{lease.lease_id}' expired or was superseded.")
        return JobLease(lease_id=lease.lease_id, job_id=lease.job_id, worker_id=lease.worker_id, expires_at=new_exp)

    def validate_fence(self, job_id: str, lease_id: str) -> bool:
        now = time.time()
        with self.scheduler._conn() as conn:
            row = conn.execute(
                "SELECT lease_id, lease_expires_at, cancel_requested FROM execution_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if row is None:
                return False
            return (
                row["lease_id"] == lease_id
                and row["lease_expires_at"] is not None
                and float(row["lease_expires_at"]) > now
                and not bool(row["cancel_requested"])
            )

    def reap_stale_leases(self) -> list[str]:
        now = time.time()
        ts = datetime.utcnow().isoformat() + "Z"
        reaped: list[str] = []
        with self.scheduler._lock, self.scheduler._conn() as conn:
            rows = conn.execute(
                """
                SELECT job_id, attempt, max_retries FROM execution_jobs
                WHERE state IN (?, ?) AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
                """,
                (JobState.LEASED.value, JobState.RUNNING.value, now),
            ).fetchall()
            for r in rows:
                jid = r["job_id"]
                reaped.append(jid)
                next_state = JobState.QUEUED.value if int(r["attempt"]) <= int(r["max_retries"]) else JobState.TIMED_OUT.value
                conn.execute(
                    """
                    UPDATE execution_jobs
                    SET state = ?, lease_id = NULL, worker_id = NULL, lease_expires_at = NULL,
                        error_message = 'lease_expired_reaped', updated_at = ?
                    WHERE job_id = ?
                    """,
                    (next_state, ts, jid),
                )
            conn.commit()
        return reaped
