"""Persistent execution job scheduler with idempotency, retries, and cancellation (WO-03)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path
import sqlite3
import threading
import uuid
from typing import Optional


class JobState(StrEnum):
    QUEUED = "QUEUED"
    LEASED = "LEASED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    TIMED_OUT = "TIMED_OUT"


TERMINAL_JOB_STATES = frozenset({JobState.COMPLETED, JobState.FAILED, JobState.CANCELLED, JobState.TIMED_OUT})


@dataclass(frozen=True)
class ExecutionJob:
    job_id: str
    tenant_id: str
    engine_id: str
    idempotency_key: str
    state: JobState
    attempt: int
    max_retries: int
    cancel_requested: bool
    created_at: str
    updated_at: str
    error_message: Optional[str] = None


class ExecutionScheduler:
    """SQLite-backed persistent job scheduler (with optional Redis/RQ dispatch hook)."""

    def __init__(self, db_path: Path, *, redis_url: str | None = None) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.redis_url = redis_url
        self._lock = threading.Lock()
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS execution_jobs (
                    job_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    engine_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    state TEXT NOT NULL,
                    attempt INTEGER NOT NULL DEFAULT 0,
                    max_retries INTEGER NOT NULL DEFAULT 2,
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    lease_id TEXT,
                    worker_id TEXT,
                    lease_expires_at REAL,
                    error_message TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _row_to_job(self, row: sqlite3.Row) -> ExecutionJob:
        return ExecutionJob(
            job_id=row["job_id"],
            tenant_id=row["tenant_id"],
            engine_id=row["engine_id"],
            idempotency_key=row["idempotency_key"],
            state=JobState(row["state"]),
            attempt=int(row["attempt"]),
            max_retries=int(row["max_retries"]),
            cancel_requested=bool(row["cancel_requested"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            error_message=row["error_message"],
        )

    def enqueue(
        self,
        *,
        tenant_id: str,
        engine_id: str,
        idempotency_key: str,
        max_retries: int = 2,
    ) -> ExecutionJob:
        now = datetime.utcnow().isoformat() + "Z"
        scoped_key = f"{tenant_id}:{idempotency_key}"
        with self._lock, self._conn() as conn:
            existing = conn.execute(
                "SELECT * FROM execution_jobs WHERE idempotency_key = ?",
                (scoped_key,),
            ).fetchone()
            if existing is not None:
                return self._row_to_job(existing)
            job_id = str(uuid.uuid4())
            conn.execute(
                """
                INSERT INTO execution_jobs (
                    job_id, tenant_id, engine_id, idempotency_key, state,
                    attempt, max_retries, cancel_requested, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?, 0, ?, ?)
                """,
                (job_id, tenant_id, engine_id, scoped_key, JobState.QUEUED.value, max_retries, now, now),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM execution_jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                raise RuntimeError(f"Failed to load newly queued job '{job_id}'.")
            return self._row_to_job(row)

    def get_job(self, job_id: str, *, tenant_id: str | None = None) -> ExecutionJob | None:
        with self._conn() as conn:
            if tenant_id is not None:
                row = conn.execute(
                    "SELECT * FROM execution_jobs WHERE job_id = ? AND tenant_id = ?",
                    (job_id, tenant_id),
                ).fetchone()
            else:
                row = conn.execute("SELECT * FROM execution_jobs WHERE job_id = ?", (job_id,)).fetchone()
            return self._row_to_job(row) if row is not None else None

    def cancel_job(self, job_id: str, *, tenant_id: str) -> ExecutionJob | None:
        now = datetime.utcnow().isoformat() + "Z"
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM execution_jobs WHERE job_id = ? AND tenant_id = ?",
                (job_id, tenant_id),
            ).fetchone()
            if row is None:
                return None
            current_state = JobState(row["state"])
            if current_state in TERMINAL_JOB_STATES:
                return self._row_to_job(row)
            new_state = JobState.CANCELLED.value if current_state == JobState.QUEUED else current_state.value
            conn.execute(
                "UPDATE execution_jobs SET cancel_requested = 1, state = ?, updated_at = ? WHERE job_id = ?",
                (new_state, now, job_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM execution_jobs WHERE job_id = ?", (job_id,)).fetchone()
            if updated is None:
                raise RuntimeError(f"Execution job '{job_id}' not found after update.")
            return self._row_to_job(updated)

    def transition(
        self,
        job_id: str,
        *,
        new_state: JobState,
        lease_id: str | None = None,
        error_message: str | None = None,
    ) -> ExecutionJob:
        now = datetime.utcnow().isoformat() + "Z"
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT * FROM execution_jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                raise KeyError(f"Job '{job_id}' not found.")
            if lease_id is not None and row["lease_id"] != lease_id:
                raise PermissionError(f"Stale lease '{lease_id}' cannot transition job '{job_id}'.")
            conn.execute(
                "UPDATE execution_jobs SET state = ?, error_message = ?, updated_at = ? WHERE job_id = ?",
                (new_state.value, error_message, now, job_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM execution_jobs WHERE job_id = ?", (job_id,)).fetchone()
            if updated is None:
                raise RuntimeError(f"Execution job '{job_id}' not found after update.")
            return self._row_to_job(updated)

    def retry_if_eligible(self, job_id: str, *, error_message: str) -> ExecutionJob:
        now = datetime.utcnow().isoformat() + "Z"
        with self._lock, self._conn() as conn:
            row = conn.execute("SELECT * FROM execution_jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                raise KeyError(f"Job '{job_id}' not found.")
            attempt = int(row["attempt"])
            max_retries = int(row["max_retries"])
            if bool(row["cancel_requested"]):
                new_state = JobState.CANCELLED.value
            elif attempt <= max_retries:
                new_state = JobState.QUEUED.value
            else:
                new_state = JobState.FAILED.value
            conn.execute(
                """
                UPDATE execution_jobs
                SET state = ?, lease_id = NULL, worker_id = NULL, lease_expires_at = NULL,
                    error_message = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (new_state, error_message, now, job_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM execution_jobs WHERE job_id = ?", (job_id,)).fetchone()
            if updated is None:
                raise RuntimeError(f"Execution job '{job_id}' not found after update.")
            return self._row_to_job(updated)
