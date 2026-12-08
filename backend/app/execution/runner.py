"""Isolated execution runner tying registry, quotas, scheduler, leases, sandbox, and receipts (WO-03)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import os
from pathlib import Path
import shutil
import uuid
from typing import Dict, Optional

from app.execution.credentials import LocalDevScopedCredentialProvider, ScopedCredentialProvider
from app.execution.engine_registry import EngineRegistry
from app.execution.leases import LeaseConflictError, LeaseManager
from app.execution.quotas import TenantQuotaManager, TenantQuotaPolicy
from app.execution.receipts import ExecutionReceipt, TeardownLedger, TeardownRecord, sha256_tree_digest
from app.execution.scheduler import ExecutionScheduler, JobState
from app.sandbox.docker import DockerSandbox


@dataclass(frozen=True)
class IsolatedRunResult:
    job_id: str
    state: JobState
    exit_code: int
    stdout: str
    stderr: str
    receipt: ExecutionReceipt
    teardown: TeardownRecord


class IsolatedExecutionRunner:
    """End-to-end WO-03 execution orchestrator with fail-closed gates and guaranteed teardown."""

    def __init__(
        self,
        *,
        work_root: Path,
        registry: EngineRegistry | None = None,
        quota_manager: TenantQuotaManager | None = None,
        credential_provider: ScopedCredentialProvider | None = None,
        sandbox: DockerSandbox | None = None,
    ) -> None:
        self.work_root = work_root.resolve()
        self.work_root.mkdir(parents=True, exist_ok=True)
        self.registry = registry or EngineRegistry()
        self.quota_manager = quota_manager or TenantQuotaManager()
        self.credential_provider = credential_provider or LocalDevScopedCredentialProvider()
        self.scheduler = ExecutionScheduler(self.work_root / "scheduler.db")
        self.lease_manager = LeaseManager(self.scheduler)
        self.teardown_ledger = TeardownLedger(self.work_root / "teardown_ledger.jsonl")
        self.sandbox = sandbox or DockerSandbox()

    def _safe_tenant_staging_dir(self, tenant_id: str, job_id: str) -> Path:
        safe_tenant = "".join(c if c.isalnum() or c in "-_" else "_" for c in tenant_id)[:48] or "tenant"
        p = (self.work_root / "staging" / safe_tenant / job_id).resolve()
        if not p.is_relative_to(self.work_root):
            raise ValueError("Invalid tenant staging path.")
        return p

    def run_isolated(
        self,
        *,
        tenant_id: str,
        engine_id: str,
        source_dir: Path,
        command_args: list[str],
        idempotency_key: str,
        tool_version: str = "1.0.0",
        timeout_seconds: int = 30,
        limits_override: Optional[Dict[str, object]] = None,
        quota_policy: TenantQuotaPolicy | None = None,
    ) -> IsolatedRunResult:
        # 1. Capability registry gate: ONLY 'active' engines may execute
        self.registry.require_active(engine_id)

        # 2. Enqueue job + acquire per-tenant quota
        job = self.scheduler.enqueue(
            tenant_id=tenant_id,
            engine_id=engine_id,
            idempotency_key=idempotency_key,
        )
        self.quota_manager.acquire(tenant_id, job.job_id, policy=quota_policy)
        staging_dir = self._safe_tenant_staging_dir(tenant_id, job.job_id)
        container_name = f"securescan-{job.job_id[:12]}"
        cred = self.credential_provider.issue(
            tenant_id=tenant_id,
            job_id=job.job_id,
            scopes=(f"engine:{engine_id}:read",),
            ttl_seconds=max(60, timeout_seconds + 30),
        )
        lease = None
        exit_code = -1
        stdout = ""
        stderr = ""
        inputs_digest = ""
        final_state = JobState.FAILED

        try:
            lease = self.lease_manager.acquire_lease(
                job.job_id,
                worker_id=f"worker-{os.getpid()}",
                ttl_seconds=float(timeout_seconds + 30),
            )
            self.scheduler.transition(job.job_id, new_state=JobState.RUNNING, lease_id=lease.lease_id)

            # Copy source into per-tenant, per-job staging dir (symlinks stripped)
            shutil.copytree(source_dir, staging_dir, symlinks=False, ignore_dangling_symlinks=True)
            inputs_digest = sha256_tree_digest(staging_dir)

            # Check cancellation before container launch
            if not self.lease_manager.validate_fence(job.job_id, lease.lease_id):
                final_state = JobState.CANCELLED
                raise LeaseConflictError("Job cancelled or lease expired before execution.")

            exit_code, stdout, stderr, duration_ms = self.sandbox.execute(
                command_args,
                staging_dir,
                timeout_seconds=timeout_seconds,
                limits_override=limits_override,
                container_name=container_name,
            )

            # Fence check before committing outcome
            if not self.lease_manager.validate_fence(job.job_id, lease.lease_id):
                final_state = JobState.TIMED_OUT
                raise LeaseConflictError("Lease expired or job cancelled during execution; output discarded.")

            if exit_code == -1 and "timed out" in stderr.lower():
                final_state = JobState.TIMED_OUT
            elif exit_code == 0:
                final_state = JobState.COMPLETED
            else:
                final_state = JobState.FAILED

            self.scheduler.transition(
                job.job_id,
                new_state=final_state,
                lease_id=lease.lease_id,
                error_message=None if final_state == JobState.COMPLETED else stderr[:500],
            )
            outputs_digest = hashlib.sha256((stdout + "\n" + stderr).encode("utf-8", errors="ignore")).hexdigest()
            receipt = ExecutionReceipt(
                job_id=job.job_id,
                tenant_id=tenant_id,
                engine_id=engine_id,
                tool_version=tool_version,
                inputs_digest=inputs_digest,
                outputs_digest=outputs_digest,
                exit_code=exit_code,
                duration_ms=duration_ms,
                sandbox_backend=self.sandbox.name,
                created_at=datetime.utcnow().isoformat() + "Z",
            )
        except Exception as exc:
            if not stderr:
                stderr = str(exc)
            outputs_digest = hashlib.sha256(stderr.encode("utf-8", errors="ignore")).hexdigest()
            receipt = ExecutionReceipt(
                job_id=job.job_id,
                tenant_id=tenant_id,
                engine_id=engine_id,
                tool_version=tool_version,
                inputs_digest=inputs_digest,
                outputs_digest=outputs_digest,
                exit_code=exit_code,
                duration_ms=0,
                sandbox_backend=self.sandbox.name,
                created_at=datetime.utcnow().isoformat() + "Z",
            )
        finally:
            self.credential_provider.revoke_job_credentials(job.job_id)
            self.sandbox.cleanup_container(container_name)
            shutil.rmtree(staging_dir, ignore_errors=True)
            cleanup_ok = not staging_dir.exists()
            teardown = self.teardown_ledger.append(
                job_id=job.job_id,
                tenant_id=tenant_id,
                staging_dir=staging_dir,
                container_name=container_name,
                cleanup_verified=cleanup_ok,
            )
            self.quota_manager.release(tenant_id, job.job_id)

        return IsolatedRunResult(
            job_id=job.job_id,
            state=final_state,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            receipt=receipt,
            teardown=teardown,
        )
