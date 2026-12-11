"""Tracked WP-01A lifecycle, cancellation, fencing, and crash-recovery integration tests."""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import time
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.db import Base
from app.execution.leases import LeaseManager
from app.execution.scheduler import ExecutionScheduler, JobState
from app.models.models import AuditModel, RepositoryAccessModel, RepositoryModel
from app.sandbox.docker import DockerSandbox
from app.workers import audit_worker
from app.workers.supervisor import WorkerSupervisor


def _make_db(tmp_path: Path):
    engine = create_engine(f"sqlite:///{tmp_path / 'wp01a_recovery.db'}")
    Base.metadata.create_all(engine)
    return sessionmaker(autocommit=False, autoflush=False, bind=engine)


def test_peer_safe_orphan_cleanup_preserves_other_worker_active_containers(monkeypatch, tmp_path: Path) -> None:
    """Blocked WP-01R #3a: Worker startup reconciliation must never delete active peer workers' containers."""
    sb = DockerSandbox(default_image="securescan-012b-static:local")
    sb._binary = "docker"

    sched = ExecutionScheduler(tmp_path / "sched.db")
    leases = LeaseManager(sched)
    active_job = sched.enqueue(tenant_id="org-1", engine_id="audit_pipeline", idempotency_key="audit:audit-active")
    active_lease = leases.acquire_lease(active_job.job_id, worker_id="worker-peer", ttl_seconds=120.0)
    sched.transition(active_job.job_id, new_state=JobState.RUNNING, lease_id=active_lease.lease_id)

    dead_job = sched.enqueue(tenant_id="org-1", engine_id="audit_pipeline", idempotency_key="audit:audit-dead", max_retries=1)
    leases.acquire_lease(dead_job.job_id, worker_id="worker-crashed", ttl_seconds=0.01)
    time.sleep(0.03)

    meta = [
        {
            "name": "securescan-job-peer-active",
            "job_id": "audit-active",
            "worker_id": "worker-peer",
            "lease_id": active_lease.lease_id,
            "attempt": "1",
            "state": "running",
        },
        {
            "name": "securescan-job-dead-stale",
            "job_id": "audit-dead",
            "worker_id": "worker-crashed",
            "lease_id": "dead-lease",
            "attempt": "1",
            "state": "running",
        },
        {
            "name": "securescan-job-exited-leftover",
            "job_id": "",
            "worker_id": "worker-crashed",
            "lease_id": "",
            "attempt": "",
            "state": "exited",
        },
    ]
    removed: list[str] = []
    monkeypatch.setattr(sb, "list_managed_containers", lambda: [m["name"] for m in meta])
    monkeypatch.setattr(sb, "list_managed_containers_with_metadata", lambda: list(meta))
    monkeypatch.setattr(sb, "cleanup_container", lambda name: removed.append(name) or True)

    sup = WorkerSupervisor(worker_id="worker-restarting", scheduler_db_path=tmp_path / "sched.db", sandbox=sb)
    summary = sup.reconcile_startup()
    assert dead_job.job_id in summary["reaped_leases"]
    assert "securescan-job-dead-stale" in removed
    assert "securescan-job-exited-leftover" in removed
    assert "securescan-job-peer-active" not in removed


def test_cleanup_job_containers_scopes_by_job_worker_and_lease(monkeypatch) -> None:
    """Ownership-scoped job cleanup must only terminate containers matching the target job/lease."""
    sb = DockerSandbox()
    sb._binary = "docker"
    meta = [
        {"name": "c-target", "job_id": "audit-1", "worker_id": "w-1", "lease_id": "l-1", "attempt": "1", "state": "running"},
        {"name": "c-newer-attempt", "job_id": "audit-1", "worker_id": "w-2", "lease_id": "l-2", "attempt": "2", "state": "running"},
        {"name": "c-other-job", "job_id": "audit-2", "worker_id": "w-1", "lease_id": "l-3", "attempt": "1", "state": "running"},
    ]
    removed: list[str] = []
    monkeypatch.setattr(sb, "list_managed_containers_with_metadata", lambda: meta)
    monkeypatch.setattr(sb, "cleanup_container", lambda name: removed.append(name) or True)

    res = sb.cleanup_job_containers("audit-1", worker_id="w-1", lease_id="l-1", attempt=1)
    assert res == ["c-target"]
    assert removed == ["c-target"]


def test_recover_abandoned_importing_and_scanning_audits(monkeypatch, tmp_path: Path) -> None:
    """Blocked WP-01R #3b: Crashed IMPORTING/SCANNING audits recover within retries, fail when exhausted, never restart cancelled."""
    SessionLocal = _make_db(tmp_path)
    monkeypatch.setattr("app.workers.audit_worker.settings.EVIDENCE_STORAGE_DIR", tmp_path / "evidence")
    sched = ExecutionScheduler(tmp_path / "sched.db")
    leases = LeaseManager(sched)
    sb = DockerSandbox()
    sb._binary = "docker"
    cleaned_jobs: list[str] = []
    monkeypatch.setattr(sb, "cleanup_job_containers", lambda jid, **_kw: cleaned_jobs.append(jid) or [])

    with SessionLocal() as db:
        db.add(RepositoryModel(id="repo-1", canonical_url="https://github.com/o/r", github_owner="o", github_repo="r"))
        db.add(RepositoryAccessModel(repository_id="repo-1", session_id="sess-1"))
        now = datetime.utcnow()

        # 1. Eligible for retry (attempt=1 <= max_retries=2)
        db.add(AuditModel(id="a-retry", session_id="sess-1", repository_id="repo-1", status="SCANNING", current_stage="SCANNING", created_at=now - timedelta(minutes=20)))
        j_retry = sched.enqueue(tenant_id="sess-1", engine_id="audit_pipeline", idempotency_key="audit:a-retry", max_retries=2)
        leases.acquire_lease(j_retry.job_id, worker_id="dead-w", ttl_seconds=0.01)

        # 2. Retries exhausted (attempt=2 > max_retries=1)
        db.add(AuditModel(id="a-fail", session_id="sess-1", repository_id="repo-1", status="SCANNING", current_stage="SCANNING", created_at=now - timedelta(minutes=20)))
        j_fail = sched.enqueue(tenant_id="sess-1", engine_id="audit_pipeline", idempotency_key="audit:a-fail", max_retries=1)
        leases.acquire_lease(j_fail.job_id, worker_id="dead-w", ttl_seconds=0.01)
        time.sleep(0.03)
        leases.reap_stale_leases()
        leases.acquire_lease(j_fail.job_id, worker_id="dead-w2", ttl_seconds=0.01)

        # 3. Cancelled during crash -> must stay CANCELLED, never requeued
        db.add(
            AuditModel(
                id="a-cancel",
                session_id="sess-1",
                repository_id="repo-1",
                status="IMPORTING",
                current_stage="IMPORTING",
                coverage_json={"cancel_requested": True},
                created_at=now - timedelta(minutes=20),
            )
        )
        j_cancel = sched.enqueue(tenant_id="sess-1", engine_id="audit_pipeline", idempotency_key="audit:a-cancel")
        leases.acquire_lease(j_cancel.job_id, worker_id="dead-w3", ttl_seconds=0.01)
        sched.cancel_job(j_cancel.job_id, tenant_id="sess-1")

        # 4. Valid unexpired active peer job -> untouched
        db.add(AuditModel(id="a-live", session_id="sess-1", repository_id="repo-1", status="SCANNING", current_stage="SCANNING", created_at=now))
        j_live = sched.enqueue(tenant_id="sess-1", engine_id="audit_pipeline", idempotency_key="audit:a-live")
        leases.acquire_lease(j_live.job_id, worker_id="live-w", ttl_seconds=120.0)
        db.commit()

        time.sleep(0.04)
        summary = audit_worker.recover_abandoned_assessments(
            db,
            scheduler=sched,
            lease_manager=leases,
            sandbox=sb,
            stale_after_seconds=60,
        )

        assert summary["requeued"] == ["a-retry"]
        assert summary["failed"] == ["a-fail"]
        assert summary["cancelled"] == ["a-cancel"]
        assert "a-live" not in summary["requeued"] + summary["failed"] + summary["cancelled"]
        assert set(cleaned_jobs) == {"a-retry", "a-fail", "a-cancel"}

        a_retry = db.get(AuditModel, "a-retry")
        a_fail = db.get(AuditModel, "a-fail")
        a_cancel = db.get(AuditModel, "a-cancel")
        a_live = db.get(AuditModel, "a-live")
        assert a_retry is not None and a_retry.status == "QUEUED" and a_retry.coverage_json["recovery_attempts"] == 1
        assert a_fail is not None and a_fail.status == "FAILED" and a_fail.completed_at is not None
        assert a_cancel is not None and a_cancel.status == "FAILED" and a_cancel.current_stage == "CANCELLED"
        assert a_live is not None and a_live.status == "SCANNING"

        receipt_path = tmp_path / "evidence" / "sess" / "audits" / "a-fail" / "execution_receipt.json"
        if not receipt_path.exists():
            # Fallback check across evidence tree
            receipts = list((tmp_path / "evidence").rglob("execution_receipt.json"))
            assert receipts, "Exhausted recovery must persist execution_receipt.json"


def test_supervisor_shutdown_clears_worker_heartbeat_immediately(monkeypatch, tmp_path: Path) -> None:
    """Worker shutdown must remove its Redis heartbeat so readiness reflects offline state immediately."""
    store: dict[str, tuple[str, int]] = {}

    class FakeRedis:
        @classmethod
        def from_url(cls, *_args, **_kwargs):
            return cls()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def setex(self, key: str, ttl: int, val: str):
            store[key] = (val, ttl)

        def delete(self, key: str):
            store.pop(key, None)

        def scan_iter(self, match: str):
            prefix = match.rstrip("*")
            return [k for k in list(store.keys()) if k.startswith(prefix)]

        def get(self, key: str):
            item = store.get(key)
            return item[0] if item else None

    monkeypatch.setattr("redis.Redis", FakeRedis)
    monkeypatch.setattr(
        "app.workers.supervisor.WorkerSupervisor.probe_local_isolation",
        lambda self: {
            "isolation_verified": True,
            "sandbox_backend": "docker",
            "capabilities": {"static": "AVAILABLE"},
            "sandbox_images_available": ["securescan-012b-static:local"],
        },
    )

    sup = WorkerSupervisor(worker_id="w-shutdown-test", scheduler_db_path=tmp_path / "sched.db")
    assert sup.publish_heartbeat() is True
    assert "securescan:worker:heartbeat:w-shutdown-test" in store

    sup.shutdown()
    assert "securescan:worker:heartbeat:w-shutdown-test" not in store


def test_duplicate_delivery_and_stale_lease_fencing_do_not_clobber_active_or_completed_audit(
    monkeypatch, tmp_path: Path
) -> None:
    """Duplicate delivery with an active lease or stale fenced lease must never overwrite newer audit state."""
    SessionLocal = _make_db(tmp_path)
    monkeypatch.setattr("app.workers.audit_worker.SessionLocal", SessionLocal)
    monkeypatch.setattr("app.workers.audit_worker.settings.EVIDENCE_STORAGE_DIR", tmp_path / "evidence")
    monkeypatch.setattr("app.workers.audit_worker._worker_execution_capabilities", lambda: {"static": "AVAILABLE"})

    sched = ExecutionScheduler(tmp_path / "evidence" / "execution_scheduler.db")
    leases = LeaseManager(sched)
    with SessionLocal() as db:
        db.add(RepositoryModel(id="repo-dup", canonical_url="https://github.com/o/r", github_owner="o", github_repo="r"))
        db.add(RepositoryAccessModel(repository_id="repo-dup", session_id="sess-dup"))
        db.add(AuditModel(id="a-dup", session_id="sess-dup", repository_id="repo-dup", status="QUEUED", current_stage="QUEUED"))
        db.commit()

    # Pre-acquire active lease simulating peer worker currently running
    job = sched.enqueue(tenant_id="sess-dup", engine_id="audit_pipeline", idempotency_key="audit:a-dup")
    leases.acquire_lease(job.job_id, worker_id="peer-worker-1", ttl_seconds=120.0)
    cleaned: list[str] = []
    monkeypatch.setattr("app.workers.audit_worker._cleanup_job_containers", lambda *a, **kw: cleaned.append("called") or [])

    audit_worker.execute_scan_pipeline("a-dup", worktree_dir=tmp_path, worker_id="dup-worker-2")
    assert cleaned == [], "Duplicate worker failing to acquire lease must never clean up active worker containers"

    # Also test _assert_valid_lease_fence raises _StaleLeaseFencedError cleanly without clobbering COMPLETED status
    with SessionLocal() as db:
        audit_row = db.get(AuditModel, "a-dup")
        assert audit_row is not None
        audit_row.status = "COMPLETED"
        db.commit()
        stale_lease = leases.acquire_lease(
            sched.enqueue(tenant_id="sess-dup", engine_id="audit_pipeline", idempotency_key="audit:a-fence").job_id,
            worker_id="old-worker",
            ttl_seconds=0.01,
        )
        time.sleep(0.03)
        import pytest

        with pytest.raises(audit_worker._StaleLeaseFencedError):
            audit_worker._assert_valid_lease_fence(
                db,
                "a-dup",
                leases,
                type("J", (), {"job_id": stale_lease.job_id})(),
                stale_lease,
            )
        assert db.get(AuditModel, "a-dup").status == "COMPLETED"
