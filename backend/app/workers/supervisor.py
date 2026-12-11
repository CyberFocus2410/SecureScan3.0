"""Dedicated isolated worker supervisor with heartbeats, orphan cleanup, and lease recovery (WP-01)."""
from __future__ import annotations

import logging
import os
from pathlib import Path
import signal
import socket
import subprocess
import threading
import uuid
from typing import Any

from app.core.assessment_execution import active_isolation_backend, execution_capabilities
from app.core.config import settings, validate_production_settings
from app.execution.leases import LeaseManager
from app.execution.scheduler import ExecutionScheduler
from app.sandbox.docker import DockerSandbox
from app.workers.worker_beacon import publish_worker_heartbeat

logger = logging.getLogger("securescan.supervisor")


def list_local_securescan_images(binary: str | None = None) -> list[str]:
    """Return locally available SecureScan sandbox images without failing if Docker is absent."""
    exe = binary or DockerSandbox()._binary
    if not exe:
        return []
    try:
        proc = subprocess.run(
            [exe, "images", "--format", "{{.Repository}}:{{.Tag}}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            return []
        images = [
            ln.strip()
            for ln in proc.stdout.splitlines()
            if ln.strip() and "<none>" not in ln and "securescan" in ln.lower()
        ]
        return sorted(set(images))
    except Exception:
        return []


class WorkerSupervisor:
    """Manages isolated worker lifecycle: startup reconciliation, heartbeats, and RQ loop."""

    def __init__(
        self,
        *,
        worker_id: str | None = None,
        scheduler_db_path: Path | None = None,
        sandbox: DockerSandbox | None = None,
    ) -> None:
        self.worker_id = worker_id or f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        db_path = scheduler_db_path or (settings.EVIDENCE_STORAGE_DIR / "execution_scheduler.db")
        self.scheduler = ExecutionScheduler(db_path, redis_url=settings.REDIS_URL)
        self.lease_manager = LeaseManager(self.scheduler)
        self.sandbox = sandbox or DockerSandbox(default_image=settings.SANDBOX_IMAGE)
        self._stop_event = threading.Event()
        self._heartbeat_thread: threading.Thread | None = None

    def probe_local_isolation(self) -> dict[str, Any]:
        """Inspect actual local isolation capability and available scanner images."""
        caps = execution_capabilities(require_local_sandbox=True)
        backend = active_isolation_backend()
        images = list_local_securescan_images(self.sandbox._binary) if backend == "docker" else []
        verified = caps.get("static") == "AVAILABLE" and backend in ("docker", "bubblewrap")
        return {
            "isolation_verified": verified,
            "sandbox_backend": backend or "unavailable",
            "capabilities": caps,
            "sandbox_images_available": images,
        }

    def reconcile_startup(self) -> dict[str, Any]:
        """Reap expired execution leases and clean up leftover managed containers."""
        reaped = self.lease_manager.reap_stale_leases()
        removed = self.sandbox.cleanup_orphaned_containers()
        if reaped or removed:
            logger.info(
                "Supervisor startup reconcile complete: reaped_leases=%d removed_containers=%d",
                len(reaped),
                len(removed),
            )
        return {"reaped_leases": reaped, "removed_containers": removed}

    def run_once_housekeeping(self, *, active_jobs: int = 0) -> dict[str, Any]:
        """Reap stale leases and publish an updated Redis worker heartbeat."""
        reaped = self.lease_manager.reap_stale_leases()
        hb_ok = self.publish_heartbeat(active_jobs=active_jobs)
        return {"reaped_leases": reaped, "heartbeat_published": hb_ok}

    def publish_heartbeat(self, *, active_jobs: int = 0) -> bool:
        """Publish local isolation telemetry to Redis for control-plane capability checks."""
        probe = self.probe_local_isolation()
        payload = {
            "worker_id": self.worker_id,
            "role": settings.SECURESCAN_PROCESS_ROLE,
            "queue": settings.RQ_QUEUE_NAME,
            "pid": os.getpid(),
            "hostname": socket.gethostname(),
            "active_jobs": max(0, int(active_jobs)),
            "isolation_verified": probe["isolation_verified"],
            "sandbox_backend": probe["sandbox_backend"],
            "sandbox_images_available": probe["sandbox_images_available"][:25],
        }
        return publish_worker_heartbeat(payload)

    def start_background_heartbeat(self, interval_seconds: float = 15.0) -> threading.Thread:
        """Start daemon heartbeat thread sending periodic worker status to Redis."""
        interval = max(2.0, float(interval_seconds))
        self.publish_heartbeat()

        def _loop() -> None:
            while not self._stop_event.wait(interval):
                try:
                    self.run_once_housekeeping()
                except Exception as exc:
                    logger.warning("Supervisor housekeeping failed: %s", exc)

        t = threading.Thread(target=_loop, name="securescan-worker-heartbeat", daemon=True)
        t.start()
        self._heartbeat_thread = t
        return t

    def shutdown(self) -> None:
        """Signal background loops to stop and release managed containers cleanly."""
        self._stop_event.set()
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            self._heartbeat_thread.join(timeout=2.0)

    def serve(self) -> None:
        """Run isolated assessment supervisor and RQ worker loop."""
        violations = validate_production_settings(settings)
        if violations:
            raise RuntimeError("Invalid production worker configuration: " + "; ".join(violations))

        self.reconcile_startup()
        probe = self.probe_local_isolation()
        if (settings.ENVIRONMENT or "").strip().lower() in ("production", "prod") and settings.EXECUTION_ENABLED:
            if not probe["isolation_verified"]:
                raise RuntimeError(
                    "Worker refuses to start in production with EXECUTION_ENABLED=true when isolation is unverified."
                )

        def _handle_sig(_signum: int, _frame: Any) -> None:
            logger.info("Worker supervisor shutting down cleanly on signal %s.", _signum)
            self._stop_event.set()
            raise KeyboardInterrupt()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, _handle_sig)
            except Exception:
                pass

        import redis
        from rq import Queue, Worker

        conn = redis.from_url(settings.REDIS_URL, socket_connect_timeout=5)
        conn.ping()
        queue = Queue(settings.RQ_QUEUE_NAME, connection=conn)
        self.start_background_heartbeat(
            interval_seconds=max(5.0, min(20.0, settings.WORKER_HEARTBEAT_TTL_SECONDS / 3.0))
        )
        logger.info(
            "WorkerSupervisor '%s' started (backend=%s, verified=%s, queue=%s)",
            self.worker_id,
            probe["sandbox_backend"],
            probe["isolation_verified"],
            settings.RQ_QUEUE_NAME,
        )
        try:
            Worker([queue], connection=conn, name=f"securescan-{self.worker_id}").work()
        finally:
            self.shutdown()
            self.sandbox.cleanup_orphaned_containers()


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    WorkerSupervisor().serve()


if __name__ == "__main__":
    main()
