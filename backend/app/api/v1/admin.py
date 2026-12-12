"""Operator-only scanner diagnostics and operational telemetry (WP-01)."""
import secrets
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.assessment_execution import active_isolation_backend, execution_capabilities
from app.core.config import settings, validate_production_settings
from app.core.db import get_db
from app.execution.scheduler import ExecutionScheduler, JobState
from app.models.models import AuditModel
from app.sandbox.bubblewrap import BubblewrapSandbox
from app.sandbox.docker import DockerSandbox
from app.services.tool_doctor import run_tool_diagnostics
from app.workers.supervisor import list_local_securescan_images
from app.workers.worker_beacon import get_queue_depth, list_worker_heartbeats

router = APIRouter(prefix="/admin", tags=["Admin"])
bearer = HTTPBearer(auto_error=False)


def _verify_operator_token(
    credentials: HTTPAuthorizationCredentials | None,
    *,
    require_header_401: bool = False,
) -> None:
    if require_header_401 and credentials is None:
        raise HTTPException(status_code=401, detail="Operator authentication required.")
    configured = settings.ADMIN_TOOLS_TOKEN
    if not configured or not credentials or not secrets.compare_digest(
        configured.encode("utf-8"), credentials.credentials.encode("utf-8"),
    ):
        raise HTTPException(status_code=403, detail="Operator authentication required.")


@router.get("/tools")
def get_tool_health(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    _verify_operator_token(credentials, require_header_401=False)
    return run_tool_diagnostics()


@router.get("/operations")
def get_operational_status(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
):
    """Return safe operational monitoring summary without exposing credentials or secrets."""
    _verify_operator_token(credentials, require_header_401=True)

    status_rows = (
        db.query(AuditModel.status, func.count(AuditModel.id))
        .group_by(AuditModel.status)
        .all()
    )
    status_counts = {str(st): int(cnt) for st, cnt in status_rows}
    cancelled_count = (
        db.query(func.count(AuditModel.id))
        .filter(AuditModel.current_stage == "CANCELLED")
        .scalar()
        or 0
    )

    cutoff = datetime.utcnow() - timedelta(hours=24)
    recent_finished = (
        db.query(AuditModel.created_at, AuditModel.completed_at)
        .filter(
            AuditModel.completed_at.isnot(None),
            AuditModel.created_at >= cutoff,
        )
        .all()
    )
    durations = [
        max(0.0, (completed - created).total_seconds())
        for created, completed in recent_finished
        if completed and created
    ]
    avg_duration_seconds = round(sum(durations) / len(durations), 2) if durations else None

    safe_workers = []
    for hb in list_worker_heartbeats():
        safe_workers.append({
            "worker_id": hb.get("worker_id"),
            "role": hb.get("role"),
            "queue": hb.get("queue"),
            "sandbox_backend": hb.get("sandbox_backend"),
            "isolation_verified": bool(hb.get("isolation_verified")),
            "active_jobs": int(hb.get("active_jobs") or 0),
            "sandbox_images_available": list(hb.get("sandbox_images_available") or []),
            "updated_at": hb.get("updated_at"),
        })

    scheduler_counts: dict[str, int] = {}
    sched_db = settings.EVIDENCE_STORAGE_DIR / "execution_scheduler.db"
    if sched_db.exists():
        try:
            sched = ExecutionScheduler(sched_db)
            with sched._conn() as conn:
                for row in conn.execute("SELECT state, COUNT(*) AS cnt FROM execution_jobs GROUP BY state"):
                    scheduler_counts[str(row["state"])] = int(row["cnt"])
        except Exception:
            scheduler_counts = {}

    docker_sb = DockerSandbox(default_image=settings.SANDBOX_IMAGE)
    bwrap_sb = BubblewrapSandbox()
    local_docker_ok = False
    if settings.SECURESCAN_PROCESS_ROLE != "api":
        local_docker_ok = docker_sb.is_available()

    return {
        "environment": settings.ENVIRONMENT,
        "process_role": settings.SECURESCAN_PROCESS_ROLE,
        "production_config_violations": validate_production_settings(settings),
        "capabilities": execution_capabilities(),
        "isolation_backend": active_isolation_backend() or "unavailable",
        "queue": {
            "name": settings.RQ_QUEUE_NAME,
            "backlog_depth": get_queue_depth(),
        },
        "workers": {
            "count": len(safe_workers),
            "heartbeats": safe_workers,
        },
        "sandbox": {
            "docker_local_available": local_docker_ok,
            "bubblewrap_local_available": bwrap_sb.is_available() if settings.SECURESCAN_PROCESS_ROLE != "api" else False,
            "local_images": list_local_securescan_images(docker_sb._binary) if local_docker_ok else [],
            "managed_containers": docker_sb.list_managed_containers() if local_docker_ok else [],
        },
        "jobs": {
            "by_status": status_counts,
            "failed_count": status_counts.get("FAILED", 0),
            "cancelled_count": int(cancelled_count),
            "avg_duration_seconds_24h": avg_duration_seconds,
            "scheduler_states": scheduler_counts,
            "stale_state_keys": [JobState.LEASED.value, JobState.RUNNING.value],
        },
    }
