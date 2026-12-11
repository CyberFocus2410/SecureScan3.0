"""Process liveness and application readiness."""
from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.assessment_execution import execution_capabilities, active_isolation_backend, UNAVAILABLE_MESSAGE
from app.core.db import get_db
from app.core.session import get_session_id
from app.workers.worker_beacon import get_queue_depth, list_worker_heartbeats

router = APIRouter()


@router.get("/live")
def get_liveness():
    return {"status": "OK"}


@router.get("/health")
def get_health(db: Session = Depends(get_db)):
    """Verify mandatory dependencies before reporting readiness."""
    services = {"database": "CONNECTED", "redis": "OPTIONAL", "worker": "NOT_VERIFIED"}
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        services["database"] = "UNAVAILABLE"

    production = settings.ENVIRONMENT.lower() in ("production", "prod")
    if production:
        services.update(redis="UNAVAILABLE", worker="UNAVAILABLE")
        try:
            from redis import Redis
            from redis.exceptions import RedisError
            from rq import Worker
        except ImportError:
            pass
        else:
            try:
                with Redis.from_url(settings.REDIS_URL, socket_connect_timeout=0.5, socket_timeout=0.5) as connection:
                    connection.ping()
                    services["redis"] = "CONNECTED"
                    if any(
                        worker.get_state() in ("idle", "busy")
                        and settings.RQ_QUEUE_NAME in worker.queue_names()
                        for worker in Worker.all(connection=connection)
                    ):
                        services["worker"] = "AVAILABLE"
            except (RedisError, ValueError):
                pass

    ready = services["database"] == "CONNECTED" and (
        not production or (services["redis"] == "CONNECTED" and services["worker"] == "AVAILABLE")
    )
    capabilities = execution_capabilities()
    assessment_ready = ready and capabilities['static'] == 'AVAILABLE'
    try:
        queue_depth = get_queue_depth()
    except Exception:
        queue_depth = None
    try:
        heartbeats = list_worker_heartbeats()
    except Exception:
        heartbeats = []
    return JSONResponse(
        status_code=200 if ready else 503,
        content={
            "status": "OK" if ready else "UNAVAILABLE",
            "version": settings.VERSION,
            "as_of_date": settings.AS_OF_DATE,
            "services": services,
            "control_plane": "READY" if ready else "UNAVAILABLE",
            "assessment_execution": {
                "status": "READY" if assessment_ready else "UNAVAILABLE",
                "capabilities": capabilities,
                "isolation_backend": active_isolation_backend() or "unavailable",
                "message": None if assessment_ready else UNAVAILABLE_MESSAGE,
            },
            "telemetry": {
                "process_role": settings.SECURESCAN_PROCESS_ROLE,
                "queue_depth": queue_depth,
                "active_worker_heartbeats": len(heartbeats),
            },
        },
    )


@router.get("/tools/catalog")
def get_tools_catalog(_session_id: str = Depends(get_session_id)):
    """Return live availability status across all 105 SecureScan 3.0 catalog tools."""
    from app.scanners.tool_catalog import catalog_status

    return catalog_status()
