"""Assessment execution policy for the control plane (AGENTS.md §4 fail-closed gate)."""

from fastapi import HTTPException

from app.core.config import settings
from app.sandbox.docker import DockerSandbox

UNAVAILABLE_MESSAGE = "Assessment execution is unavailable because the verified execution environment is not ready."


def execution_capabilities() -> dict[str, str]:
    """Enable static execution only when explicitly opted in AND DockerSandbox is verified reachable."""
    if not settings.EXECUTION_ENABLED:
        return {"static": "UNAVAILABLE", "dynamic": "UNAVAILABLE", "runtime_database": "UNAVAILABLE"}
    if not DockerSandbox().is_available():
        return {"static": "UNAVAILABLE", "dynamic": "UNAVAILABLE", "runtime_database": "UNAVAILABLE"}
    return {
        "static": "AVAILABLE",
        "dynamic": "AVAILABLE" if settings.DAST_ENABLED else "UNAVAILABLE",
        "runtime_database": "AVAILABLE" if getattr(settings, "RUNTIME_DB_ENABLED", False) else "UNAVAILABLE",
    }


def require_static_execution() -> None:
    if execution_capabilities()["static"] != "AVAILABLE":
        raise HTTPException(status_code=503, detail=UNAVAILABLE_MESSAGE)
