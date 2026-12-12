"""Assessment execution policy for the control plane and worker plane (AGENTS.md §4, WP-01)."""
from __future__ import annotations

from fastapi import HTTPException

from app.core.config import settings
from app.sandbox.bubblewrap import BubblewrapSandbox
from app.sandbox.docker import DockerSandbox

UNAVAILABLE_MESSAGE = "Assessment execution is unavailable because the verified execution environment is not ready."

_ALLOWED_BACKENDS = frozenset({"docker", "bubblewrap", "auto"})


def _is_production() -> bool:
    return (getattr(settings, "ENVIRONMENT", "") or "").strip().lower() in ("production", "prod")


def _local_isolation_available() -> tuple[bool, str | None]:
    backend = (getattr(settings, "SANDBOX_BACKEND", "auto") or "auto").strip().lower()
    if backend not in _ALLOWED_BACKENDS:
        return False, None
    if backend == "bubblewrap":
        return (True, "bubblewrap") if BubblewrapSandbox().is_available() else (False, None)
    if backend == "docker":
        return (True, "docker") if DockerSandbox(default_image=settings.SANDBOX_IMAGE).is_available() else (False, None)
    # "auto": keep Docker as authoritative default isolation; Bubblewrap explicitly selected via SANDBOX_BACKEND=bubblewrap
    if DockerSandbox(default_image=settings.SANDBOX_IMAGE).is_available():
        return True, "docker"
    return False, None


def execution_capabilities(*, require_local_sandbox: bool = False) -> dict[str, str]:
    """
    Fail-closed capability evaluator:
    - Rejects execution when EXECUTION_ENABLED=False.
    - Rejects unisolated fallback flags (hosted-container / SANDBOX_ALLOW_HOSTED_SUBPROCESS in production).
    - In separated production API mode (`SECURESCAN_PROCESS_ROLE == "api"`), verifies an active
      worker heartbeat advertising real isolation unless `require_local_sandbox=True`.
    """
    if not settings.EXECUTION_ENABLED:
        return {"static": "UNAVAILABLE", "dynamic": "UNAVAILABLE", "runtime_database": "UNAVAILABLE"}

    backend = (getattr(settings, "SANDBOX_BACKEND", "auto") or "auto").strip().lower()
    if backend not in _ALLOWED_BACKENDS:
        return {"static": "UNAVAILABLE", "dynamic": "UNAVAILABLE", "runtime_database": "UNAVAILABLE"}

    if _is_production() and getattr(settings, "SANDBOX_ALLOW_HOSTED_SUBPROCESS", False):
        return {"static": "UNAVAILABLE", "dynamic": "UNAVAILABLE", "runtime_database": "UNAVAILABLE"}

    local_ok, _ = _local_isolation_available()
    role = (getattr(settings, "SECURESCAN_PROCESS_ROLE", "all") or "all").strip().lower()

    if require_local_sandbox or role == "worker" or not _is_production() or role != "api":
        isolated_ok = local_ok
        dynamic_ok = False
        if isolated_ok and settings.DAST_ENABLED:
            from app.scanners.runner import verify_scanner_egress_infrastructure

            egress_ok, _, _ = verify_scanner_egress_infrastructure()
            dynamic_ok = egress_ok
    else:
        # Separated production API must strictly trust only active isolated worker beacons,
        # never falling back to local Docker availability on the API host (WP-01A Task 07).
        from app.workers.worker_beacon import has_verified_isolated_worker, list_worker_heartbeats

        isolated_ok, _ = has_verified_isolated_worker()
        dynamic_ok = False
        if isolated_ok and settings.DAST_ENABLED:
            dynamic_ok = any(
                hb.get("isolation_verified") is True
                and isinstance(hb.get("capabilities"), dict)
                and hb["capabilities"].get("dynamic") == "AVAILABLE"
                for hb in list_worker_heartbeats()
            )

    if not isolated_ok:
        return {"static": "UNAVAILABLE", "dynamic": "UNAVAILABLE", "runtime_database": "UNAVAILABLE"}

    return {
        "static": "AVAILABLE",
        "dynamic": "AVAILABLE" if dynamic_ok else "UNAVAILABLE",
        "runtime_database": "AVAILABLE" if getattr(settings, "RUNTIME_DB_ENABLED", False) else "UNAVAILABLE",
    }


def active_isolation_backend() -> str | None:
    """Return active verified isolation backend name ('docker' | 'bubblewrap') or None."""
    if not settings.EXECUTION_ENABLED:
        return None
    if _is_production() and getattr(settings, "SANDBOX_ALLOW_HOSTED_SUBPROCESS", False):
        return None
    role = (getattr(settings, "SECURESCAN_PROCESS_ROLE", "all") or "all").strip().lower()
    if _is_production() and role == "api":
        from app.workers.worker_beacon import has_verified_isolated_worker

        w_ok, w_backend = has_verified_isolated_worker()
        return w_backend if w_ok else None
    ok, backend = _local_isolation_available()
    if ok:
        return backend
    return None


def require_static_execution(*, require_local_sandbox: bool = False) -> None:
    caps = execution_capabilities(require_local_sandbox=True) if require_local_sandbox else execution_capabilities()
    if caps["static"] != "AVAILABLE":
        raise HTTPException(status_code=503, detail=UNAVAILABLE_MESSAGE)
