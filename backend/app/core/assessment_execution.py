"""Assessment execution policy for the baseline control plane."""

from fastapi import HTTPException

UNAVAILABLE_MESSAGE = "Assessment execution is unavailable because the verified execution environment is not ready."


def execution_capabilities() -> dict[str, str]:
    # Phase 03 must supply an independently verified execution boundary.
    return {"static": "UNAVAILABLE", "dynamic": "UNAVAILABLE", "runtime_database": "UNAVAILABLE"}


def require_static_execution() -> None:
    if execution_capabilities()["static"] != "AVAILABLE":
        raise HTTPException(status_code=503, detail=UNAVAILABLE_MESSAGE)
