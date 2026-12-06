"""Operator-only scanner diagnostics."""
import secrets

from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import settings
from app.services.tool_doctor import run_tool_diagnostics

router = APIRouter(prefix="/admin", tags=["Admin"])
bearer = HTTPBearer(auto_error=False)


@router.get("/tools")
def get_tool_health(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    configured = settings.ADMIN_TOOLS_TOKEN
    if not configured or not credentials or not secrets.compare_digest(
        configured.encode("utf-8"), credentials.credentials.encode("utf-8"),
    ):
        raise HTTPException(status_code=403, detail="Operator authentication required.")
    return run_tool_diagnostics()
