"""Rate limiting middleware and IP/Session throttling (Playbook §16)."""
import time
from collections import defaultdict
from fastapi import status
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.config import settings
from app.core.errors import ErrorCode


class RateLimiter:
    """Sliding-window in-memory request rate limiter."""
    def __init__(self, max_requests: int = 120, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests: dict[str, list[float]] = defaultdict(list)

    def is_rate_limited(self, key: str) -> tuple[bool, int]:
        """
        Check if a key (IP / Session) has exceeded rate limits.
        Returns (is_limited: bool, retry_after: int).
        """
        now = time.time()
        window_start = now - self.window_seconds

        # Clean timestamps older than window
        timestamps = [ts for ts in self.requests[key] if ts > window_start]
        self.requests[key] = timestamps

        if len(timestamps) >= self.max_requests:
            oldest = timestamps[0]
            retry_after = max(1, int(self.window_seconds - (now - oldest)))
            return True, retry_after

        self.requests[key].append(now)
        return False, 0

    def reset(self):
        """Clear tracked requests (useful in tests)."""
        self.requests.clear()


limiter = RateLimiter(
    max_requests=settings.RATE_LIMIT_REQUESTS_PER_MINUTE,
    window_seconds=60
)
auth_limiter = RateLimiter(
    max_requests=min(30, settings.RATE_LIMIT_REQUESTS_PER_MINUTE),
    window_seconds=60
)


class RateLimitMiddleware:
    """Pure ASGI middleware enforcing global IP and session rate limits."""
    EXEMPT_PREFIXES = ("/docs", "/redoc", "/openapi.json", "/api/v1/health", "/static")

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if not settings.RATE_LIMIT_ENABLED or path in ("/", "") or any(path.startswith(p) for p in self.EXEMPT_PREFIXES):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if client else "127.0.0.1"
        key = f"ip:{client_ip}"
        is_auth_path = path.startswith("/api/v1/auth/")
        active_limiter = auth_limiter if is_auth_path else limiter
        active_key = f"auth:{key}" if is_auth_path else key

        is_limited, retry_after = active_limiter.is_rate_limited(active_key)
        if is_limited:
            response = JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "error": {
                        "code": ErrorCode.ERR_QUOTA_EXCEEDED.value,
                        "message": "Rate limit exceeded. Too many requests.",
                        "details": {"retry_after_seconds": retry_after}
                    }
                },
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(active_limiter.max_requests),
                    "X-RateLimit-Remaining": "0"
                }
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)
