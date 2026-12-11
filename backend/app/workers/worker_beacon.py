"""Redis-backed worker heartbeat, isolation capability beacon, and queue telemetry (WP-01)."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any

from app.core.config import settings

HEARTBEAT_KEY_PREFIX = "securescan:worker:heartbeat:"


def publish_worker_heartbeat(payload: dict[str, Any], *, ttl_seconds: int | None = None) -> bool:
    """Publish current worker health and verified sandbox capabilities into Redis."""
    worker_id = str(payload.get("worker_id") or "").strip()
    if not worker_id:
        return False
    ttl = max(5, int(ttl_seconds or settings.WORKER_HEARTBEAT_TTL_SECONDS))
    body = {
        **payload,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        from redis import Redis

        with Redis.from_url(settings.REDIS_URL, socket_connect_timeout=0.5, socket_timeout=0.5) as conn:
            conn.setex(f"{HEARTBEAT_KEY_PREFIX}{worker_id}", ttl, json.dumps(body, sort_keys=True))
        return True
    except Exception:
        return False


def list_worker_heartbeats() -> list[dict[str, Any]]:
    """Return active non-expired worker heartbeat records from Redis (fail-safe empty list)."""
    results: list[dict[str, Any]] = []
    try:
        from redis import Redis

        with Redis.from_url(settings.REDIS_URL, socket_connect_timeout=0.5, socket_timeout=0.5) as conn:
            keys = list(conn.scan_iter(match=f"{HEARTBEAT_KEY_PREFIX}*", count=50))
            for key in keys:
                raw = conn.get(key)
                if not raw:
                    continue
                try:
                    item = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else str(raw))
                    if isinstance(item, dict):
                        results.append(item)
                except Exception:
                    continue
    except Exception:
        return []
    return results


def has_verified_isolated_worker() -> tuple[bool, str | None]:
    """Return (True, backend) when at least one live worker beacon reports verified isolation."""
    for hb in list_worker_heartbeats():
        backend = str(hb.get("sandbox_backend") or "").strip().lower()
        if hb.get("isolation_verified") is True and backend in ("docker", "bubblewrap"):
            return True, backend
    return False, None


def clear_worker_heartbeat(worker_id: str) -> bool:
    """Delete a worker's readiness key immediately on clean shutdown."""
    wid = str(worker_id or "").strip()
    if not wid:
        return False
    try:
        from redis import Redis

        with Redis.from_url(settings.REDIS_URL, socket_connect_timeout=0.5, socket_timeout=0.5) as conn:
            conn.delete(f"{HEARTBEAT_KEY_PREFIX}{wid}")
        return True
    except Exception:
        return False


def get_queue_depth() -> int | None:
    """Return current RQ queued job count or None when Redis is unreachable."""
    try:
        from redis import Redis
        from rq import Queue

        with Redis.from_url(settings.REDIS_URL, socket_connect_timeout=0.5, socket_timeout=0.5) as conn:
            return len(Queue(settings.RQ_QUEUE_NAME, connection=conn))
    except Exception:
        return None
