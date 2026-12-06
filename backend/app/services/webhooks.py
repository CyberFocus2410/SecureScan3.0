"""HMAC-signed Webhook Service (Step 15, ADR-002).

Cryptographically signs outgoing webhook payloads using HMAC-SHA256 with
WEBHOOK_SECRET so consumers can verify authenticity and integrity.
"""
import hmac
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any
import httpx
from urllib.parse import urlsplit

from app.core.errors import SSRFBlockedError
from app.core.safe_fetch import safe_fetch

from app.core.config import settings

logger = logging.getLogger(__name__)


class WebhookService:
    """Service to sign and deliver HMAC-SHA256 authenticated webhooks."""

    @staticmethod
    def compute_signature(payload_bytes: bytes, secret: str | None = None) -> str:
        """Compute HMAC-SHA256 signature in the format 'sha256=<hex>'."""
        active_secret = secret or settings.WEBHOOK_SECRET
        if not active_secret:
            raise ValueError("Webhook signing secret is unavailable.")
        mac = hmac.new(active_secret.encode("utf-8"), payload_bytes, hashlib.sha256)
        return f"sha256={mac.hexdigest()}"

    @staticmethod
    def verify_signature(payload_bytes: bytes, signature_header: str, secret: str | None = None) -> bool:
        """Constant-time verification of an incoming signature against the secret."""
        if not signature_header or not signature_header.startswith("sha256=") or not (secret or settings.WEBHOOK_SECRET):
            return False
        expected_sig = WebhookService.compute_signature(payload_bytes, secret)
        return hmac.compare_digest(expected_sig, signature_header)

    @classmethod
    def format_event(cls, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        """Wrap payload in a standardized event envelope."""
        return {
            "event": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data
        }

    @classmethod
    def deliver_webhook(
        cls,
        url: str,
        event_type: str,
        data: dict[str, Any],
        secret: str | None = None,
        timeout: float = 5.0
    ) -> dict[str, Any]:
        """Format, sign, and deliver webhook payload over HTTP."""
        if not settings.WEBHOOK_ALLOWED_HOSTS or not (secret or settings.WEBHOOK_SECRET):
            return {"success": False, "error": "Webhook destination or signing unavailable.", "event": event_type}
        try:
            if urlsplit(url).scheme.lower() != "https":
                return {"success": False, "error": "Webhook requires HTTPS.", "event": event_type}
        except ValueError:
            return {"success": False, "error": "Invalid webhook destination.", "event": event_type}

        event_payload = cls.format_event(event_type, data)
        payload_bytes = json.dumps(event_payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        signature = cls.compute_signature(payload_bytes, secret)

        headers = {
            "Content-Type": "application/json",
            "X-SecureScan-Signature": signature,
            "X-SecureScan-Event": event_type,
            "User-Agent": "SecureScan-Webhook/2.0"
        }

        try:
            code, _, _ = safe_fetch(
                url, method="POST", headers=headers, content=payload_bytes,
                timeout=timeout, max_response_bytes=65536,
                allowed_hosts=settings.WEBHOOK_ALLOWED_HOSTS,
            )
        except (httpx.HTTPError, SSRFBlockedError, ValueError):
            logger.warning("Webhook delivery failed or was blocked by outbound policy.")
            return {"success": False, "error": "Webhook delivery failed.", "event": event_type}
        return {"success": 200 <= code < 300, "status_code": code, "event": event_type}
