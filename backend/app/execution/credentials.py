"""Short-lived, narrowly-scoped credentials interface + local dev impl (WO-03)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import hmac
import secrets


@dataclass(frozen=True)
class ScopedCredential:
    credential_id: str
    token: str
    tenant_id: str
    job_id: str
    scopes: tuple[str, ...]
    expires_at: datetime


class ScopedCredentialProvider(ABC):
    """Abstract interface for OpenBao / managed-secret / local dev scoped credentials."""

    @abstractmethod
    def issue(
        self,
        *,
        tenant_id: str,
        job_id: str,
        scopes: tuple[str, ...],
        ttl_seconds: int = 300,
    ) -> ScopedCredential:
        raise NotImplementedError

    @abstractmethod
    def verify(self, token: str, *, expected_tenant_id: str, expected_job_id: str, required_scope: str) -> bool:
        raise NotImplementedError

    @abstractmethod
    def revoke_job_credentials(self, job_id: str) -> None:
        raise NotImplementedError


class LocalDevScopedCredentialProvider(ScopedCredentialProvider):
    """In-memory HMAC-signed short-lived credential issuer for local dev & tests."""

    def __init__(self, signing_key: bytes | None = None) -> None:
        self._key = signing_key or secrets.token_bytes(32)
        self._revoked_jobs: set[str] = set()

    def issue(
        self,
        *,
        tenant_id: str,
        job_id: str,
        scopes: tuple[str, ...],
        ttl_seconds: int = 300,
    ) -> ScopedCredential:
        if ttl_seconds <= 0 or ttl_seconds > 3600:
            raise ValueError("Scoped credential TTL must be between 1 and 3600 seconds.")
        if not scopes:
            raise ValueError("Scoped credential must specify at least one narrow scope.")
        cred_id = secrets.token_hex(8)
        exp = datetime.utcnow() + timedelta(seconds=ttl_seconds)
        exp_ts = int(exp.timestamp())
        scope_str = ",".join(sorted(set(scopes)))
        payload = f"{cred_id}|{tenant_id}|{job_id}|{scope_str}|{exp_ts}"
        sig = hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return ScopedCredential(
            credential_id=cred_id,
            token=f"{payload}|{sig}",
            tenant_id=tenant_id,
            job_id=job_id,
            scopes=tuple(sorted(set(scopes))),
            expires_at=exp,
        )

    def verify(self, token: str, *, expected_tenant_id: str, expected_job_id: str, required_scope: str) -> bool:
        parts = token.split("|")
        if len(parts) != 6:
            return False
        cred_id, tenant_id, job_id, scope_str, exp_str, sig = parts
        if job_id in self._revoked_jobs:
            return False
        if tenant_id != expected_tenant_id or job_id != expected_job_id:
            return False
        payload = f"{cred_id}|{tenant_id}|{job_id}|{scope_str}|{exp_str}"
        expected_sig = hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False
        try:
            exp_ts = int(exp_str)
        except ValueError:
            return False
        if int(datetime.utcnow().timestamp()) > exp_ts:
            return False
        return required_scope in scope_str.split(",")

    def revoke_job_credentials(self, job_id: str) -> None:
        self._revoked_jobs.add(job_id)
