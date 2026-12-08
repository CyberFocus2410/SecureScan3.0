"""Explicit monitoring target enrollment, consent, scoped credentials, and RBAC (WO-14)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import StrEnum
import ipaddress
import threading
from typing import Any, Iterable, Literal
from urllib.parse import urlparse
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import (
    AuthenticatedPrincipal,
    AuthorizationDecision,
    AuthorizationRequest,
)
from app.authorization.permissions import Permission
from app.core.safe_fetch import is_safe_url
from app.evidence.schemas import redact_evidence_text, redact_payload, sha256_hex, utc_now
from app.execution.credentials import (
    LocalDevScopedCredentialProvider,
    ScopedCredential,
    ScopedCredentialProvider,
)


class MonitoringCategory(StrEnum):
    """All eight continuous monitoring categories specified in Master Plan §23."""

    TLS_CERT_EXPIRY = "tls_cert_expiry"
    DNS_HEADER_DRIFT = "dns_header_drift"
    DEPENDENCY_CVE_ADVISORY = "dependency_cve_advisory"
    REPO_BRANCH_DRIFT = "repo_branch_drift"
    API_SERVICE_UPTIME_SLA = "api_service_uptime_sla"
    RUNTIME_EXCEPTION_LOG_SPIKE = "runtime_exception_log_spike"
    COMPLIANCE_POSTURE_DRIFT = "compliance_posture_drift"
    AGENT_BUDGET_ANOMALY = "agent_budget_anomaly"


ALL_MONITORING_CATEGORIES: frozenset[MonitoringCategory] = frozenset(MonitoringCategory)


class EnrollmentStatus(StrEnum):
    """Lifecycle status of an explicitly enrolled monitoring target."""

    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    REVOKED = "REVOKED"


class TargetNotEnrolledError(PermissionError):
    """Raised whenever a monitoring operation references an unenrolled, unconsented, or inactive target."""


class EnrollmentValidationError(ValueError):
    """Raised when enrollment inputs fail safety, URI, consent, or credential scope validation."""


class CredentialScopeError(PermissionError):
    """Raised when scoped monitoring credentials are missing, expired, revoked, or insufficient."""


def scope_for_category(category: MonitoringCategory) -> str:
    """Return the canonical least-privilege monitoring scope string for a category."""
    return f"monitoring:{category.value}"


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _validate_target_uri(target_uri: str, *, allow_loopback_fixture: bool) -> str:
    cleaned = (target_uri or "").strip()
    if not cleaned:
        raise EnrollmentValidationError("target_uri must be a non-empty URI.")

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme in {"file", "javascript", "data", "gopher", "ftp"}:
        raise EnrollmentValidationError(f"Unsupported or unsafe URI scheme for monitoring: {scheme!r}")

    if scheme in {"http", "https"}:
        if allow_loopback_fixture:
            host = (parsed.hostname or "").strip().lower()
            is_loopback = host in {"localhost", "127.0.0.1", "::1"}
            if not is_loopback:
                try:
                    ip = ipaddress.ip_address(host)
                    is_loopback = ip.is_loopback
                except ValueError:
                    is_loopback = False
            if is_loopback:
                return cleaned
        safe, reason = is_safe_url(cleaned)
        if not safe:
            raise EnrollmentValidationError(f"Monitoring target URI rejected by SSRF policy: {reason}")
        return cleaned

    if scheme in {"repo", "service", "agent"}:
        if not parsed.netloc and not parsed.path:
            raise EnrollmentValidationError(f"Malformed monitoring URI: {cleaned!r}")
        return cleaned

    raise EnrollmentValidationError(f"Unsupported monitoring target URI scheme: {scheme!r}")


def _authorize_monitoring(
    db: Session | None,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    permission: Permission,
    resource_type: str,
    resource_id: str,
    not_found_on_deny: bool = True,
    delegated_permissions: frozenset[Permission] | None = None,
    delegator_user_id: str | None = None,
) -> AuthorizationDecision:
    """Enforce central default-deny RBAC via `require_authorized`."""
    if db is None or principal is None:
        decision = AuthorizationDecision(
            allowed=False,
            permission=permission,
            reason="Database session and authenticated principal are required for monitoring operations.",
            principal_id=principal.user_id if principal is not None else "anonymous",
            organization_id=organization_id,
            project_id=project_id,
            resource_type=resource_type,
            resource_id=resource_id,
            reason_code="AUTHZ_CONTEXT_MISSING",
        )
        raise AuthorizationDeniedError(decision, status_code=404 if not_found_on_deny else 403)

    return require_authorized(
        db,
        AuthorizationRequest(
            principal=principal,
            permission=permission,
            organization_id=organization_id,
            project_id=project_id,
            resource_type=resource_type,
            resource_id=resource_id,
            delegated_permissions=delegated_permissions,
            delegator_user_id=delegator_user_id,
        ),
        not_found_on_deny=not_found_on_deny,
    )


class ConsentGrant(BaseModel):
    """Explicit legal/operational consent record authorizing continuous monitoring."""

    model_config = ConfigDict(extra="forbid")

    consent_id: str = Field(default_factory=lambda: f"consent-{uuid4().hex[:16]}")
    granted_by_user_id: str = Field(..., min_length=1)
    terms_version: str = Field(default="3.0", min_length=1)
    scope_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    granted_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime | None = None
    revoked: bool = False
    revoked_at: datetime | None = None

    def is_valid(self, now: datetime | None = None) -> bool:
        if self.revoked:
            return False
        current = _ensure_utc(now or utc_now())
        if self.expires_at is not None and current >= _ensure_utc(self.expires_at):
            return False
        return True


class ScopedCredentialRecord(BaseModel):
    """Metadata binding for scoped monitoring credentials (never stores raw secret values)."""

    model_config = ConfigDict(extra="forbid")

    credential_id: str = Field(default_factory=lambda: f"mcred-{uuid4().hex[:16]}")
    tenant_id: str = Field(..., min_length=1)
    target_id: str = Field(..., min_length=1)
    scopes: tuple[str, ...] = Field(..., min_length=1)
    issued_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime
    revoked: bool = False

    @field_validator("scopes")
    @classmethod
    def _validate_scopes(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(sorted({s.strip() for s in v if s and s.strip()}))
        if not cleaned:
            raise ValueError("ScopedCredentialRecord requires at least one non-empty scope.")
        for scope in cleaned:
            if not scope.startswith("monitoring:") or "*" in scope:
                raise ValueError(
                    f"Monitoring credentials must use explicit 'monitoring:<category>' scopes without wildcards; got {scope!r}."
                )
        return cleaned

    def is_valid(self, required_scope: str, now: datetime | None = None) -> bool:
        if self.revoked:
            return False
        current = _ensure_utc(now or utc_now())
        if current >= _ensure_utc(self.expires_at):
            return False
        return required_scope in self.scopes or "monitoring:read" in self.scopes


class EnrolledTarget(BaseModel):
    """Explicitly enrolled monitoring target bound to a single tenant & project."""

    model_config = ConfigDict(extra="forbid")

    target_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    asset_id: str = Field(..., min_length=1)
    target_type: Literal["WEBSITE", "API", "REPOSITORY", "SERVICE", "AGENT_WORKLOAD"]
    target_uri: str = Field(..., min_length=1)
    ownership_verified: bool
    consent: ConsentGrant
    allowed_categories: frozenset[MonitoringCategory] = Field(..., min_length=1)
    credential_binding: ScopedCredentialRecord
    status: EnrollmentStatus = EnrollmentStatus.ACTIVE
    allow_loopback_fixture: bool = False
    enrolled_by_user_id: str = Field(..., min_length=1)
    enrolled_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata", mode="before")
    @classmethod
    def _redact_metadata(cls, v: Any) -> dict[str, Any]:
        if not isinstance(v, dict):
            return {}
        return redact_payload(v)


class MonitoringEnrollmentStore:
    """Thread-safe, tenant-isolated store enforcing explicit enrollment, consent, and scoped credentials."""

    def __init__(
        self,
        *,
        credential_provider: ScopedCredentialProvider | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._targets: dict[tuple[str, str, str], EnrolledTarget] = {}
        self._credential_provider: ScopedCredentialProvider = (
            credential_provider or LocalDevScopedCredentialProvider()
        )

    def enroll_target(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str,
        target_id: str,
        asset_id: str | None = None,
        target_type: Literal["WEBSITE", "API", "REPOSITORY", "SERVICE", "AGENT_WORKLOAD"],
        target_uri: str,
        ownership_verified: bool,
        consent_granted: bool,
        consent_expires_at: datetime | None = None,
        terms_version: str = "3.0",
        allowed_categories: Iterable[MonitoringCategory],
        credential_scopes: Iterable[str] | None = None,
        credential_ttl_seconds: int = 3600,
        allow_loopback_fixture: bool = False,
        metadata: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> EnrolledTarget:
        """Explicitly enroll a verified, consented target with least-privilege monitoring credentials."""
        _authorize_monitoring(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.PROJECT_ADMIN,
            resource_type="monitoring_target",
            resource_id=target_id,
            not_found_on_deny=True,
        )
        if principal is None:
            raise PermissionError("Authenticated principal is required for monitoring enrollment.")

        if not ownership_verified:
            raise TargetNotEnrolledError(
                f"Refused enrollment for target '{target_id}': target ownership is not verified."
            )
        if not consent_granted:
            raise TargetNotEnrolledError(
                f"Refused enrollment for target '{target_id}': explicit monitoring consent is required."
            )

        current = _ensure_utc(now or utc_now())
        if consent_expires_at is not None and _ensure_utc(consent_expires_at) <= current:
            raise EnrollmentValidationError("consent_expires_at must be in the future.")

        if credential_ttl_seconds <= 0 or credential_ttl_seconds > 86400:
            raise EnrollmentValidationError("credential_ttl_seconds must be between 1 and 86400.")

        validated_uri = _validate_target_uri(target_uri, allow_loopback_fixture=allow_loopback_fixture)
        cats = frozenset(MonitoringCategory(c) for c in allowed_categories)
        if not cats:
            raise EnrollmentValidationError("At least one MonitoringCategory must be authorized.")

        scopes_tuple = (
            tuple(sorted({str(s).strip() for s in credential_scopes if str(s).strip()}))
            if credential_scopes is not None
            else tuple(sorted(scope_for_category(c) for c in cats))
        )
        if not scopes_tuple:
            raise EnrollmentValidationError("At least one scoped credential permission is required.")

        canonical_scope = "|".join(
            [
                organization_id,
                project_id,
                target_id,
                validated_uri,
                ",".join(sorted(c.value for c in cats)),
                ",".join(scopes_tuple),
            ]
        )
        scope_hash = sha256_hex(canonical_scope)

        consent = ConsentGrant(
            granted_by_user_id=principal.user_id,
            terms_version=terms_version,
            scope_hash=scope_hash,
            granted_at=current,
            expires_at=_ensure_utc(consent_expires_at) if consent_expires_at is not None else None,
            revoked=False,
        )
        try:
            cred_binding = ScopedCredentialRecord(
                tenant_id=organization_id,
                target_id=target_id,
                scopes=scopes_tuple,
                issued_at=current,
                expires_at=current + timedelta(seconds=credential_ttl_seconds),
            )
        except ValueError as exc:
            raise EnrollmentValidationError(str(exc)) from exc

        enrolled = EnrolledTarget(
            target_id=target_id,
            organization_id=organization_id,
            project_id=project_id,
            asset_id=asset_id or target_id,
            target_type=target_type,
            target_uri=validated_uri,
            ownership_verified=True,
            consent=consent,
            allowed_categories=cats,
            credential_binding=cred_binding,
            status=EnrollmentStatus.ACTIVE,
            allow_loopback_fixture=allow_loopback_fixture,
            enrolled_by_user_id=principal.user_id,
            enrolled_at=current,
            updated_at=current,
            metadata=redact_payload(metadata or {}),
        )
        with self._lock:
            self._targets[(organization_id, project_id, target_id)] = enrolled
        return enrolled

    def get_target(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str,
        target_id: str,
    ) -> EnrolledTarget:
        """Retrieve an enrolled target after tenant-scoped RBAC check."""
        _authorize_monitoring(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.ASSESSMENT_READ,
            resource_type="monitoring_target",
            resource_id=target_id,
            not_found_on_deny=True,
        )
        with self._lock:
            target = self._targets.get((organization_id, project_id, target_id))
        if target is None:
            raise TargetNotEnrolledError(
                f"Target '{target_id}' is not enrolled in organization '{organization_id}' / project '{project_id}'."
            )
        return target

    def list_targets(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str,
        include_inactive: bool = True,
    ) -> list[EnrolledTarget]:
        """List enrolled targets strictly within the authorized (organization_id, project_id) scope."""
        _authorize_monitoring(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.ASSESSMENT_READ,
            resource_type="monitoring_target",
            resource_id=project_id,
            not_found_on_deny=True,
        )
        with self._lock:
            items = [
                t
                for (org, proj, _), t in self._targets.items()
                if org == organization_id
                and proj == project_id
                and (include_inactive or t.status == EnrollmentStatus.ACTIVE)
            ]
        return sorted(items, key=lambda t: t.target_id)

    def pause_target(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str,
        target_id: str,
        now: datetime | None = None,
    ) -> EnrolledTarget:
        """Pause monitoring on an enrolled target."""
        return self._set_status(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            target_id=target_id,
            new_status=EnrollmentStatus.PAUSED,
            now=now,
        )

    def resume_target(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str,
        target_id: str,
        now: datetime | None = None,
    ) -> EnrolledTarget:
        """Resume monitoring on a paused target (cannot resume revoked targets)."""
        return self._set_status(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            target_id=target_id,
            new_status=EnrollmentStatus.ACTIVE,
            now=now,
        )

    def revoke_target(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str,
        target_id: str,
        reason: str = "monitoring_consent_revoked",
        now: datetime | None = None,
    ) -> EnrolledTarget:
        """Permanently revoke target enrollment, consent, and scoped credentials."""
        _authorize_monitoring(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.PROJECT_ADMIN,
            resource_type="monitoring_target",
            resource_id=target_id,
            not_found_on_deny=True,
        )
        current = _ensure_utc(now or utc_now())
        key = (organization_id, project_id, target_id)
        with self._lock:
            existing = self._targets.get(key)
            if existing is None:
                raise TargetNotEnrolledError(f"Target '{target_id}' is not enrolled.")
            revoked_consent = existing.consent.model_copy(
                update={"revoked": True, "revoked_at": current}
            )
            revoked_cred = existing.credential_binding.model_copy(update={"revoked": True})
            updated_meta = dict(existing.metadata)
            updated_meta["revocation_reason"] = redact_evidence_text(reason)
            updated = existing.model_copy(
                update={
                    "status": EnrollmentStatus.REVOKED,
                    "consent": revoked_consent,
                    "credential_binding": revoked_cred,
                    "updated_at": current,
                    "metadata": updated_meta,
                }
            )
            self._targets[key] = updated
        return updated

    def _set_status(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str,
        target_id: str,
        new_status: EnrollmentStatus,
        now: datetime | None = None,
    ) -> EnrolledTarget:
        _authorize_monitoring(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.PROJECT_ADMIN,
            resource_type="monitoring_target",
            resource_id=target_id,
            not_found_on_deny=True,
        )
        current = _ensure_utc(now or utc_now())
        key = (organization_id, project_id, target_id)
        with self._lock:
            existing = self._targets.get(key)
            if existing is None:
                raise TargetNotEnrolledError(f"Target '{target_id}' is not enrolled.")
            if existing.status == EnrollmentStatus.REVOKED:
                raise TargetNotEnrolledError(
                    f"Target '{target_id}' has been revoked and must be re-enrolled with fresh consent."
                )
            updated = existing.model_copy(update={"status": new_status, "updated_at": current})
            self._targets[key] = updated
        return updated

    def authorize_monitoring_execution(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str,
        target_id: str,
        category: MonitoringCategory,
        job_id: str,
        now: datetime | None = None,
        delegated_permissions: frozenset[Permission] | None = None,
        delegator_user_id: str | None = None,
    ) -> tuple[EnrolledTarget, ScopedCredential]:
        """Verify RBAC, explicit enrollment, valid consent, and issue short-lived job credential."""
        _authorize_monitoring(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.ASSESSMENT_READ,
            resource_type="monitoring_target",
            resource_id=target_id,
            not_found_on_deny=True,
            delegated_permissions=delegated_permissions,
            delegator_user_id=delegator_user_id,
        )

        current = _ensure_utc(now or utc_now())
        with self._lock:
            target = self._targets.get((organization_id, project_id, target_id))

        if target is None:
            raise TargetNotEnrolledError(
                f"Refused monitoring job '{job_id}': target '{target_id}' is not explicitly enrolled."
            )
        if target.status != EnrollmentStatus.ACTIVE:
            raise TargetNotEnrolledError(
                f"Refused monitoring job '{job_id}': target '{target_id}' status is {target.status.value}."
            )
        if not target.ownership_verified:
            raise TargetNotEnrolledError(
                f"Refused monitoring job '{job_id}': target '{target_id}' lacks verified ownership."
            )
        if not target.consent.is_valid(current):
            raise TargetNotEnrolledError(
                f"Refused monitoring job '{job_id}': monitoring consent for target '{target_id}' is missing, expired, or revoked."
            )
        if category not in target.allowed_categories:
            raise TargetNotEnrolledError(
                f"Refused monitoring job '{job_id}': category '{category.value}' is not in enrolled scope."
            )

        required_scope = scope_for_category(category)
        if not target.credential_binding.is_valid(required_scope, current):
            raise CredentialScopeError(
                f"Refused monitoring job '{job_id}': target '{target_id}' lacks valid scoped credential for '{required_scope}'."
            )

        # Issue a short-lived job-scoped credential and verify it before handing off to evaluator
        job_cred = self._credential_provider.issue(
            tenant_id=organization_id,
            job_id=job_id,
            scopes=(required_scope,),
            ttl_seconds=300,
        )
        if not self._credential_provider.verify(
            job_cred.token,
            expected_tenant_id=organization_id,
            expected_job_id=job_id,
            required_scope=required_scope,
        ):
            raise CredentialScopeError("Issued monitoring job credential failed verification.")

        return target, job_cred

    def revoke_job_credential(self, job_id: str) -> None:
        """Revoke short-lived credential material upon monitoring job completion."""
        self._credential_provider.revoke_job_credentials(job_id)

    def active_target_count(self, organization_id: str) -> int:
        """Return count of active enrolled targets for an organization (for telemetry gauges)."""
        with self._lock:
            return sum(
                1
                for (org, _, _), t in self._targets.items()
                if org == organization_id and t.status == EnrollmentStatus.ACTIVE
            )
