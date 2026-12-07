"""Sentinel continuous monitoring scheduler, §23 evaluators, alert routing, and reappearance detection (WO-14)."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
import re
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Iterable, Literal, Sequence
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app.authorization.interfaces import AuthenticatedPrincipal
from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.evidence.schemas import (
    AuthorizationMetadata,
    CanonicalFinding,
    CanonicalObservation,
    EvidenceReference,
    EvidenceState,
    FindingLifecycleMachine,
    FindingLifecycleState,
    FindingLocation,
    FindingProvenance,
    FindingTransitionEvent,
    RemediationStatusRecord,
    RetentionMetadata,
    VerificationRecord,
    VerificationStatusRecord,
    redact_evidence_text,
    redact_payload,
    sha256_hex,
    utc_now,
)
from app.models.evidence import CanonicalFindingModel, FindingHistoryModel
from app.monitoring.enrollment import (
    EnrolledTarget,
    MonitoringCategory,
    MonitoringEnrollmentStore,
    TargetNotEnrolledError,
    _authorize_monitoring,
    _ensure_utc,
)
from app.monitoring.telemetry import (
    ExportedAlertRecord,
    MonitoringMetricsRegistry,
    StructuredAlertExporter,
)
from app.authorization.permissions import Permission


class MonitoringQuotaExceededError(RuntimeError):
    """Raised when a tenant exceeds concurrent, hourly, alert, or daily cost quotas."""


DEFAULT_CATEGORY_COST_UNITS: MappingProxyType[MonitoringCategory, float] = MappingProxyType({
    MonitoringCategory.TLS_CERT_EXPIRY: 1.0,
    MonitoringCategory.DNS_HEADER_DRIFT: 1.5,
    MonitoringCategory.DEPENDENCY_CVE_ADVISORY: 2.0,
    MonitoringCategory.REPO_BRANCH_DRIFT: 1.5,
    MonitoringCategory.API_SERVICE_UPTIME_SLA: 1.0,
    MonitoringCategory.RUNTIME_EXCEPTION_LOG_SPIKE: 2.5,
    MonitoringCategory.COMPLIANCE_POSTURE_DRIFT: 2.0,
    MonitoringCategory.AGENT_BUDGET_ANOMALY: 1.5,
})

_SEVERITY_ORDER: MappingProxyType[Severity, int] = MappingProxyType({
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
})


def _parse_version_tuple(version_str: str) -> tuple[int, ...] | None:
    cleaned = (version_str or "").strip().lstrip("vV")
    match = re.match(r"^(\d+(?:\.\d+)*)", cleaned)
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _version_matches_spec(version: str, spec: str) -> bool:
    """Evaluate simple version constraint specs like '<2.32.0', '>=1.0.0,<1.5.0', '==1.2.3'."""
    ver = _parse_version_tuple(version)
    if ver is None or not spec:
        return False
    clauses = [c.strip() for c in spec.split(",") if c.strip()]
    if not clauses:
        return False
    for clause in clauses:
        m = re.match(r"^(<=|>=|==|!=|<|>)\s*(.+)$", clause)
        if not m:
            # Bare exact version match
            target = _parse_version_tuple(clause)
            if target is None or ver != target:
                return False
            continue
        op, rhs_raw = m.group(1), m.group(2).strip()
        rhs = _parse_version_tuple(rhs_raw)
        if rhs is None:
            return False
        # Pad tuples to equal length for consistent numeric comparison
        max_len = max(len(ver), len(rhs))
        v_pad = ver + (0,) * (max_len - len(ver))
        r_pad = rhs + (0,) * (max_len - len(rhs))
        if op == "<" and not (v_pad < r_pad):
            return False
        if op == "<=" and not (v_pad <= r_pad):
            return False
        if op == ">" and not (v_pad > r_pad):
            return False
        if op == ">=" and not (v_pad >= r_pad):
            return False
        if op == "==" and not (v_pad == r_pad):
            return False
        if op == "!=" and not (v_pad != r_pad):
            return False
    return True


def _compute_finding_fingerprint(
    *,
    canonical_rule_id: str,
    asset_id: str,
    location: str,
) -> str:
    return sha256_hex(f"{canonical_rule_id}|{asset_id}|{location}")


class MonitoringQuotaPolicy(BaseModel):
    """Per-tenant monitoring rate, concurrency, and daily cost budget policy."""

    model_config = ConfigDict(extra="forbid")

    max_concurrent_checks: int = Field(default=5, ge=1)
    max_checks_per_hour: int = Field(default=120, ge=1)
    max_cost_units_per_day: float = Field(default=100.0, gt=0.0)
    max_alerts_per_hour: int = Field(default=200, ge=1)
    category_costs: dict[MonitoringCategory, float] = Field(
        default_factory=lambda: dict(DEFAULT_CATEGORY_COST_UNITS)
    )

    def cost_for(self, category: MonitoringCategory) -> float:
        return float(self.category_costs.get(category, DEFAULT_CATEGORY_COST_UNITS[category]))


class MonitoringQuotaManager:
    """Thread-safe per-tenant monitoring quota and cost budget enforcer."""

    def __init__(
        self,
        default_policy: MonitoringQuotaPolicy | None = None,
        *,
        metrics: MonitoringMetricsRegistry | None = None,
    ) -> None:
        self.default_policy = default_policy or MonitoringQuotaPolicy()
        self._tenant_policies: dict[str, MonitoringQuotaPolicy] = {}
        self._metrics = metrics
        self._lock = threading.Lock()
        self._active_checks: dict[str, set[str]] = defaultdict(set)
        self._hourly_checks: dict[str, list[float]] = defaultdict(list)
        self._daily_costs: dict[str, list[tuple[float, float]]] = defaultdict(list)
        self._hourly_alerts: dict[str, list[float]] = defaultdict(list)

    def set_tenant_policy(self, organization_id: str, policy: MonitoringQuotaPolicy) -> None:
        with self._lock:
            self._tenant_policies[organization_id] = policy

    def get_policy(self, organization_id: str) -> MonitoringQuotaPolicy:
        with self._lock:
            return self._tenant_policies.get(organization_id, self.default_policy)

    def acquire_check(
        self,
        organization_id: str,
        job_id: str,
        category: MonitoringCategory,
        *,
        policy: MonitoringQuotaPolicy | None = None,
        now_ts: float | None = None,
    ) -> float:
        pol = policy or self.get_policy(organization_id)
        cost = pol.cost_for(category)
        now = time.time() if now_ts is None else float(now_ts)
        hour_cutoff = now - 3600.0
        day_cutoff = now - 86400.0

        with self._lock:
            active = self._active_checks[organization_id]
            if job_id not in active and len(active) >= pol.max_concurrent_checks:
                if self._metrics is not None:
                    self._metrics.record_quota_rejection(
                        organization_id=organization_id, quota_type="concurrent_checks"
                    )
                raise MonitoringQuotaExceededError(
                    f"Tenant '{organization_id}' exceeded concurrent monitoring limit ({pol.max_concurrent_checks})."
                )

            checks = [t for t in self._hourly_checks[organization_id] if t > hour_cutoff]
            self._hourly_checks[organization_id] = checks
            if len(checks) >= pol.max_checks_per_hour:
                if self._metrics is not None:
                    self._metrics.record_quota_rejection(
                        organization_id=organization_id, quota_type="hourly_checks"
                    )
                raise MonitoringQuotaExceededError(
                    f"Tenant '{organization_id}' exceeded hourly monitoring check limit ({pol.max_checks_per_hour})."
                )

            costs = [(t, c) for (t, c) in self._daily_costs[organization_id] if t > day_cutoff]
            self._daily_costs[organization_id] = costs
            used_cost = sum(c for _, c in costs)
            if used_cost + cost > pol.max_cost_units_per_day + 1e-9:
                if self._metrics is not None:
                    self._metrics.record_quota_rejection(
                        organization_id=organization_id, quota_type="daily_cost_budget"
                    )
                raise MonitoringQuotaExceededError(
                    f"Tenant '{organization_id}' exceeded daily monitoring cost budget ({pol.max_cost_units_per_day})."
                )

            active.add(job_id)
            checks.append(now)
            costs.append((now, cost))
        return cost

    def release_check(self, organization_id: str, job_id: str) -> None:
        with self._lock:
            self._active_checks[organization_id].discard(job_id)

    def consume_alert(
        self,
        organization_id: str,
        *,
        policy: MonitoringQuotaPolicy | None = None,
        now_ts: float | None = None,
    ) -> None:
        pol = policy or self.get_policy(organization_id)
        now = time.time() if now_ts is None else float(now_ts)
        hour_cutoff = now - 3600.0
        with self._lock:
            alerts = [t for t in self._hourly_alerts[organization_id] if t > hour_cutoff]
            self._hourly_alerts[organization_id] = alerts
            if len(alerts) >= pol.max_alerts_per_hour:
                if self._metrics is not None:
                    self._metrics.record_quota_rejection(
                        organization_id=organization_id, quota_type="hourly_alerts"
                    )
                raise MonitoringQuotaExceededError(
                    f"Tenant '{organization_id}' exceeded hourly alert quota ({pol.max_alerts_per_hour})."
                )
            alerts.append(now)

    def usage_snapshot(self, organization_id: str, *, now_ts: float | None = None) -> dict[str, Any]:
        now = time.time() if now_ts is None else float(now_ts)
        hour_cutoff = now - 3600.0
        day_cutoff = now - 86400.0
        pol = self.get_policy(organization_id)
        with self._lock:
            active_cnt = len(self._active_checks[organization_id])
            hourly_cnt = sum(1 for t in self._hourly_checks[organization_id] if t > hour_cutoff)
            daily_cost = sum(c for t, c in self._daily_costs[organization_id] if t > day_cutoff)
            hourly_alerts = sum(1 for t in self._hourly_alerts[organization_id] if t > hour_cutoff)
        return {
            "organization_id": organization_id,
            "active_checks": active_cnt,
            "hourly_checks": hourly_cnt,
            "daily_cost_units": daily_cost,
            "daily_cost_budget": pol.max_cost_units_per_day,
            "hourly_alerts": hourly_alerts,
        }


class MonitoringAlertCandidate(BaseModel):
    """Normalized alert signal emitted by a §23 category evaluator prior to routing/dedupe."""

    model_config = ConfigDict(extra="forbid")

    category: MonitoringCategory
    rule_id: str = Field(..., min_length=1)
    canonical_rule_id: str = Field(..., min_length=1)
    subject: str = Field(..., min_length=1)
    severity: Severity
    confidence: Confidence = Confidence.HIGH
    evidence_state: EvidenceState
    title: str = Field(..., min_length=1)
    summary: str = Field(..., min_length=1)
    location: FindingLocation
    finding_fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("title", "summary", mode="before")
    @classmethod
    def _redact_strings(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")

    @field_validator("details", mode="before")
    @classmethod
    def _redact_details(cls, v: Any) -> dict[str, Any]:
        if not isinstance(v, dict):
            return {}
        return redact_payload(v)


class MonitoringAlert(BaseModel):
    """Deduplicated, routed continuous monitoring alert with full provenance."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(default_factory=lambda: f"alert-{uuid4().hex[:16]}")
    dedupe_key: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    target_id: str = Field(..., min_length=1)
    asset_id: str = Field(..., min_length=1)
    category: MonitoringCategory
    rule_id: str = Field(..., min_length=1)
    canonical_rule_id: str = Field(..., min_length=1)
    severity: Severity
    evidence_state: EvidenceState
    title: str = Field(..., min_length=1)
    summary: str = Field(..., min_length=1)
    details: dict[str, Any] = Field(default_factory=dict)
    routed_channels: list[str] = Field(default_factory=list)
    occurrence_count: int = Field(default=1, ge=1)
    first_seen_at: datetime = Field(default_factory=utc_now)
    last_seen_at: datetime = Field(default_factory=utc_now)
    status: Literal["OPEN", "ACKNOWLEDGED", "RESOLVED"] = "OPEN"
    reopened_finding_id: str | None = None
    provenance: FindingProvenance

    @field_validator("title", "summary", mode="before")
    @classmethod
    def _redact_strings(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")

    @field_validator("details", mode="before")
    @classmethod
    def _redact_details(cls, v: Any) -> dict[str, Any]:
        if not isinstance(v, dict):
            return {}
        return redact_payload(v)


class AlertRouteRule(BaseModel):
    """Routing rule matching severity and optional category to notification channels."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    min_severity: Severity = Severity.MEDIUM
    categories: frozenset[MonitoringCategory] | None = None
    channels: tuple[str, ...] = Field(..., min_length=1)


class RoutedAlertResult(BaseModel):
    """Result of routing a candidate alert through deterministic deduplication."""

    model_config = ConfigDict(extra="forbid")

    alert: MonitoringAlert
    deduped: bool
    dispatched_channels: list[str] = Field(default_factory=list)
    exported_record: ExportedAlertRecord | None = None


class AlertRouter:
    """Tenant-scoped alert router with deterministic deduplication and redacted exports."""

    def __init__(
        self,
        *,
        routes: Sequence[AlertRouteRule] | None = None,
        dedupe_window_seconds: int = 3600,
        exporter: StructuredAlertExporter | None = None,
        metrics: MonitoringMetricsRegistry | None = None,
        quota_manager: MonitoringQuotaManager | None = None,
        channel_sink: Callable[[str, MonitoringAlert], None] | None = None,
    ) -> None:
        self.routes: list[AlertRouteRule] = list(
            routes
            or [
                AlertRouteRule(
                    name="critical-pager",
                    min_severity=Severity.CRITICAL,
                    channels=("pagerduty", "siem", "webhook"),
                ),
                AlertRouteRule(
                    name="high-security",
                    min_severity=Severity.HIGH,
                    channels=("slack", "siem", "webhook"),
                ),
                AlertRouteRule(
                    name="default-audit",
                    min_severity=Severity.INFO,
                    channels=("siem",),
                ),
            ]
        )
        self.dedupe_window_seconds = max(1, int(dedupe_window_seconds))
        self.exporter = exporter or StructuredAlertExporter()
        self.metrics = metrics
        self.quota_manager = quota_manager
        self._channel_sink = channel_sink
        self._lock = threading.Lock()
        # Keyed strictly by (organization_id, project_id, dedupe_key) to prevent cross-tenant collisions
        self._active_alerts: dict[tuple[str, str, str], MonitoringAlert] = {}
        self._delivered_events: list[tuple[str, MonitoringAlert]] = []

    @staticmethod
    def compute_dedupe_key(
        *,
        organization_id: str,
        project_id: str,
        target_id: str,
        category: MonitoringCategory,
        rule_id: str,
        subject: str,
    ) -> str:
        raw = "|".join([
            organization_id,
            project_id,
            target_id,
            category.value,
            rule_id,
            subject.strip().lower(),
        ])
        return sha256_hex(raw)

    def _matching_channels(self, category: MonitoringCategory, severity: Severity) -> list[str]:
        channels: list[str] = []
        seen: set[str] = set()
        sev_rank = _SEVERITY_ORDER[severity]
        for rule in self.routes:
            if sev_rank < _SEVERITY_ORDER[rule.min_severity]:
                continue
            if rule.categories is not None and category not in rule.categories:
                continue
            for ch in rule.channels:
                if ch not in seen:
                    seen.add(ch)
                    channels.append(ch)
        return channels

    def route_alert(
        self,
        *,
        target: EnrolledTarget,
        candidate: MonitoringAlertCandidate,
        provenance: FindingProvenance,
        reopened_finding_id: str | None = None,
        now: datetime | None = None,
    ) -> RoutedAlertResult:
        current = _ensure_utc(now or utc_now())
        dedupe_key = self.compute_dedupe_key(
            organization_id=target.organization_id,
            project_id=target.project_id,
            target_id=target.target_id,
            category=candidate.category,
            rule_id=candidate.rule_id,
            subject=candidate.subject,
        )
        store_key = (target.organization_id, target.project_id, dedupe_key)
        channels = self._matching_channels(candidate.category, candidate.severity)

        with self._lock:
            existing = self._active_alerts.get(store_key)
            if existing is not None and existing.status == "OPEN":
                elapsed = (current - _ensure_utc(existing.last_seen_at)).total_seconds()
                escalated = _SEVERITY_ORDER[candidate.severity] > _SEVERITY_ORDER[existing.severity]
                if elapsed <= self.dedupe_window_seconds and not escalated:
                    updated = existing.model_copy(
                        update={
                            "occurrence_count": existing.occurrence_count + 1,
                            "last_seen_at": current,
                            "details": candidate.details,
                            "reopened_finding_id": reopened_finding_id or existing.reopened_finding_id,
                        }
                    )
                    self._active_alerts[store_key] = updated
                    if self.metrics is not None:
                        self.metrics.record_alert(
                            organization_id=target.organization_id,
                            category=candidate.category.value,
                            severity=updated.severity.value,
                            deduped=True,
                        )
                    return RoutedAlertResult(
                        alert=updated,
                        deduped=True,
                        dispatched_channels=[],
                        exported_record=None,
                    )

            if self.quota_manager is not None:
                self.quota_manager.consume_alert(target.organization_id, now_ts=current.timestamp())

            alert = MonitoringAlert(
                dedupe_key=dedupe_key,
                organization_id=target.organization_id,
                project_id=target.project_id,
                target_id=target.target_id,
                asset_id=target.asset_id,
                category=candidate.category,
                rule_id=candidate.rule_id,
                canonical_rule_id=candidate.canonical_rule_id,
                severity=candidate.severity,
                evidence_state=candidate.evidence_state,
                title=candidate.title,
                summary=candidate.summary,
                details=candidate.details,
                routed_channels=channels,
                occurrence_count=(existing.occurrence_count + 1) if (existing is not None and existing.status == "OPEN") else 1,
                first_seen_at=existing.first_seen_at if (existing is not None and existing.status == "OPEN") else current,
                last_seen_at=current,
                status="OPEN",
                reopened_finding_id=reopened_finding_id,
                provenance=provenance,
            )
            self._active_alerts[store_key] = alert

        exported = self.exporter.export_alert(alert)
        for ch in channels:
            with self._lock:
                self._delivered_events.append((ch, alert))
            if self._channel_sink is not None:
                self._channel_sink(ch, alert)

        if self.metrics is not None:
            self.metrics.record_alert(
                organization_id=target.organization_id,
                category=candidate.category.value,
                severity=alert.severity.value,
                deduped=False,
            )

        return RoutedAlertResult(
            alert=alert,
            deduped=False,
            dispatched_channels=channels,
            exported_record=exported,
        )

    def resolve_alert(
        self,
        *,
        organization_id: str,
        project_id: str,
        dedupe_key: str,
    ) -> MonitoringAlert | None:
        key = (organization_id, project_id, dedupe_key)
        with self._lock:
            existing = self._active_alerts.get(key)
            if existing is None:
                return None
            resolved = existing.model_copy(update={"status": "RESOLVED"})
            self._active_alerts[key] = resolved
            return resolved

    def list_alerts(
        self,
        *,
        organization_id: str,
        project_id: str | None = None,
    ) -> list[MonitoringAlert]:
        with self._lock:
            return [
                a
                for (org, proj, _), a in self._active_alerts.items()
                if org == organization_id and (project_id is None or proj == project_id)
            ]

    def delivered_events(self, *, organization_id: str) -> list[tuple[str, MonitoringAlert]]:
        with self._lock:
            return [
                (ch, alert)
                for ch, alert in self._delivered_events
                if alert.organization_id == organization_id
            ]


class MonitoringCheckResult(BaseModel):
    """Complete result of a single monitoring execution on an enrolled target."""

    model_config = ConfigDict(extra="forbid")

    job_id: str
    organization_id: str
    project_id: str
    target_id: str
    category: MonitoringCategory
    evidence_state: EvidenceState
    cost_units: float
    duration_seconds: float
    provenance: FindingProvenance
    routed_alerts: list[RoutedAlertResult] = Field(default_factory=list)
    observations: list[CanonicalObservation] = Field(default_factory=list)
    reopened_findings: list[CanonicalFinding] = Field(default_factory=list)
    transition_events: list[FindingTransitionEvent] = Field(default_factory=list)
    verification_records: list[VerificationRecord] = Field(default_factory=list)
    error_message: str | None = None


def _make_provenance(
    *,
    category: MonitoringCategory,
    target: EnrolledTarget,
    payload: Any,
    repo_revision: str = "live-monitor",
    environment: str = "sentinel",
) -> FindingProvenance:
    canonical = json.dumps(redact_payload(payload), sort_keys=True, separators=(",", ":"), default=str)
    return FindingProvenance(
        engine_id=f"sentinel.{category.value}",
        tool_version="3.0.0",
        repo_revision=repo_revision,
        environment=environment,
        scope=f"{target.target_id}:{category.value}",
        digest=sha256_hex(canonical),
        validation_method=f"sentinel_{category.value}",
    )


def _evaluate_tls_cert_expiry(
    target: EnrolledTarget,
    observation: dict[str, Any],
    now: datetime,
) -> tuple[EvidenceState, list[MonitoringAlertCandidate]]:
    alerts: list[MonitoringAlertCandidate] = []
    if observation.get("probe_error") or observation.get("error"):
        err = redact_evidence_text(str(observation.get("probe_error") or observation.get("error")))
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                rule_id="sentinel-tls-probe-error",
                canonical_rule_id="CWE-295",
                subject=target.target_uri,
                severity=Severity.HIGH,
                evidence_state=EvidenceState.ERROR,
                title=f"TLS monitoring probe error for {target.target_uri}",
                summary=f"TLS inspection failed: {err}",
                location=FindingLocation(endpoint=target.target_uri),
                details={"error": err},
            )
        )
        return EvidenceState.ERROR, alerts

    critical_days = int(observation.get("critical_days", 7))
    warning_days = int(observation.get("warning_days", 30))
    days_remaining = observation.get("days_remaining")
    if days_remaining is None and observation.get("cert_not_after"):
        raw_dt = str(observation["cert_not_after"]).replace("Z", "+00:00")
        exp_dt = _ensure_utc(datetime.fromisoformat(raw_dt))
        days_remaining = (exp_dt - now).total_seconds() / 86400.0

    ocsp_revoked = bool(observation.get("ocsp_revoked", False))
    hostname_match = bool(observation.get("hostname_match", True))
    tls_version = str(observation.get("tls_version") or "TLSv1.3")
    cipher_suite = str(observation.get("cipher_suite") or "TLS_AES_256_GCM_SHA384")

    if ocsp_revoked:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                rule_id="sentinel-tls-cert-revoked",
                canonical_rule_id="CWE-295",
                subject=target.target_uri,
                severity=Severity.CRITICAL,
                evidence_state=EvidenceState.FAIL,
                title=f"TLS certificate revoked ({target.target_uri})",
                summary="OCSP reports target TLS certificate has been revoked.",
                location=FindingLocation(endpoint=target.target_uri),
                finding_fingerprint=_compute_finding_fingerprint(
                    canonical_rule_id="CWE-295", asset_id=target.asset_id, location=target.target_uri
                ),
                details={"ocsp_revoked": True},
            )
        )

    if not hostname_match:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                rule_id="sentinel-tls-hostname-mismatch",
                canonical_rule_id="CWE-297",
                subject=target.target_uri,
                severity=Severity.HIGH,
                evidence_state=EvidenceState.FAIL,
                title=f"TLS certificate hostname mismatch ({target.target_uri})",
                summary="Presented certificate SAN/CN does not match enrolled target hostname.",
                location=FindingLocation(endpoint=target.target_uri),
                finding_fingerprint=_compute_finding_fingerprint(
                    canonical_rule_id="CWE-297", asset_id=target.asset_id, location=target.target_uri
                ),
            )
        )

    if tls_version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                rule_id="sentinel-tls-deprecated-protocol",
                canonical_rule_id="CWE-326",
                subject=f"{target.target_uri}:{tls_version}",
                severity=Severity.HIGH,
                evidence_state=EvidenceState.FAIL,
                title=f"Deprecated TLS protocol negotiated ({tls_version})",
                summary=f"Target {target.target_uri} negotiated legacy protocol {tls_version}.",
                location=FindingLocation(endpoint=target.target_uri),
                finding_fingerprint=_compute_finding_fingerprint(
                    canonical_rule_id="CWE-326", asset_id=target.asset_id, location=target.target_uri
                ),
                details={"tls_version": tls_version},
            )
        )

    if any(w in cipher_suite.upper() for w in ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ADH")):
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.TLS_CERT_EXPIRY,
                rule_id="sentinel-tls-weak-cipher",
                canonical_rule_id="CWE-327",
                subject=f"{target.target_uri}:{cipher_suite}",
                severity=Severity.HIGH,
                evidence_state=EvidenceState.FAIL,
                title=f"Weak TLS cipher negotiated ({cipher_suite})",
                summary=f"Target {target.target_uri} negotiated weak cipher {cipher_suite}.",
                location=FindingLocation(endpoint=target.target_uri),
                finding_fingerprint=_compute_finding_fingerprint(
                    canonical_rule_id="CWE-327", asset_id=target.asset_id, location=target.target_uri
                ),
                details={"cipher_suite": cipher_suite},
            )
        )

    if days_remaining is None:
        if not alerts:
            return EvidenceState.NOT_VERIFIED, alerts
    else:
        days_val = float(days_remaining)
        if days_val <= 0:
            alerts.append(
                MonitoringAlertCandidate(
                    category=MonitoringCategory.TLS_CERT_EXPIRY,
                    rule_id="sentinel-tls-cert-expired",
                    canonical_rule_id="CWE-298",
                    subject=target.target_uri,
                    severity=Severity.CRITICAL,
                    evidence_state=EvidenceState.FAIL,
                    title=f"TLS certificate expired ({target.target_uri})",
                    summary=f"Certificate expired ({days_val:.1f} days remaining).",
                    location=FindingLocation(endpoint=target.target_uri),
                    finding_fingerprint=_compute_finding_fingerprint(
                        canonical_rule_id="CWE-298", asset_id=target.asset_id, location=target.target_uri
                    ),
                    details={"days_remaining": days_val},
                )
            )
        elif days_val <= critical_days:
            alerts.append(
                MonitoringAlertCandidate(
                    category=MonitoringCategory.TLS_CERT_EXPIRY,
                    rule_id="sentinel-tls-cert-expiring-critical",
                    canonical_rule_id="CWE-298",
                    subject=target.target_uri,
                    severity=Severity.HIGH,
                    evidence_state=EvidenceState.FAIL,
                    title=f"TLS certificate expiring within {critical_days} days ({target.target_uri})",
                    summary=f"Certificate expires in {days_val:.1f} days (threshold {critical_days}d).",
                    location=FindingLocation(endpoint=target.target_uri),
                    finding_fingerprint=_compute_finding_fingerprint(
                        canonical_rule_id="CWE-298", asset_id=target.asset_id, location=target.target_uri
                    ),
                    details={"days_remaining": days_val},
                )
            )
        elif days_val <= warning_days:
            alerts.append(
                MonitoringAlertCandidate(
                    category=MonitoringCategory.TLS_CERT_EXPIRY,
                    rule_id="sentinel-tls-cert-expiring-soon",
                    canonical_rule_id="CWE-298",
                    subject=target.target_uri,
                    severity=Severity.MEDIUM,
                    evidence_state=EvidenceState.POTENTIAL_GAP,
                    title=f"TLS certificate renewal due soon ({target.target_uri})",
                    summary=f"Certificate expires in {days_val:.1f} days (warning window {warning_days}d).",
                    location=FindingLocation(endpoint=target.target_uri),
                    details={"days_remaining": days_val},
                )
            )

    if any(a.evidence_state == EvidenceState.FAIL for a in alerts):
        return EvidenceState.FAIL, alerts
    if alerts:
        return EvidenceState.POTENTIAL_GAP, alerts
    return EvidenceState.PASS, alerts


def _evaluate_dns_header_drift(
    target: EnrolledTarget,
    observation: dict[str, Any],
) -> tuple[EvidenceState, list[MonitoringAlertCandidate]]:
    alerts: list[MonitoringAlertCandidate] = []
    baseline_headers = {str(k).lower(): str(v) for k, v in (observation.get("baseline_headers") or {}).items()}
    current_headers = {str(k).lower(): str(v) for k, v in (observation.get("current_headers") or {}).items()}
    baseline_dns = {str(k).upper(): sorted(str(x) for x in v) for k, v in (observation.get("baseline_dns") or {}).items()}
    current_dns = {str(k).upper(): sorted(str(x) for x in v) for k, v in (observation.get("current_dns") or {}).items()}

    if not current_headers and not current_dns:
        return EvidenceState.NOT_VERIFIED, alerts

    required_sec_headers = (
        "strict-transport-security",
        "content-security-policy",
        "x-content-type-options",
        "x-frame-options",
    )
    for h in required_sec_headers:
        if h in baseline_headers and h not in current_headers:
            alerts.append(
                MonitoringAlertCandidate(
                    category=MonitoringCategory.DNS_HEADER_DRIFT,
                    rule_id=f"sentinel-header-removed-{h}",
                    canonical_rule_id="CWE-693",
                    subject=f"{target.target_uri}:{h}",
                    severity=Severity.HIGH if h in {"strict-transport-security", "content-security-policy"} else Severity.MEDIUM,
                    evidence_state=EvidenceState.FAIL,
                    title=f"Security header removed: {h}",
                    summary=f"Header '{h}' was present in baseline but is missing in current response for {target.target_uri}.",
                    location=FindingLocation(endpoint=target.target_uri),
                    finding_fingerprint=_compute_finding_fingerprint(
                        canonical_rule_id=f"CWE-693:{h}", asset_id=target.asset_id, location=target.target_uri
                    ),
                    details={"header": h, "baseline": baseline_headers[h]},
                )
            )
        elif h in baseline_headers and h in current_headers and baseline_headers[h] != current_headers[h]:
            alerts.append(
                MonitoringAlertCandidate(
                    category=MonitoringCategory.DNS_HEADER_DRIFT,
                    rule_id=f"sentinel-header-drift-{h}",
                    canonical_rule_id="CWE-16",
                    subject=f"{target.target_uri}:{h}",
                    severity=Severity.MEDIUM,
                    evidence_state=EvidenceState.POTENTIAL_GAP,
                    title=f"Security header modified: {h}",
                    summary=f"Header '{h}' drifted from baseline on {target.target_uri}.",
                    location=FindingLocation(endpoint=target.target_uri),
                    details={"header": h, "baseline": baseline_headers[h], "current": current_headers[h]},
                )
            )

    # Check permissive CORS drift
    acao = current_headers.get("access-control-allow-origin", "").strip()
    acac = current_headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.DNS_HEADER_DRIFT,
                rule_id="sentinel-cors-wildcard-credentials",
                canonical_rule_id="CWE-942",
                subject=f"{target.target_uri}:cors",
                severity=Severity.CRITICAL,
                evidence_state=EvidenceState.FAIL,
                title="Permissive CORS wildcard with credentials drift",
                summary="Access-Control-Allow-Origin: * paired with Allow-Credentials: true.",
                location=FindingLocation(endpoint=target.target_uri),
                finding_fingerprint=_compute_finding_fingerprint(
                    canonical_rule_id="CWE-942", asset_id=target.asset_id, location=target.target_uri
                ),
            )
        )

    # Check DNS drift
    for rtype, base_vals in baseline_dns.items():
        cur_vals = current_dns.get(rtype, [])
        if cur_vals != base_vals:
            alerts.append(
                MonitoringAlertCandidate(
                    category=MonitoringCategory.DNS_HEADER_DRIFT,
                    rule_id=f"sentinel-dns-drift-{rtype.lower()}",
                    canonical_rule_id="CWE-350",
                    subject=f"{target.target_uri}:dns:{rtype}",
                    severity=Severity.HIGH if rtype in {"TXT", "DMARC", "CAA", "CNAME"} else Severity.MEDIUM,
                    evidence_state=EvidenceState.FAIL,
                    title=f"DNS {rtype} record drift detected",
                    summary=f"DNS {rtype} records changed from baseline on {target.target_uri}.",
                    location=FindingLocation(endpoint=target.target_uri),
                    finding_fingerprint=_compute_finding_fingerprint(
                        canonical_rule_id=f"CWE-350:{rtype}", asset_id=target.asset_id, location=target.target_uri
                    ),
                    details={"record_type": rtype, "baseline": base_vals, "current": cur_vals},
                )
            )

    if any(a.evidence_state == EvidenceState.FAIL for a in alerts):
        return EvidenceState.FAIL, alerts
    if alerts:
        return EvidenceState.POTENTIAL_GAP, alerts
    return EvidenceState.PASS, alerts


def _evaluate_dependency_cve_advisory(
    target: EnrolledTarget,
    observation: dict[str, Any],
) -> tuple[EvidenceState, list[MonitoringAlertCandidate]]:
    alerts: list[MonitoringAlertCandidate] = []
    deps = observation.get("dependencies")
    advisories = observation.get("advisories")
    if deps is None or advisories is None:
        return EvidenceState.NOT_VERIFIED, alerts

    dep_index: dict[tuple[str, str], list[str]] = defaultdict(list)
    for d in deps:
        pkg = str(d.get("name", "")).strip().lower()
        eco = str(d.get("ecosystem", "")).strip().lower()
        ver = str(d.get("version", "")).strip()
        if pkg and ver:
            dep_index[(eco, pkg)].append(ver)

    for adv in advisories:
        pkg = str(adv.get("package", "")).strip().lower()
        eco = str(adv.get("ecosystem", "")).strip().lower()
        adv_id = str(adv.get("cve_id") or adv.get("advisory_id") or "CVE-UNKNOWN").strip()
        affected_spec = str(adv.get("affected_versions") or "").strip()
        explicit_affected = adv.get("is_affected")
        sev_raw = str(adv.get("severity") or "HIGH").upper()
        try:
            sev = Severity(sev_raw)
        except ValueError:
            sev = Severity.HIGH

        matched_versions = []
        for ver in dep_index.get((eco, pkg), []):
            if explicit_affected is True or (affected_spec and _version_matches_spec(ver, affected_spec)):
                matched_versions.append(ver)

        if matched_versions:
            loc_file = str(adv.get("manifest_path") or f"sbom://{eco or 'pkg'}/{pkg}")
            fp = adv.get("fingerprint") or _compute_finding_fingerprint(
                canonical_rule_id=adv_id, asset_id=target.asset_id, location=loc_file
            )
            alerts.append(
                MonitoringAlertCandidate(
                    category=MonitoringCategory.DEPENDENCY_CVE_ADVISORY,
                    rule_id=f"sentinel-advisory-{adv_id}",
                    canonical_rule_id=adv_id,
                    subject=f"{eco}:{pkg}:{adv_id}",
                    severity=sev,
                    evidence_state=EvidenceState.FAIL,
                    title=f"New dependency advisory {adv_id} affecting {pkg}",
                    summary=str(adv.get("summary") or f"{pkg} ({', '.join(matched_versions)}) matches {adv_id}."),
                    location=FindingLocation(file_path=loc_file),
                    finding_fingerprint=fp,
                    details={
                        "advisory_id": adv_id,
                        "package": pkg,
                        "ecosystem": eco,
                        "installed_versions": matched_versions,
                        "fixed_version": adv.get("fixed_version"),
                    },
                )
            )

    return (EvidenceState.FAIL if alerts else EvidenceState.PASS), alerts


def _evaluate_repo_branch_drift(
    target: EnrolledTarget,
    observation: dict[str, Any],
) -> tuple[EvidenceState, list[MonitoringAlertCandidate]]:
    alerts: list[MonitoringAlertCandidate] = []
    if not observation:
        return EvidenceState.NOT_VERIFIED, alerts

    branch = str(observation.get("branch") or observation.get("default_branch") or "main")
    expected_sha = observation.get("expected_head_sha")
    current_sha = observation.get("current_head_sha")
    baseline_protected = observation.get("baseline_branch_protected")
    current_protected = observation.get("current_branch_protected")
    baseline_pr_reviews = observation.get("baseline_require_pr_reviews")
    current_pr_reviews = observation.get("current_require_pr_reviews")
    unapproved_commits = list(observation.get("unapproved_direct_pushes") or [])
    unapproved_workflows = list(observation.get("unapproved_workflow_changes") or [])

    if baseline_protected is True and current_protected is False:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.REPO_BRANCH_DRIFT,
                rule_id="sentinel-branch-protection-disabled",
                canonical_rule_id="CWE-284",
                subject=f"{target.target_uri}:{branch}:protection",
                severity=Severity.CRITICAL,
                evidence_state=EvidenceState.FAIL,
                title=f"Branch protection disabled on {branch}",
                summary=f"Protected branch '{branch}' no longer enforces branch protection.",
                location=FindingLocation(file_path=f".github/branches/{branch}"),
                finding_fingerprint=_compute_finding_fingerprint(
                    canonical_rule_id="CWE-284:branch_protection",
                    asset_id=target.asset_id,
                    location=f".github/branches/{branch}",
                ),
            )
        )

    if baseline_pr_reviews is True and current_pr_reviews is False:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.REPO_BRANCH_DRIFT,
                rule_id="sentinel-pr-review-requirement-weakened",
                canonical_rule_id="CWE-284",
                subject=f"{target.target_uri}:{branch}:pr-reviews",
                severity=Severity.HIGH,
                evidence_state=EvidenceState.FAIL,
                title=f"Required PR review policy weakened on {branch}",
                summary=f"Pull request review gate on '{branch}' was disabled.",
                location=FindingLocation(file_path=f".github/branches/{branch}"),
            )
        )

    if expected_sha and current_sha and expected_sha != current_sha and unapproved_commits:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.REPO_BRANCH_DRIFT,
                rule_id="sentinel-unexpected-head-drift",
                canonical_rule_id="CWE-494",
                subject=f"{target.target_uri}:{branch}:head",
                severity=Severity.HIGH,
                evidence_state=EvidenceState.FAIL,
                title=f"Unapproved direct commits pushed to {branch}",
                summary=f"HEAD moved from {expected_sha[:12]} to {current_sha[:12]} via direct push.",
                location=FindingLocation(file_path=f"refs/heads/{branch}"),
                details={"expected_sha": expected_sha, "current_sha": current_sha, "commits": unapproved_commits},
            )
        )

    for wf in unapproved_workflows:
        wf_path = str(wf)
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.REPO_BRANCH_DRIFT,
                rule_id="sentinel-unapproved-workflow-drift",
                canonical_rule_id="CWE-829",
                subject=f"{target.target_uri}:{wf_path}",
                severity=Severity.HIGH,
                evidence_state=EvidenceState.FAIL,
                title=f"Unapproved CI/CD workflow change ({wf_path})",
                summary=f"Workflow file '{wf_path}' changed outside approved pipeline policy.",
                location=FindingLocation(file_path=wf_path),
            )
        )

    return (EvidenceState.FAIL if alerts else EvidenceState.PASS), alerts


def _evaluate_api_uptime_sla(
    target: EnrolledTarget,
    observation: dict[str, Any],
) -> tuple[EvidenceState, list[MonitoringAlertCandidate]]:
    alerts: list[MonitoringAlertCandidate] = []
    if observation.get("probe_error") or observation.get("timeout"):
        err = redact_evidence_text(str(observation.get("probe_error") or "Request timed out"))
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
                rule_id="sentinel-api-unreachable",
                canonical_rule_id="CWE-400",
                subject=target.target_uri,
                severity=Severity.CRITICAL,
                evidence_state=EvidenceState.FAIL,
                title=f"API/service unreachable ({target.target_uri})",
                summary=f"Availability probe failed: {err}",
                location=FindingLocation(endpoint=target.target_uri),
                details={"error": err},
            )
        )
        return EvidenceState.FAIL, alerts

    if not observation:
        return EvidenceState.NOT_VERIFIED, alerts

    status_code = observation.get("status_code")
    expected_codes = set(observation.get("expected_status_codes") or [200])
    uptime_pct = observation.get("uptime_pct")
    min_uptime_pct = float(observation.get("min_uptime_pct", 99.9))
    p95_latency_ms = observation.get("p95_latency_ms")
    max_p95_latency_ms = float(observation.get("max_p95_latency_ms", 500.0))
    error_rate = observation.get("error_rate")
    max_error_rate = float(observation.get("max_error_rate", 0.01))

    if status_code is not None and int(status_code) not in expected_codes:
        sev = Severity.CRITICAL if int(status_code) >= 500 else Severity.HIGH
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
                rule_id="sentinel-api-unexpected-status",
                canonical_rule_id="CWE-755",
                subject=f"{target.target_uri}:status",
                severity=sev,
                evidence_state=EvidenceState.FAIL,
                title=f"Unexpected API status {status_code} ({target.target_uri})",
                summary=f"Expected {sorted(expected_codes)}, observed HTTP {status_code}.",
                location=FindingLocation(endpoint=target.target_uri),
                details={"status_code": int(status_code)},
            )
        )

    if uptime_pct is not None and float(uptime_pct) < min_uptime_pct:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
                rule_id="sentinel-sla-uptime-breach",
                canonical_rule_id="SLA-UPTIME",
                subject=f"{target.target_uri}:uptime",
                severity=Severity.HIGH,
                evidence_state=EvidenceState.FAIL,
                title=f"SLA uptime breach ({float(uptime_pct):.3f}% < {min_uptime_pct:.3f}%)",
                summary=f"Service uptime dropped below SLA target on {target.target_uri}.",
                location=FindingLocation(endpoint=target.target_uri),
                details={"uptime_pct": float(uptime_pct), "min_uptime_pct": min_uptime_pct},
            )
        )

    if p95_latency_ms is not None and float(p95_latency_ms) > max_p95_latency_ms:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
                rule_id="sentinel-sla-latency-breach",
                canonical_rule_id="SLA-LATENCY",
                subject=f"{target.target_uri}:latency",
                severity=Severity.MEDIUM,
                evidence_state=EvidenceState.FAIL,
                title=f"SLA p95 latency breach ({float(p95_latency_ms):.1f}ms > {max_p95_latency_ms:.1f}ms)",
                summary=f"Service p95 latency exceeded SLA threshold on {target.target_uri}.",
                location=FindingLocation(endpoint=target.target_uri),
                details={"p95_latency_ms": float(p95_latency_ms), "max_p95_latency_ms": max_p95_latency_ms},
            )
        )

    if error_rate is not None and float(error_rate) > max_error_rate:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.API_SERVICE_UPTIME_SLA,
                rule_id="sentinel-sla-error-rate-breach",
                canonical_rule_id="SLA-ERROR-RATE",
                subject=f"{target.target_uri}:error_rate",
                severity=Severity.HIGH,
                evidence_state=EvidenceState.FAIL,
                title=f"API error rate SLA breach ({float(error_rate):.4f} > {max_error_rate:.4f})",
                summary=f"5xx/error rate exceeded threshold on {target.target_uri}.",
                location=FindingLocation(endpoint=target.target_uri),
                details={"error_rate": float(error_rate), "max_error_rate": max_error_rate},
            )
        )

    return (EvidenceState.FAIL if alerts else EvidenceState.PASS), alerts


def _evaluate_runtime_exception_log_spike(
    target: EnrolledTarget,
    observation: dict[str, Any],
) -> tuple[EvidenceState, list[MonitoringAlertCandidate]]:
    alerts: list[MonitoringAlertCandidate] = []
    if not observation:
        return EvidenceState.NOT_VERIFIED, alerts

    baseline_count = max(1, int(observation.get("baseline_error_count", 1)))
    current_count = int(observation.get("current_error_count", 0))
    spike_multiplier = float(observation.get("spike_multiplier", 3.0))
    min_spike_count = int(observation.get("min_spike_count", 10))
    fatal_events = [redact_evidence_text(str(e)) for e in (observation.get("fatal_events") or [])]
    sample_traces = [redact_evidence_text(str(t)) for t in (observation.get("sample_traces") or [])]

    if fatal_events:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.RUNTIME_EXCEPTION_LOG_SPIKE,
                rule_id="sentinel-runtime-fatal-crash",
                canonical_rule_id="CWE-755",
                subject=f"{target.target_uri}:fatal",
                severity=Severity.CRITICAL,
                evidence_state=EvidenceState.FAIL,
                title=f"Fatal runtime crash events detected ({len(fatal_events)})",
                summary=f"Fatal events observed: {', '.join(fatal_events[:3])}",
                location=FindingLocation(endpoint=target.target_uri),
                details={"fatal_events": fatal_events, "sample_traces": sample_traces},
            )
        )

    ratio = current_count / float(baseline_count)
    if current_count >= min_spike_count and ratio >= spike_multiplier:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.RUNTIME_EXCEPTION_LOG_SPIKE,
                rule_id="sentinel-runtime-exception-spike",
                canonical_rule_id="CWE-755",
                subject=f"{target.target_uri}:exception-spike",
                severity=Severity.HIGH if ratio >= 5.0 else Severity.MEDIUM,
                evidence_state=EvidenceState.FAIL,
                title=f"Runtime exception spike ({current_count} vs baseline {baseline_count}, {ratio:.1f}x)",
                summary=f"Exception rate spiked {ratio:.1f}x over baseline for {target.target_uri}.",
                location=FindingLocation(endpoint=target.target_uri),
                details={
                    "baseline_error_count": baseline_count,
                    "current_error_count": current_count,
                    "spike_ratio": round(ratio, 2),
                    "sample_traces": sample_traces,
                },
            )
        )

    return (EvidenceState.FAIL if alerts else EvidenceState.PASS), alerts


def _evaluate_compliance_posture_drift(
    target: EnrolledTarget,
    observation: dict[str, Any],
) -> tuple[EvidenceState, list[MonitoringAlertCandidate]]:
    alerts: list[MonitoringAlertCandidate] = []
    baseline_controls = observation.get("baseline_controls")
    current_controls = observation.get("current_controls")
    if baseline_controls is None or current_controls is None:
        return EvidenceState.NOT_VERIFIED, alerts

    for ctrl_id, base_state_raw in sorted(baseline_controls.items()):
        cur_state_raw = current_controls.get(ctrl_id, EvidenceState.NOT_VERIFIED.value)
        base_state = str(base_state_raw)
        cur_state = str(cur_state_raw)

        regressed = (
            base_state == EvidenceState.PASS.value
            and cur_state != EvidenceState.PASS.value
            and cur_state != EvidenceState.NOT_APPLICABLE.value
        ) or (
            base_state == EvidenceState.UPCOMING.value
            and cur_state in {EvidenceState.FAIL.value, EvidenceState.POTENTIAL_GAP.value}
        )
        if regressed:
            sev = Severity.HIGH if cur_state == EvidenceState.FAIL.value else Severity.MEDIUM
            ev_state = (
                EvidenceState.FAIL
                if cur_state in {EvidenceState.FAIL.value, EvidenceState.ERROR.value}
                else EvidenceState.POTENTIAL_GAP
            )
            alerts.append(
                MonitoringAlertCandidate(
                    category=MonitoringCategory.COMPLIANCE_POSTURE_DRIFT,
                    rule_id=f"sentinel-compliance-drift-{ctrl_id}",
                    canonical_rule_id=str(ctrl_id),
                    subject=f"{target.target_id}:{ctrl_id}",
                    severity=sev,
                    evidence_state=ev_state,
                    title=f"Compliance posture drift on control {ctrl_id}",
                    summary=f"Control {ctrl_id} transitioned from '{base_state}' to '{cur_state}'.",
                    location=FindingLocation(file_path=f"compliance://{ctrl_id}"),
                    finding_fingerprint=_compute_finding_fingerprint(
                        canonical_rule_id=str(ctrl_id),
                        asset_id=target.asset_id,
                        location=f"compliance://{ctrl_id}",
                    ),
                    details={"control_id": ctrl_id, "baseline_state": base_state, "current_state": cur_state},
                )
            )

    if any(a.evidence_state == EvidenceState.FAIL for a in alerts):
        return EvidenceState.FAIL, alerts
    if alerts:
        return EvidenceState.POTENTIAL_GAP, alerts
    return EvidenceState.PASS, alerts


def _evaluate_agent_budget_anomaly(
    target: EnrolledTarget,
    observation: dict[str, Any],
) -> tuple[EvidenceState, list[MonitoringAlertCandidate]]:
    alerts: list[MonitoringAlertCandidate] = []
    if not observation:
        return EvidenceState.NOT_VERIFIED, alerts

    agent_id = str(observation.get("agent_id") or target.asset_id)
    tokens_used = int(observation.get("tokens_used", 0))
    baseline_tokens = max(1, int(observation.get("baseline_tokens_avg", 1000)))
    spike_multiplier = float(observation.get("spike_multiplier", 3.0))
    cost_usd = float(observation.get("cost_usd", 0.0))
    budget_limit_usd = float(observation.get("budget_limit_usd", 10.0))
    denied_attempts = int(observation.get("denied_tool_attempts", 0))
    injection_flags = int(observation.get("prompt_injection_flags", 0))

    if budget_limit_usd > 0 and cost_usd > budget_limit_usd:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.AGENT_BUDGET_ANOMALY,
                rule_id="sentinel-agent-budget-exceeded",
                canonical_rule_id="AI-BUDGET-01",
                subject=f"{agent_id}:budget",
                severity=Severity.HIGH,
                evidence_state=EvidenceState.FAIL,
                title=f"Agent {agent_id} exceeded budget limit",
                summary=f"Observed cost {cost_usd:.2f} USD exceeds limit {budget_limit_usd:.2f} USD.",
                location=FindingLocation(endpoint=target.target_uri),
                details={"agent_id": agent_id, "cost_usd": cost_usd, "budget_limit_usd": budget_limit_usd},
            )
        )

    token_ratio = tokens_used / float(baseline_tokens)
    if tokens_used > baseline_tokens and token_ratio >= spike_multiplier:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.AGENT_BUDGET_ANOMALY,
                rule_id="sentinel-agent-token-spike",
                canonical_rule_id="AI-BUDGET-02",
                subject=f"{agent_id}:tokens",
                severity=Severity.MEDIUM,
                evidence_state=EvidenceState.POTENTIAL_GAP,
                title=f"Agent {agent_id} token usage spike ({token_ratio:.1f}x baseline)",
                summary=f"Token consumption ({tokens_used}) is {token_ratio:.1f}x baseline ({baseline_tokens}).",
                location=FindingLocation(endpoint=target.target_uri),
                details={"agent_id": agent_id, "tokens_used": tokens_used, "baseline_tokens_avg": baseline_tokens},
            )
        )

    if denied_attempts > 0 or injection_flags > 0:
        alerts.append(
            MonitoringAlertCandidate(
                category=MonitoringCategory.AGENT_BUDGET_ANOMALY,
                rule_id="sentinel-agent-policy-abuse",
                canonical_rule_id="LLM01:2025",
                subject=f"{agent_id}:abuse",
                severity=Severity.CRITICAL if injection_flags > 0 else Severity.HIGH,
                evidence_state=EvidenceState.FAIL,
                title=f"Agent {agent_id} unauthorized tool/injection anomaly",
                summary=(
                    f"Detected {denied_attempts} denied tool attempt(s) and "
                    f"{injection_flags} prompt-injection flag(s)."
                ),
                location=FindingLocation(endpoint=target.target_uri),
                details={
                    "agent_id": agent_id,
                    "denied_tool_attempts": denied_attempts,
                    "prompt_injection_flags": injection_flags,
                },
            )
        )

    if any(a.evidence_state == EvidenceState.FAIL for a in alerts):
        return EvidenceState.FAIL, alerts
    if alerts:
        return EvidenceState.POTENTIAL_GAP, alerts
    return EvidenceState.PASS, alerts


def evaluate_monitoring_category(
    target: EnrolledTarget,
    category: MonitoringCategory,
    observation: dict[str, Any] | None,
    *,
    now: datetime | None = None,
) -> tuple[EvidenceState, list[MonitoringAlertCandidate]]:
    """Evaluate one of the eight §23 monitoring categories safely on redacted input."""
    if observation is None:
        return EvidenceState.NOT_VERIFIED, []
    safe_obs = redact_payload(observation)
    current = _ensure_utc(now or utc_now())

    if category == MonitoringCategory.TLS_CERT_EXPIRY:
        return _evaluate_tls_cert_expiry(target, safe_obs, current)
    if category == MonitoringCategory.DNS_HEADER_DRIFT:
        return _evaluate_dns_header_drift(target, safe_obs)
    if category == MonitoringCategory.DEPENDENCY_CVE_ADVISORY:
        return _evaluate_dependency_cve_advisory(target, safe_obs)
    if category == MonitoringCategory.REPO_BRANCH_DRIFT:
        return _evaluate_repo_branch_drift(target, safe_obs)
    if category == MonitoringCategory.API_SERVICE_UPTIME_SLA:
        return _evaluate_api_uptime_sla(target, safe_obs)
    if category == MonitoringCategory.RUNTIME_EXCEPTION_LOG_SPIKE:
        return _evaluate_runtime_exception_log_spike(target, safe_obs)
    if category == MonitoringCategory.COMPLIANCE_POSTURE_DRIFT:
        return _evaluate_compliance_posture_drift(target, safe_obs)
    if category == MonitoringCategory.AGENT_BUDGET_ANOMALY:
        return _evaluate_agent_budget_anomaly(target, safe_obs)
    raise ValueError(f"Unsupported monitoring category: {category!r}")


class MonitoringSchedule(BaseModel):
    """Recurring monitoring schedule attached to an explicitly enrolled target."""

    model_config = ConfigDict(extra="forbid")

    schedule_id: str = Field(default_factory=lambda: f"sched-{uuid4().hex[:16]}")
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    target_id: str = Field(..., min_length=1)
    category: MonitoringCategory
    interval_seconds: int = Field(default=300, ge=60, le=86400)
    enabled: bool = True
    next_run_at: datetime = Field(default_factory=utc_now)
    last_run_at: datetime | None = None
    last_status: str | None = None


class MonitoringScheduler:
    """Scheduler enforcing explicit enrollment and RBAC before registering or running jobs."""

    def __init__(self, enrollment_store: MonitoringEnrollmentStore) -> None:
        self._enrollment_store = enrollment_store
        self._lock = threading.Lock()
        self._schedules: dict[str, MonitoringSchedule] = {}

    def register_schedule(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str,
        target_id: str,
        category: MonitoringCategory,
        interval_seconds: int = 300,
        start_at: datetime | None = None,
    ) -> MonitoringSchedule:
        _authorize_monitoring(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            permission=Permission.PROJECT_ADMIN,
            resource_type="monitoring_schedule",
            resource_id=target_id,
            not_found_on_deny=True,
        )
        target = self._enrollment_store.get_target(
            db,
            principal=principal,
            organization_id=organization_id,
            project_id=project_id,
            target_id=target_id,
        )
        if category not in target.allowed_categories:
            raise TargetNotEnrolledError(
                f"Cannot schedule '{category.value}': not authorized in target '{target_id}' enrollment."
            )
        sched = MonitoringSchedule(
            organization_id=organization_id,
            project_id=project_id,
            target_id=target_id,
            category=category,
            interval_seconds=interval_seconds,
            next_run_at=_ensure_utc(start_at or utc_now()),
        )
        with self._lock:
            self._schedules[sched.schedule_id] = sched
        return sched

    def due_schedules(
        self,
        *,
        organization_id: str,
        project_id: str | None = None,
        now: datetime | None = None,
    ) -> list[MonitoringSchedule]:
        current = _ensure_utc(now or utc_now())
        with self._lock:
            return [
                s
                for s in self._schedules.values()
                if s.enabled
                and s.organization_id == organization_id
                and (project_id is None or s.project_id == project_id)
                and _ensure_utc(s.next_run_at) <= current
            ]

    def mark_executed(
        self,
        schedule_id: str,
        *,
        status: str,
        now: datetime | None = None,
    ) -> MonitoringSchedule | None:
        current = _ensure_utc(now or utc_now())
        with self._lock:
            sched = self._schedules.get(schedule_id)
            if sched is None:
                return None
            updated = sched.model_copy(
                update={
                    "last_run_at": current,
                    "next_run_at": current + timedelta(seconds=sched.interval_seconds),
                    "last_status": status,
                }
            )
            self._schedules[schedule_id] = updated
            return updated


class SentinelMonitor:
    """Orchestrates continuous monitoring checks, quotas, alerts, telemetry, and reappearance reopening."""

    def __init__(
        self,
        *,
        enrollment_store: MonitoringEnrollmentStore | None = None,
        quota_manager: MonitoringQuotaManager | None = None,
        alert_router: AlertRouter | None = None,
        metrics: MonitoringMetricsRegistry | None = None,
        exporter: StructuredAlertExporter | None = None,
        scheduler: MonitoringScheduler | None = None,
    ) -> None:
        self.metrics = metrics or MonitoringMetricsRegistry()
        self.exporter = exporter or StructuredAlertExporter()
        self.enrollment_store = enrollment_store or MonitoringEnrollmentStore()
        self.quota_manager = quota_manager or MonitoringQuotaManager(metrics=self.metrics)
        self.alert_router = alert_router or AlertRouter(
            exporter=self.exporter,
            metrics=self.metrics,
            quota_manager=self.quota_manager,
        )
        self.scheduler = scheduler or MonitoringScheduler(self.enrollment_store)
        self._lock = threading.Lock()
        self._findings_registry: dict[str, CanonicalFinding] = {}

    def register_finding(self, finding: CanonicalFinding) -> None:
        """Register an in-memory CanonicalFinding for Sentinel reappearance tracking."""
        with self._lock:
            self._findings_registry[finding.finding_id] = finding

    def get_finding(self, finding_id: str) -> CanonicalFinding | None:
        with self._lock:
            return self._findings_registry.get(finding_id)

    def _find_reappeared_candidates(
        self,
        db: Session | None,
        *,
        organization_id: str,
        project_id: str,
        target: EnrolledTarget,
        candidate: MonitoringAlertCandidate,
        extra_findings: Sequence[CanonicalFinding] | None = None,
    ) -> list[CanonicalFinding]:
        matches: list[CanonicalFinding] = []
        seen_ids: set[str] = set()

        pool: list[CanonicalFinding] = []
        with self._lock:
            pool.extend(self._findings_registry.values())
        if extra_findings:
            pool.extend(extra_findings)

        for f in pool:
            if (
                f.organization_id == organization_id
                and f.project_id == project_id
                and f.validation_state == FindingLifecycleState.VERIFIED_FIXED
                and f.finding_id not in seen_ids
            ):
                if self._matches_finding(f, target=target, candidate=candidate):
                    matches.append(f)
                    seen_ids.add(f.finding_id)

        if db is not None:
            rows = (
                db.query(CanonicalFindingModel)
                .filter(
                    CanonicalFindingModel.organization_id == organization_id,
                    CanonicalFindingModel.project_id == project_id,
                    CanonicalFindingModel.validation_state == FindingLifecycleState.VERIFIED_FIXED.value,
                )
                .all()
            )
            for row in rows:
                if row.id in seen_ids:
                    continue
                cf = self._orm_to_canonical(row)
                if self._matches_finding(cf, target=target, candidate=candidate):
                    matches.append(cf)
                    seen_ids.add(cf.finding_id)

        return matches

    @staticmethod
    def _matches_finding(
        finding: CanonicalFinding,
        *,
        target: EnrolledTarget,
        candidate: MonitoringAlertCandidate,
    ) -> bool:
        if candidate.finding_fingerprint and finding.fingerprint == candidate.finding_fingerprint:
            return True
        if (
            finding.asset_id == target.asset_id
            and finding.canonical_rule_id == candidate.canonical_rule_id
        ):
            return True
        return False

    @staticmethod
    def _orm_to_canonical(row: CanonicalFindingModel) -> CanonicalFinding:
        return CanonicalFinding(
            finding_id=row.id,
            organization_id=row.organization_id,
            project_id=row.project_id,
            scan_id=row.scan_id,
            asset_id=row.asset_id,
            category=row.category,
            title=row.title,
            description=row.description,
            severity=Severity(row.severity),
            confidence=Confidence(row.confidence),
            evidence_state=EvidenceState(row.evidence_state),
            validation_state=FindingLifecycleState(row.validation_state),
            engine_id=row.engine_id,
            engine_version=row.engine_version,
            rule_id=row.rule_id,
            canonical_rule_id=row.canonical_rule_id,
            location=FindingLocation(**(row.location_json or {"endpoint": row.asset_id})),
            evidence_references=[EvidenceReference(**r) for r in (row.evidence_references_json or [])],
            related_findings=list(row.related_findings_json or []),
            compliance_controls=list(row.compliance_controls_json or []),
            verification_status=VerificationStatusRecord(**(row.verification_status_json or {})),
            remediation_status=RemediationStatusRecord(**(row.remediation_status_json or {})),
            provenance=FindingProvenance(**row.provenance_json),
            authorization=AuthorizationMetadata(**row.authorization_json),
            retention=RetentionMetadata(**(row.retention_json or {})),
            fingerprint=row.fingerprint,
            raw_artifact_digest=row.raw_artifact_digest,
        )

    @staticmethod
    def _persist_reopened_finding(
        db: Session | None,
        updated: CanonicalFinding,
        event: FindingTransitionEvent,
    ) -> None:
        if db is None:
            return
        row = (
            db.query(CanonicalFindingModel)
            .filter(
                CanonicalFindingModel.id == updated.finding_id,
                CanonicalFindingModel.organization_id == updated.organization_id,
                CanonicalFindingModel.project_id == updated.project_id,
            )
            .first()
        )
        if row is not None:
            row.evidence_state = updated.evidence_state.value
            row.validation_state = updated.validation_state.value
            row.evidence_references_json = [
                r.model_dump(mode="json") for r in updated.evidence_references
            ]
            row.verification_status_json = updated.verification_status.model_dump(mode="json")
            row.remediation_status_json = updated.remediation_status.model_dump(mode="json")
            row.updated_at = updated.updated_at.replace(tzinfo=None)
            db.add(
                FindingHistoryModel(
                    id=event.event_id,
                    finding_id=event.finding_id,
                    organization_id=event.organization_id,
                    project_id=event.project_id,
                    from_state=event.from_state.value,
                    to_state=event.to_state.value,
                    actor_id=event.actor_id,
                    reason=event.reason,
                    evidence_references_json=[
                        r.model_dump(mode="json") for r in event.evidence_references
                    ],
                )
            )
            db.flush()

    def run_check(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str,
        target_id: str,
        category: MonitoringCategory,
        observation: dict[str, Any] | None = None,
        observation_provider: Callable[[EnrolledTarget, str], dict[str, Any] | None] | None = None,
        known_findings: Sequence[CanonicalFinding] | None = None,
        now: datetime | None = None,
        now_ts: float | None = None,
        delegated_permissions: frozenset[Permission] | None = None,
        delegator_user_id: str | None = None,
    ) -> MonitoringCheckResult:
        """Execute a single monitoring check after enforcing enrollment, consent, credentials, RBAC, and quotas."""
        job_id = f"mon-{uuid4().hex[:12]}"
        started = time.perf_counter()
        current = _ensure_utc(now or utc_now())

        # 1. Strict enrollment + RBAC + consent + scoped credential gate BEFORE touching target or provider
        try:
            target, _job_cred = self.enrollment_store.authorize_monitoring_execution(
                db,
                principal=principal,
                organization_id=organization_id,
                project_id=project_id,
                target_id=target_id,
                category=category,
                job_id=job_id,
                now=current,
                delegated_permissions=delegated_permissions,
                delegator_user_id=delegator_user_id,
            )
        except TargetNotEnrolledError as exc:
            self.metrics.record_unenrolled_refusal(
                organization_id=organization_id, reason="unenrolled_or_unconsented"
            )
            raise exc

        # 2. Enforce per-tenant cost & concurrency/rate quotas
        cost_units = self.quota_manager.acquire_check(
            organization_id,
            job_id,
            category,
            now_ts=now_ts,
        )

        try:
            raw_obs = (
                observation_provider(target, _job_cred.token)
                if observation_provider is not None
                else observation
            )
            provenance = _make_provenance(
                category=category,
                target=target,
                payload=raw_obs if raw_obs is not None else {"status": "no_observation"},
            )
            ev_state, candidates = evaluate_monitoring_category(
                target, category, raw_obs, now=current
            )

            routed_results: list[RoutedAlertResult] = []
            observations: list[CanonicalObservation] = []
            reopened_findings: list[CanonicalFinding] = []
            transition_events: list[FindingTransitionEvent] = []
            verification_records: list[VerificationRecord] = []

            for cand in candidates:
                # Build redacted CanonicalObservation
                obs = CanonicalObservation(
                    organization_id=target.organization_id,
                    project_id=target.project_id,
                    scan_id=job_id,
                    asset_id=target.asset_id,
                    engine_id=f"sentinel.{category.value}",
                    engine_version="3.0.0",
                    rule_id=cand.rule_id,
                    category=category.value,
                    title=cand.title,
                    description=cand.summary,
                    severity=cand.severity,
                    confidence=cand.confidence,
                    evidence_state=cand.evidence_state,
                    location=cand.location,
                    redacted_snippet=cand.summary,
                    provenance=provenance,
                    raw_metadata=cand.details,
                )
                observations.append(obs)

                reopened_id: str | None = None
                if cand.evidence_state == EvidenceState.FAIL:
                    matched = self._find_reappeared_candidates(
                        db,
                        organization_id=target.organization_id,
                        project_id=target.project_id,
                        target=target,
                        candidate=cand,
                        extra_findings=known_findings,
                    )
                    for prev_finding in matched:
                        ev_payload = json.dumps(
                            {
                                "job_id": job_id,
                                "rule_id": cand.rule_id,
                                "summary": cand.summary,
                                "details": cand.details,
                            },
                            sort_keys=True,
                            separators=(",", ":"),
                            default=str,
                        )
                        ev_digest = sha256_hex(ev_payload)
                        ev_ref = EvidenceReference(
                            evidence_id=f"mon-ev-{uuid4().hex[:12]}",
                            storage_uri=f"sentinel://monitoring/{target.organization_id}/{target.project_id}/{job_id}",
                            artifact_digest_sha256=ev_digest,
                            tier=EvidenceTier.E5_RUNTIME_TEST,
                            redacted_excerpt=cand.summary,
                        )
                        reopened, t_event = FindingLifecycleMachine.reopen_reappearance(
                            prev_finding,
                            actor_id=f"sentinel:{target.target_id}",
                            new_evidence_references=[ev_ref],
                            target_state=FindingLifecycleState.STILL_VULNERABLE,
                            reason=f"Sentinel {category.value} detected reappearance: {cand.summary}",
                        )
                        ver_rec = VerificationRecord(
                            finding_id=reopened.finding_id,
                            organization_id=reopened.organization_id,
                            project_id=reopened.project_id,
                            scan_id=job_id,
                            repo_revision=provenance.repo_revision,
                            outcome=EvidenceState.FAIL,
                            lifecycle_result=FindingLifecycleState.STILL_VULNERABLE,
                            verifier_id=f"sentinel:{target.target_id}",
                            is_ai_assertion=False,
                            evidence_references=[ev_ref],
                            notes=cand.summary,
                        )
                        self._persist_reopened_finding(db, reopened, t_event)
                        with self._lock:
                            self._findings_registry[reopened.finding_id] = reopened
                        reopened_findings.append(reopened)
                        transition_events.append(t_event)
                        verification_records.append(ver_rec)
                        reopened_id = reopened.finding_id
                        self.metrics.record_reappearance(
                            organization_id=target.organization_id,
                            category=category.value,
                        )

                routed = self.alert_router.route_alert(
                    target=target,
                    candidate=cand,
                    provenance=provenance,
                    reopened_finding_id=reopened_id,
                    now=current,
                )
                routed_results.append(routed)

            duration = max(0.0, time.perf_counter() - started)
            self.metrics.record_check(
                organization_id=organization_id,
                category=category.value,
                outcome=ev_state.value,
                duration_seconds=duration,
                cost_units=cost_units,
                active_targets=self.enrollment_store.active_target_count(organization_id),
            )
            self.metrics.record_span(
                name=f"sentinel.check.{category.value}",
                organization_id=organization_id,
                attributes={
                    "monitoring.target_id": target_id,
                    "monitoring.category": category.value,
                    "monitoring.evidence_state": ev_state.value,
                    "monitoring.alerts_count": len(routed_results),
                    "monitoring.reopened_count": len(reopened_findings),
                },
                status="ERROR" if ev_state == EvidenceState.ERROR else "OK",
                duration_seconds=duration,
            )

            return MonitoringCheckResult(
                job_id=job_id,
                organization_id=organization_id,
                project_id=project_id,
                target_id=target_id,
                category=category,
                evidence_state=ev_state,
                cost_units=cost_units,
                duration_seconds=duration,
                provenance=provenance,
                routed_alerts=routed_results,
                observations=observations,
                reopened_findings=reopened_findings,
                transition_events=transition_events,
                verification_records=verification_records,
            )
        finally:
            self.quota_manager.release_check(organization_id, job_id)
            self.enrollment_store.revoke_job_credential(job_id)

    def run_due_schedules(
        self,
        db: Session | None,
        *,
        principal: AuthenticatedPrincipal | None,
        organization_id: str,
        project_id: str | None = None,
        observations_by_target_category: dict[tuple[str, MonitoringCategory], dict[str, Any]] | None = None,
        now: datetime | None = None,
        now_ts: float | None = None,
    ) -> list[MonitoringCheckResult]:
        """Run all due scheduled monitoring checks for an organization."""
        current = _ensure_utc(now or utc_now())
        due = self.scheduler.due_schedules(
            organization_id=organization_id,
            project_id=project_id,
            now=current,
        )
        results: list[MonitoringCheckResult] = []
        obs_map = observations_by_target_category or {}
        for sched in due:
            obs = obs_map.get((sched.target_id, sched.category))
            res = self.run_check(
                db,
                principal=principal,
                organization_id=sched.organization_id,
                project_id=sched.project_id,
                target_id=sched.target_id,
                category=sched.category,
                observation=obs,
                now=current,
                now_ts=now_ts,
            )
            self.scheduler.mark_executed(
                sched.schedule_id,
                status=res.evidence_state.value,
                now=current,
            )
            results.append(res)
        return results
