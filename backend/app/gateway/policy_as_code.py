"""Declarative YAML/JSON policy-as-code engine for release gates (WO-15)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.domain_enums import Severity
from app.evidence.schemas import (
    EvidenceState,
    redact_evidence_text,
    redact_payload,
    sha256_hex,
    utc_now,
)

_PLACEHOLDER_REASONS = frozenset(
    {"", "n/a", "na", "none", "tbd", "unknown", "placeholder", "-"}
)


class PolicyValidationError(ValueError):
    """Raised when a declarative policy file or payload fails schema validation."""


class PolicyRuleType(StrEnum):
    """Supported declarative release-gate rule types."""

    MAX_FINDINGS_BY_SEVERITY = "max_findings_by_severity"
    REQUIRE_ENGINE = "require_engine"
    REQUIRE_BUILD_PASS = "require_build_pass"
    REQUIRE_TESTS_PASS = "require_tests_pass"
    BLOCK_DPDP_FAILURES = "block_dpdp_failures"
    REQUIRE_SCOPE_VERIFIED = "require_scope_verified"
    REQUIRE_PROVENANCE = "require_provenance"
    BLOCK_CATEGORY = "block_category"


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class PolicyRule(BaseModel):
    """Single declarative rule inside a ReleasePolicyPack."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    description: str = ""
    rule_type: PolicyRuleType
    mandatory: bool = True
    severities: list[Severity] = Field(default_factory=list)
    max_allowed: int = Field(default=0, ge=0)
    required_engines: list[str] = Field(default_factory=list)
    required_scopes: list[str] = Field(default_factory=list)
    blocked_categories: list[str] = Field(default_factory=list)
    blocked_states: list[EvidenceState] = Field(
        default_factory=lambda: [EvidenceState.FAIL]
    )
    allow_waiver: bool = True

    @field_validator("name", "description", mode="before")
    @classmethod
    def _redact_text(cls, value: Any) -> str:
        return redact_evidence_text(str(value) if value is not None else "")


class PolicyWaiver(BaseModel):
    """Time-bounded, human-approved, anti-self-waiver exception record."""

    model_config = ConfigDict(extra="forbid")

    waiver_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    rule_id: str | None = None
    finding_id: str | None = None
    canonical_rule_id: str | None = None
    fingerprint: str | None = None
    requested_by: str = Field(..., min_length=1)
    requested_by_type: Literal["human_user", "agent_principal", "service_principal"] = (
        "human_user"
    )
    approved_by: str | None = None
    approved_by_type: Literal["human_user", "agent_principal", "service_principal"] = (
        "human_user"
    )
    human_approved: bool = False
    reason: str = Field(..., min_length=1)
    approved_at: datetime | None = None
    expires_at: datetime

    @field_validator("reason", mode="before")
    @classmethod
    def _redact_reason(cls, value: Any) -> str:
        return redact_evidence_text(str(value) if value is not None else "").strip()

    @model_validator(mode="after")
    def _validate_target_and_timestamps(self) -> "PolicyWaiver":
        if not any(
            (self.rule_id, self.finding_id, self.canonical_rule_id, self.fingerprint)
        ):
            raise ValueError(
                "PolicyWaiver must target at least one of rule_id, finding_id, "
                "canonical_rule_id, or fingerprint."
            )
        self.expires_at = _ensure_utc(self.expires_at)
        if self.approved_at is not None:
            self.approved_at = _ensure_utc(self.approved_at)
        return self


class WaiverValidationResult(BaseModel):
    """Structured outcome of validating a single PolicyWaiver."""

    model_config = ConfigDict(extra="forbid")

    waiver_id: str
    accepted: bool
    rejection_code: str | None = None
    rejection_reason: str | None = None
    matched_target: str = ""


def validate_waiver(
    waiver: PolicyWaiver,
    *,
    organization_id: str,
    project_id: str,
    as_of_time: datetime | None = None,
    rule_allows_waiver: bool = True,
    related_actor_ids: tuple[str | None, ...] = (),
) -> WaiverValidationResult:
    """Validate a waiver against tenant scope, expiry, human approval, and anti-self-waiver."""
    now = _ensure_utc(as_of_time or utc_now())
    target_desc = (
        waiver.finding_id
        or waiver.fingerprint
        or waiver.canonical_rule_id
        or waiver.rule_id
        or "unknown"
    )

    if waiver.organization_id != organization_id or waiver.project_id != project_id:
        return WaiverValidationResult(
            waiver_id=waiver.waiver_id,
            accepted=False,
            rejection_code="CROSS_TENANT_WAIVER",
            rejection_reason="Waiver organization_id/project_id does not match target scope.",
            matched_target=target_desc,
        )

    cleaned_reason = waiver.reason.strip()
    if len(cleaned_reason) < 5 or cleaned_reason.lower() in _PLACEHOLDER_REASONS:
        return WaiverValidationResult(
            waiver_id=waiver.waiver_id,
            accepted=False,
            rejection_code="INVALID_WAIVER_REASON",
            rejection_reason="Waiver requires a non-placeholder justification of at least 5 characters.",
            matched_target=target_desc,
        )

    if not waiver.human_approved or not waiver.approved_by or not waiver.approved_by.strip():
        return WaiverValidationResult(
            waiver_id=waiver.waiver_id,
            accepted=False,
            rejection_code="HUMAN_APPROVAL_REQUIRED",
            rejection_reason="Waiver requires explicit human approval (human_approved=True and approved_by).",
            matched_target=target_desc,
        )

    if waiver.approved_by_type != "human_user":
        return WaiverValidationResult(
            waiver_id=waiver.waiver_id,
            accepted=False,
            rejection_code="NON_HUMAN_APPROVER_FORBIDDEN",
            rejection_reason="AI agents and service principals cannot approve release waivers.",
            matched_target=target_desc,
        )

    approver_norm = waiver.approved_by.strip().lower()
    requester_norm = waiver.requested_by.strip().lower()
    if approver_norm == requester_norm:
        return WaiverValidationResult(
            waiver_id=waiver.waiver_id,
            accepted=False,
            rejection_code="SELF_WAIVER_PROHIBITED",
            rejection_reason="Anti-self-waiver: approver cannot be the same actor who requested the waiver.",
            matched_target=target_desc,
        )

    for related in related_actor_ids:
        if related and related.strip().lower() == approver_norm:
            return WaiverValidationResult(
                waiver_id=waiver.waiver_id,
                accepted=False,
                rejection_code="SELF_WAIVER_PROHIBITED",
                rejection_reason="Anti-self-waiver: approver cannot self-waive their own proposed finding/remediation.",
                matched_target=target_desc,
            )

    if waiver.expires_at <= now:
        return WaiverValidationResult(
            waiver_id=waiver.waiver_id,
            accepted=False,
            rejection_code="WAIVER_EXPIRED",
            rejection_reason=f"Waiver expired at {waiver.expires_at.isoformat()} (evaluated at {now.isoformat()}).",
            matched_target=target_desc,
        )

    if not rule_allows_waiver:
        return WaiverValidationResult(
            waiver_id=waiver.waiver_id,
            accepted=False,
            rejection_code="WAIVER_NOT_PERMITTED",
            rejection_reason="Target mandatory gate policy prohibits waivers.",
            matched_target=target_desc,
        )

    return WaiverValidationResult(
        waiver_id=waiver.waiver_id,
        accepted=True,
        matched_target=target_desc,
    )


class ReleasePolicyPack(BaseModel):
    """Declarative policy-as-code specification for SecureScan release gates."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str = Field(default="securescan-default-release-policy", min_length=1)
    version: str = Field(default="1.0.0", min_length=1)
    description: str = "Default SecureScan 3.0 release-gate policy."
    severity_thresholds: dict[str, int] = Field(
        default_factory=lambda: {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 10,
            "LOW": 100,
            "INFO": 1000,
        }
    )
    mandatory_severities: list[Severity] = Field(
        default_factory=lambda: [Severity.CRITICAL, Severity.HIGH]
    )
    mandatory_engines: list[str] = Field(
        default_factory=lambda: ["E03", "E05", "E06", "E10", "E11"]
    )
    mandatory_scopes: list[str] = Field(default_factory=lambda: ["SECURITY"])
    require_build_pass: bool = True
    require_tests_pass: bool = True
    block_on_dpdp_fail: bool = True
    require_dpdp_verified_when_in_scope: bool = False
    treat_required_engine_error_as: Literal["insufficient", "blocked"] = "insufficient"
    allow_waivers_for_critical: bool = True
    allow_waivers_for_build_or_tests: bool = False
    rules: list[PolicyRule] = Field(default_factory=list)
    waivers: list[PolicyWaiver] = Field(default_factory=list)

    @field_validator("description", mode="before")
    @classmethod
    def _redact_description(cls, value: Any) -> str:
        return redact_evidence_text(str(value) if value is not None else "")

    @field_validator("severity_thresholds")
    @classmethod
    def _validate_thresholds(cls, value: dict[str, int]) -> dict[str, int]:
        normalized: dict[str, int] = {}
        valid_keys = {s.value for s in Severity}
        for key, limit in value.items():
            upper = str(key).strip().upper()
            if upper not in valid_keys:
                raise ValueError(f"Unknown severity threshold key: {key!r}")
            if int(limit) < 0:
                raise ValueError(f"Severity threshold for {upper} must be >= 0.")
            normalized[upper] = int(limit)
        return normalized

    @field_validator("mandatory_scopes")
    @classmethod
    def _normalize_scopes(cls, value: list[str]) -> list[str]:
        return [str(s).strip().upper() for s in value if str(s).strip()]

    def digest_sha256(self) -> str:
        """Compute deterministic SHA-256 digest of the canonicalized policy pack."""
        canonical = json.dumps(
            redact_payload(self.model_dump(mode="json")),
            sort_keys=True,
            separators=(",", ":"),
        )
        return sha256_hex(canonical)


def default_release_policy() -> ReleasePolicyPack:
    """Return the default strict SecureScan 3.0 release-gate policy pack."""
    return ReleasePolicyPack()


def load_policy_from_json(raw_json: str) -> ReleasePolicyPack:
    """Parse and validate a declarative JSON release-gate policy pack."""
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise PolicyValidationError(f"Invalid JSON policy payload: {exc}") from exc
    if not isinstance(parsed, dict):
        raise PolicyValidationError("Policy JSON root must be an object.")
    try:
        return ReleasePolicyPack.model_validate(redact_payload(parsed))
    except Exception as exc:
        raise PolicyValidationError(f"Invalid policy schema: {exc}") from exc


def load_policy_from_yaml(raw_yaml: str) -> ReleasePolicyPack:
    """Parse and validate a declarative YAML release-gate policy pack."""
    try:
        parsed = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise PolicyValidationError(f"Invalid YAML policy payload: {exc}") from exc
    if not isinstance(parsed, dict):
        raise PolicyValidationError("Policy YAML root must be a mapping.")
    try:
        return ReleasePolicyPack.model_validate(redact_payload(parsed))
    except Exception as exc:
        raise PolicyValidationError(f"Invalid policy schema: {exc}") from exc


def load_policy_file(path: Path | str) -> ReleasePolicyPack:
    """Load a YAML or JSON declarative policy pack from disk."""
    target = Path(path)
    if not target.is_file():
        raise PolicyValidationError(f"Policy file does not exist: {target}")
    raw = target.read_text(encoding="utf-8")
    suffix = target.suffix.lower()
    if suffix == ".json":
        return load_policy_from_json(raw)
    if suffix in {".yaml", ".yml"}:
        return load_policy_from_yaml(raw)
    try:
        return load_policy_from_json(raw)
    except PolicyValidationError:
        return load_policy_from_yaml(raw)
