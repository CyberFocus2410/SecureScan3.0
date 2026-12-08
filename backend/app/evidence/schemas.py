"""Canonical Pydantic v2 schemas, 7 evidence states, and enforced lifecycle state machine (WO-04)."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from enum import Enum, StrEnum
from types import MappingProxyType
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.core.security import redact_text

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Extended secret patterns beyond app.core.security.redact_text so tokens such as
# JWTs, Bearer headers, URL credentials, Stripe/npm/PyPI/Google keys are scrubbed
# at the evidence ingest boundary before storage, DB, or logging.
_EXTENDED_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "private-key",
    ),
    (
        re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)"),
        "bearer-token",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "jwt",
    ),
    (
        re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,255}\b"),
        "stripe-key",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "gcp-api-key",
    ),
    (
        re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
        "npm-token",
    ),
    (
        re.compile(r"\bpypi-[A-Za-z0-9\-_]{32,}\b"),
        "pypi-token",
    ),
    (
        re.compile(r"\bAKIA[0-9A-Z]{16,30}\b"),
        "aws-access-key",
    ),
    (
        re.compile(r"(?i)([a-z][a-z0-9+\-.]*://[^:\s/@]+:)([^@\s/]+)(@)"),
        "url-credential",
    ),
)

_EXTENDED_KV_SECRET_RE = re.compile(
    r"""(?xi)
    (?P<prefix>(?:password|passwd|pwd|secret|secret_key|api_key|apikey|access_token|
    refresh_token|auth_token|token|private_key|client_secret|aws_secret_access_key|
    aws_access_key_id|db_password|database_url|webhook_secret|signing_key|bearer)\s*[:=]\s*["']?)
    (?P<secret>(?!\[REDACTED:)[^\s"',;}{]{6,})
    (?P<suffix>["']?)
    """
)


def redact_evidence_text(text: str | None) -> str:
    """Scrub raw credentials from text using standard [REDACTED:<type>] markers."""
    if not text:
        return ""
    sanitized = str(text)
    for pattern, secret_type in _EXTENDED_SECRET_PATTERNS:
        if secret_type == "bearer-token":
            sanitized = pattern.sub(r"\1[REDACTED:bearer-token]", sanitized)
        elif secret_type == "url-credential":
            sanitized = pattern.sub(r"\1[REDACTED:url-credential]\3", sanitized)
        else:
            sanitized = pattern.sub(f"[REDACTED:{secret_type}]", sanitized)
    sanitized = _EXTENDED_KV_SECRET_RE.sub(
        lambda m: f"{m.group('prefix')}[REDACTED:secret]{m.group('suffix')}",
        sanitized,
    )
    sanitized = redact_text(sanitized)
    return sanitized


def redact_payload(value: Any) -> Any:
    """Recursively redact raw secrets across strings, dicts, lists, and UTF-8 bytes."""
    if value is None:
        return None
    if isinstance(value, Enum):
        return value
    if isinstance(value, str):
        return redact_evidence_text(value)
    if isinstance(value, bytes):
        try:
            decoded = value.decode("utf-8")
        except UnicodeDecodeError:
            return value
        return redact_evidence_text(decoded).encode("utf-8")
    if isinstance(value, dict):
        return {
            (redact_evidence_text(k) if isinstance(k, str) else k): redact_payload(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_payload(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_payload(item) for item in value)
    return value


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def sha256_hex(data: bytes | str) -> str:
    """Return lowercase 64-char SHA-256 hex digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


class EvidenceState(StrEnum):
    """Exact seven evidence states required by Master Plan §16 and AGENTS.md."""

    PASS = "Pass"
    FAIL = "Fail"
    POTENTIAL_GAP = "Potential Gap"
    NOT_VERIFIED = "Not Verified"
    NOT_APPLICABLE = "Not Applicable"
    ERROR = "Error"
    UPCOMING = "Upcoming"


class FindingLifecycleState(StrEnum):
    """Enforced finding validation & remediation lifecycle states."""

    DISCOVERED = "Discovered"
    INVESTIGATING = "Investigating"
    CORROBORATED = "Corroborated"
    VALIDATED = "Validated"
    PATCH_PROPOSED = "Patch proposed"
    RETESTING = "Retesting"
    VERIFIED_FIXED = "Verified fixed"
    STILL_VULNERABLE = "Still vulnerable"
    INCONCLUSIVE = "Inconclusive"


ALLOWED_LIFECYCLE_TRANSITIONS: MappingProxyType[
    FindingLifecycleState, frozenset[FindingLifecycleState]
] = MappingProxyType(
    {
        FindingLifecycleState.DISCOVERED: frozenset({FindingLifecycleState.INVESTIGATING}),
        FindingLifecycleState.INVESTIGATING: frozenset(
            {FindingLifecycleState.CORROBORATED, FindingLifecycleState.INCONCLUSIVE}
        ),
        FindingLifecycleState.CORROBORATED: frozenset(
            {FindingLifecycleState.VALIDATED, FindingLifecycleState.INCONCLUSIVE}
        ),
        FindingLifecycleState.VALIDATED: frozenset(
            {FindingLifecycleState.PATCH_PROPOSED, FindingLifecycleState.INCONCLUSIVE}
        ),
        FindingLifecycleState.PATCH_PROPOSED: frozenset(
            {FindingLifecycleState.RETESTING, FindingLifecycleState.INCONCLUSIVE}
        ),
        FindingLifecycleState.RETESTING: frozenset(
            {
                FindingLifecycleState.VERIFIED_FIXED,
                FindingLifecycleState.STILL_VULNERABLE,
                FindingLifecycleState.INCONCLUSIVE,
            }
        ),
        FindingLifecycleState.STILL_VULNERABLE: frozenset(
            {FindingLifecycleState.PATCH_PROPOSED, FindingLifecycleState.INVESTIGATING}
        ),
        FindingLifecycleState.INCONCLUSIVE: frozenset(
            {FindingLifecycleState.INVESTIGATING, FindingLifecycleState.RETESTING}
        ),
        FindingLifecycleState.VERIFIED_FIXED: frozenset(),
    }
)


class IllegalLifecycleTransitionError(ValueError):
    """Raised when a lifecycle transition violates the enforced state machine or proof gate."""


def _is_missing_or_unknown(value: str | None) -> bool:
    if value is None:
        return True
    cleaned = value.strip().lower()
    return cleaned in {"", "unknown", "unverified", "unversioned", "none", "n/a"}


class FindingLocation(BaseModel):
    """Normalized file/line or endpoint location for a finding."""

    model_config = ConfigDict(extra="forbid")

    file_path: str | None = None
    start_line: int | None = Field(default=None, ge=0)
    end_line: int | None = Field(default=None, ge=0)
    endpoint: str | None = None
    method: str | None = None
    symbol: str | None = None

    @model_validator(mode="after")
    def _validate_locator_present(self) -> "FindingLocation":
        if not self.file_path and not self.endpoint:
            raise ValueError("FindingLocation requires at least file_path or endpoint.")
        if self.start_line is not None and self.end_line is not None and self.end_line < self.start_line:
            raise ValueError("end_line cannot be less than start_line.")
        return self


class EvidenceReference(BaseModel):
    """Immutable reference to an encrypted, redacted evidence artifact in the store."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(..., min_length=1)
    storage_uri: str = Field(..., min_length=1)
    artifact_digest_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    tier: EvidenceTier = EvidenceTier.E1_SOURCE_CODE
    redacted_excerpt: str = ""
    content_type: str = "application/json"

    @field_validator("redacted_excerpt", mode="before")
    @classmethod
    def _scrub_excerpt(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")


class FindingProvenance(BaseModel):
    """Complete provenance required on every finding and assessment record."""

    model_config = ConfigDict(extra="forbid")

    engine_id: str = Field(..., min_length=1)
    tool_version: str = Field(..., min_length=1)
    repo_revision: str = Field(..., min_length=1)
    environment: str = Field(..., min_length=1)
    scope: str = Field(..., min_length=1)
    digest: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    validation_method: str = Field(..., min_length=1)
    execution_ref: str | None = None
    fallback: bool = False
    recorded_at: datetime = Field(default_factory=utc_now)

    def is_complete(self) -> bool:
        """Return True iff every required provenance field is populated and non-placeholder."""
        required = (
            self.engine_id,
            self.tool_version,
            self.repo_revision,
            self.environment,
            self.scope,
            self.validation_method,
        )
        return all(not _is_missing_or_unknown(item) for item in required) and bool(
            SHA256_HEX_RE.match(self.digest)
        )


class AuthorizationMetadata(BaseModel):
    """Tenant ownership and authorization constraints attached to a finding."""

    model_config = ConfigDict(extra="forbid")

    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    visibility: Literal["tenant_restricted", "project_restricted"] = "project_restricted"
    allowed_roles: list[str] = Field(
        default_factory=lambda: ["org_owner", "org_admin", "security_engineer", "developer", "auditor", "viewer"]
    )
    actor_id: str | None = None
    grant_ref: str | None = None


class RetentionMetadata(BaseModel):
    """Retention policy and legal-hold metadata for evidence lifecycle governance."""

    model_config = ConfigDict(extra="forbid")

    retention_class: Literal["standard_365d", "compliance_7y", "ephemeral_30d", "legal_hold"] = "standard_365d"
    retain_until: datetime | None = None
    deletion_policy: Literal["retention_aware_purge", "manual_review"] = "retention_aware_purge"
    legal_hold: bool = False


class VerificationStatusRecord(BaseModel):
    """Independent verification tracking separated from severity and remediation."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["unverified", "corroborated", "validated", "verified_fixed", "still_vulnerable", "inconclusive", "contradicted"] = "unverified"
    method: str = "automated_normalizer"
    verified_at: datetime | None = None
    verifier_id: str | None = None
    verification_evidence_ids: list[str] = Field(default_factory=list)


class RemediationStatusRecord(BaseModel):
    """Independent remediation status tracking separated from severity and confidence."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "proposed", "approved", "applied", "retesting", "verified_fixed", "still_vulnerable", "rejected"] = "open"
    patch_ref: str | None = None
    proposed_by: str | None = None
    approved_by: str | None = None
    updated_at: datetime = Field(default_factory=utc_now)


class ContradictionRecord(BaseModel):
    """Preserves contradictory evidence across engines or runs without silent dropping."""

    model_config = ConfigDict(extra="forbid")

    conflicting_finding_id: str = Field(..., min_length=1)
    engine_id: str = Field(..., min_length=1)
    tool_version: str = Field(..., min_length=1)
    reported_state: EvidenceState
    reported_severity: Severity
    reported_confidence: Confidence
    reason: str = Field(..., min_length=1)
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    recorded_at: datetime = Field(default_factory=utc_now)


class CanonicalObservation(BaseModel):
    """Raw, redacted single-engine observation prior to correlation."""

    model_config = ConfigDict(extra="forbid")

    observation_id: str = Field(default_factory=lambda: str(uuid4()))
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    scan_id: str = Field(..., min_length=1)
    asset_id: str = Field(..., min_length=1)
    engine_id: str = Field(..., min_length=1)
    engine_version: str = Field(..., min_length=1)
    rule_id: str = Field(..., min_length=1)
    category: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    description: str = ""
    severity: Severity
    confidence: Confidence
    evidence_state: EvidenceState
    location: FindingLocation
    redacted_snippet: str = ""
    compliance_controls: list[str] = Field(default_factory=list)
    provenance: FindingProvenance
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    raw_metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("title", "description", "redacted_snippet", mode="before")
    @classmethod
    def _redact_text_fields(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")

    @field_validator("raw_metadata", mode="before")
    @classmethod
    def _redact_metadata(cls, v: Any) -> dict[str, Any]:
        if not isinstance(v, dict):
            return {}
        return redact_payload(v)


class ControlAssessmentRecord(BaseModel):
    """Compliance or assurance control evaluation record."""

    model_config = ConfigDict(extra="forbid")

    assessment_id: str = Field(default_factory=lambda: str(uuid4()))
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    scan_id: str = Field(..., min_length=1)
    control_id: str = Field(..., min_length=1)
    framework: str = Field(..., min_length=1)
    state: EvidenceState
    rationale: str = Field(..., min_length=1)
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    provenance: FindingProvenance
    effective_date: str | None = None
    as_of_date: str | None = None

    @field_validator("rationale", mode="before")
    @classmethod
    def _redact_rationale(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")


class VerificationRecord(BaseModel):
    """Append-only verification or retest record linked to new evidence."""

    model_config = ConfigDict(extra="forbid")

    verification_id: str = Field(default_factory=lambda: str(uuid4()))
    finding_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    scan_id: str = Field(..., min_length=1)
    repo_revision: str = Field(..., min_length=1)
    outcome: EvidenceState
    lifecycle_result: FindingLifecycleState
    verifier_id: str = Field(..., min_length=1)
    is_ai_assertion: bool = False
    evidence_references: list[EvidenceReference] = Field(..., min_length=1)
    notes: str = ""
    recorded_at: datetime = Field(default_factory=utc_now)

    @field_validator("notes", mode="before")
    @classmethod
    def _redact_notes(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")

    @model_validator(mode="after")
    def _ai_assertion_not_proof(self) -> "VerificationRecord":
        if self.is_ai_assertion and self.lifecycle_result == FindingLifecycleState.VERIFIED_FIXED:
            raise ValueError("No AI assertion alone may mark a finding Verified fixed.")
        return self


class CanonicalFinding(BaseModel):
    """Canonical Finding schema implementing every Master Plan §16 requirement."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(default_factory=lambda: str(uuid4()))
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    scan_id: str = Field(..., min_length=1)
    asset_id: str = Field(..., min_length=1)
    category: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    description: str = ""
    severity: Severity
    confidence: Confidence
    evidence_state: EvidenceState
    validation_state: FindingLifecycleState = FindingLifecycleState.DISCOVERED
    engine_id: str = Field(..., min_length=1)
    engine_version: str = Field(..., min_length=1)
    rule_id: str = Field(..., min_length=1)
    canonical_rule_id: str = Field(..., min_length=1)
    location: FindingLocation
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    related_findings: list[str] = Field(default_factory=list)
    contradictory_evidence: list[ContradictionRecord] = Field(default_factory=list)
    compliance_controls: list[str] = Field(default_factory=list)
    verification_status: VerificationStatusRecord = Field(default_factory=VerificationStatusRecord)
    remediation_status: RemediationStatusRecord = Field(default_factory=RemediationStatusRecord)
    provenance: FindingProvenance
    authorization: AuthorizationMetadata
    retention: RetentionMetadata = Field(default_factory=RetentionMetadata)
    fingerprint: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    raw_artifact_digest: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator("title", "description", mode="before")
    @classmethod
    def _redact_text_fields(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "")

    @model_validator(mode="after")
    def _enforce_invariants(self) -> "CanonicalFinding":
        if self.authorization.organization_id != self.organization_id or self.authorization.project_id != self.project_id:
            raise ValueError("Authorization metadata tenant scope must match finding organization_id and project_id.")
        if self.validation_state == FindingLifecycleState.VALIDATED:
            if not self.evidence_references:
                raise ValueError("A Validated finding requires at least one non-empty evidence reference.")
            if not self.provenance.is_complete():
                raise ValueError("A Validated finding requires complete provenance.")
        if self.evidence_state == EvidenceState.PASS and self.provenance.fallback:
            raise ValueError("A fallback engine run cannot claim Pass.")
        return self


class FindingTransitionEvent(BaseModel):
    """Immutable lifecycle transition audit record."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    finding_id: str
    organization_id: str
    project_id: str
    from_state: FindingLifecycleState
    to_state: FindingLifecycleState
    actor_id: str
    reason: str = ""
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    occurred_at: datetime = Field(default_factory=utc_now)


class FindingLifecycleMachine:
    """Enforces legal transitions and proof gates on CanonicalFinding instances."""

    @staticmethod
    def can_transition(
        current_state: FindingLifecycleState,
        target_state: FindingLifecycleState,
    ) -> bool:
        return target_state in ALLOWED_LIFECYCLE_TRANSITIONS.get(current_state, frozenset())

    @classmethod
    def transition(
        cls,
        finding: CanonicalFinding,
        target_state: FindingLifecycleState,
        *,
        actor_id: str,
        reason: str = "",
        new_evidence_references: list[EvidenceReference] | None = None,
        is_agent: bool = False,
        patch_ref: str | None = None,
    ) -> tuple[CanonicalFinding, FindingTransitionEvent]:
        """Transition a finding to target_state if legal, returning updated copy + transition event."""
        if not actor_id or not actor_id.strip():
            raise IllegalLifecycleTransitionError("actor_id is required for lifecycle transitions.")
        if not cls.can_transition(finding.validation_state, target_state):
            raise IllegalLifecycleTransitionError(
                f"Illegal lifecycle transition: {finding.validation_state.value} -> {target_state.value}"
            )

        merged_refs = list(finding.evidence_references)
        if new_evidence_references:
            existing_ids = {ref.evidence_id for ref in merged_refs}
            for ref in new_evidence_references:
                if ref.evidence_id not in existing_ids:
                    merged_refs.append(ref)
                    existing_ids.add(ref.evidence_id)

        if target_state == FindingLifecycleState.VALIDATED:
            if not merged_refs:
                raise IllegalLifecycleTransitionError(
                    "Cannot transition to Validated without non-empty evidence_references."
                )
            if not finding.provenance.is_complete():
                raise IllegalLifecycleTransitionError(
                    "Cannot transition to Validated with incomplete provenance."
                )

        if target_state in {
            FindingLifecycleState.VERIFIED_FIXED,
            FindingLifecycleState.STILL_VULNERABLE,
        }:
            if not new_evidence_references:
                raise IllegalLifecycleTransitionError(
                    f"Transition to {target_state.value} requires new retest evidence references."
                )
            if is_agent and target_state == FindingLifecycleState.VERIFIED_FIXED:
                if finding.remediation_status.proposed_by == actor_id:
                    raise IllegalLifecycleTransitionError(
                        "An agent cannot self-approve or verify fixed its own proposed remediation."
                    )

        now = utc_now()
        rem = finding.remediation_status.model_copy()
        ver = finding.verification_status.model_copy()

        if target_state == FindingLifecycleState.CORROBORATED:
            ver.status = "corroborated"
            ver.verified_at = now
            ver.verifier_id = actor_id
        elif target_state == FindingLifecycleState.VALIDATED:
            ver.status = "validated"
            ver.verified_at = now
            ver.verifier_id = actor_id
            ver.verification_evidence_ids = [r.evidence_id for r in merged_refs]
        elif target_state == FindingLifecycleState.PATCH_PROPOSED:
            rem.status = "proposed"
            rem.proposed_by = actor_id
            if patch_ref:
                rem.patch_ref = patch_ref
            rem.updated_at = now
        elif target_state == FindingLifecycleState.RETESTING:
            rem.status = "retesting"
            rem.updated_at = now
        elif target_state == FindingLifecycleState.VERIFIED_FIXED:
            rem.status = "verified_fixed"
            rem.updated_at = now
            ver.status = "verified_fixed"
            ver.verified_at = now
            ver.verifier_id = actor_id
            ver.verification_evidence_ids = [
                *ver.verification_evidence_ids,
                *[r.evidence_id for r in (new_evidence_references or [])],
            ]
        elif target_state == FindingLifecycleState.STILL_VULNERABLE:
            rem.status = "still_vulnerable"
            rem.updated_at = now
            ver.status = "still_vulnerable"
            ver.verified_at = now
            ver.verifier_id = actor_id
        elif target_state == FindingLifecycleState.INCONCLUSIVE:
            ver.status = "inconclusive"
            ver.verified_at = now
            ver.verifier_id = actor_id

        updated = finding.model_copy(
            update={
                "validation_state": target_state,
                "evidence_references": merged_refs,
                "verification_status": ver,
                "remediation_status": rem,
                "updated_at": now,
            }
        )
        event = FindingTransitionEvent(
            finding_id=finding.finding_id,
            organization_id=finding.organization_id,
            project_id=finding.project_id,
            from_state=finding.validation_state,
            to_state=target_state,
            actor_id=actor_id,
            reason=redact_evidence_text(reason),
            evidence_references=list(new_evidence_references or []),
            occurred_at=now,
        )
        return updated, event

    @classmethod
    def reopen_reappearance(
        cls,
        finding: CanonicalFinding,
        *,
        actor_id: str,
        new_evidence_references: list[EvidenceReference],
        target_state: FindingLifecycleState = FindingLifecycleState.STILL_VULNERABLE,
        reason: str = "Continuous monitoring detected reappearance of previously verified-fixed finding.",
    ) -> tuple[CanonicalFinding, FindingTransitionEvent]:
        """Reopen a Verified fixed finding upon evidence-backed regression in continuous monitoring.

        Preserves all historical evidence_references, original severity, and confidence,
        requires non-empty new_evidence_references, and emits an append-only transition event.
        """
        if not actor_id or not actor_id.strip():
            raise IllegalLifecycleTransitionError("actor_id is required to reopen a finding.")
        if finding.validation_state != FindingLifecycleState.VERIFIED_FIXED:
            raise IllegalLifecycleTransitionError(
                f"reopen_reappearance requires state 'Verified fixed', got '{finding.validation_state.value}'."
            )
        if not new_evidence_references:
            raise IllegalLifecycleTransitionError(
                "Reopening a Verified fixed finding requires non-empty new reappearance evidence references."
            )
        allowed_reopen_targets = frozenset({
            FindingLifecycleState.DISCOVERED,
            FindingLifecycleState.INVESTIGATING,
            FindingLifecycleState.STILL_VULNERABLE,
        })
        if target_state not in allowed_reopen_targets:
            raise IllegalLifecycleTransitionError(
                f"Illegal reopen target state '{target_state.value}' for Verified fixed finding."
            )

        merged_refs = list(finding.evidence_references)
        existing_ids = {ref.evidence_id for ref in merged_refs}
        for ref in new_evidence_references:
            if ref.evidence_id not in existing_ids:
                merged_refs.append(ref)
                existing_ids.add(ref.evidence_id)

        now = utc_now()
        rem = finding.remediation_status.model_copy()
        ver = finding.verification_status.model_copy()

        rem.status = (
            "still_vulnerable"
            if target_state == FindingLifecycleState.STILL_VULNERABLE
            else "open"
        )
        rem.updated_at = now
        ver.status = (
            "still_vulnerable"
            if target_state == FindingLifecycleState.STILL_VULNERABLE
            else "unverified"
        )
        ver.verified_at = now
        ver.verifier_id = actor_id
        ver.verification_evidence_ids = [
            *ver.verification_evidence_ids,
            *[r.evidence_id for r in new_evidence_references],
        ]

        updated = finding.model_copy(
            update={
                "evidence_state": EvidenceState.FAIL,
                "validation_state": target_state,
                "evidence_references": merged_refs,
                "verification_status": ver,
                "remediation_status": rem,
                "updated_at": now,
            }
        )
        event = FindingTransitionEvent(
            finding_id=finding.finding_id,
            organization_id=finding.organization_id,
            project_id=finding.project_id,
            from_state=FindingLifecycleState.VERIFIED_FIXED,
            to_state=target_state,
            actor_id=actor_id,
            reason=redact_evidence_text(reason),
            evidence_references=list(new_evidence_references),
            occurred_at=now,
        )
        return updated, event
