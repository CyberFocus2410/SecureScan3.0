"""Provenance coverage checker and contradiction-preserving deduplicator/correlator (WO-04)."""
from __future__ import annotations

from typing import Sequence

from pydantic import BaseModel, ConfigDict, Field

from app.core.domain_enums import Confidence, Severity
from app.evidence.normalizers import NormalizedAdapterResult, normalize_location
from app.evidence.schemas import (
    CanonicalFinding,
    ContradictionRecord,
    EvidenceReference,
    EvidenceState,
    utc_now,
)

# Conservative state precedence: failures and gaps are never overwritten by Pass/Not Verified.
_STATE_PRECEDENCE: dict[EvidenceState, int] = {
    EvidenceState.FAIL: 6,
    EvidenceState.POTENTIAL_GAP: 5,
    EvidenceState.ERROR: 4,
    EvidenceState.NOT_VERIFIED: 3,
    EvidenceState.UPCOMING: 2,
    EvidenceState.PASS: 1,
    EvidenceState.NOT_APPLICABLE: 0,
}

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.CONFIRMED: 5,
    Confidence.HIGH: 4,
    Confidence.MEDIUM: 3,
    Confidence.LOW: 2,
    Confidence.EXPERIMENTAL: 1,
}


class ProvenanceCoverageReport(BaseModel):
    """Coverage report verifying that 100% of stored findings carry complete provenance."""

    model_config = ConfigDict(extra="forbid")

    total_findings: int
    complete_findings: int
    incomplete_findings: int
    coverage_ratio: float
    missing_by_finding: dict[str, list[str]] = Field(default_factory=dict)


class CheckCoverageReport(BaseModel):
    """Honest check coverage report (denominator includes Not Verified and Error)."""

    model_config = ConfigDict(extra="forbid")

    assessed_applicable_checks: int
    total_applicable_checks: int
    coverage_ratio: float
    error_checks: int
    not_verified_checks: int
    not_applicable_checks: int


class CorrelationResult(BaseModel):
    """Output of deduplication and cross-engine correlation."""

    model_config = ConfigDict(extra="forbid")

    input_count: int
    deduplicated_count: int
    duplicate_reduction_ratio: float
    contradictions_detected: int
    findings: list[CanonicalFinding]


def check_provenance_coverage(findings: Sequence[CanonicalFinding]) -> ProvenanceCoverageReport:
    """Verify every finding carries complete non-placeholder provenance and digest."""
    total = len(findings)
    missing_by_finding: dict[str, list[str]] = {}
    complete = 0

    for finding in findings:
        missing: list[str] = []
        prov = finding.provenance
        for field_name in ("engine_id", "tool_version", "repo_revision", "environment", "scope", "validation_method"):
            val = getattr(prov, field_name, "")
            if not val or val.strip().lower() in {"unknown", "unverified", "unversioned", "none", "n/a"}:
                missing.append(field_name)
        if not prov.digest or len(prov.digest) != 64:
            missing.append("digest")
        if not finding.fingerprint or len(finding.fingerprint) != 64:
            missing.append("fingerprint")

        if missing:
            missing_by_finding[finding.finding_id] = missing
        else:
            complete += 1

    ratio = (complete / total) if total > 0 else 1.0
    return ProvenanceCoverageReport(
        total_findings=total,
        complete_findings=complete,
        incomplete_findings=total - complete,
        coverage_ratio=ratio,
        missing_by_finding=missing_by_finding,
    )


def compute_check_coverage(results: Sequence[NormalizedAdapterResult]) -> CheckCoverageReport:
    """Compute honest check coverage where Error and Not Verified remain in the denominator."""
    total_applicable = sum(r.applicable_checks for r in results)
    assessed = sum(r.assessed_checks for r in results)
    err = sum(1 for r in results if r.evidence_state == EvidenceState.ERROR)
    not_ver = sum(1 for r in results if r.evidence_state == EvidenceState.NOT_VERIFIED)
    not_app = sum(1 for r in results if r.evidence_state == EvidenceState.NOT_APPLICABLE)
    ratio = (assessed / total_applicable) if total_applicable > 0 else 0.0
    return CheckCoverageReport(
        assessed_applicable_checks=assessed,
        total_applicable_checks=total_applicable,
        coverage_ratio=ratio,
        error_checks=err,
        not_verified_checks=not_ver,
        not_applicable_checks=not_app,
    )


def _merge_evidence_refs(items: Sequence[CanonicalFinding]) -> list[EvidenceReference]:
    seen_ids: set[str] = set()
    merged: list[EvidenceReference] = []
    for item in items:
        for ref in item.evidence_references:
            if ref.evidence_id not in seen_ids:
                merged.append(ref)
                seen_ids.add(ref.evidence_id)
    return merged


def correlate_findings(findings: Sequence[CanonicalFinding]) -> CorrelationResult:
    """Group findings by (tenant, canonical_rule_id, asset_id, normalized_location).

    - Never merges unrelated issues by title.
    - Never merges across tenant boundaries.
    - Preserves contradictory evidence states in `contradictory_evidence` without silent dropping.
    """
    if not findings:
        return CorrelationResult(
            input_count=0,
            deduplicated_count=0,
            duplicate_reduction_ratio=0.0,
            contradictions_detected=0,
            findings=[],
        )

    groups: dict[tuple[str, str, str, str, str], list[CanonicalFinding]] = {}
    for finding in findings:
        key = (
            finding.organization_id,
            finding.project_id,
            finding.canonical_rule_id.strip().lower(),
            finding.asset_id.strip().lower(),
            normalize_location(finding.location),
        )
        groups.setdefault(key, []).append(finding)

    correlated: list[CanonicalFinding] = []
    contradictions_detected = 0

    for group_items in groups.values():
        if len(group_items) == 1:
            correlated.append(group_items[0])
            continue

        # Sort by conservative evidence_state precedence, then severity, then confidence
        ordered = sorted(
            group_items,
            key=lambda f: (
                _STATE_PRECEDENCE.get(f.evidence_state, 0),
                _SEVERITY_RANK.get(f.severity, 0),
                _CONFIDENCE_RANK.get(f.confidence, 0),
            ),
            reverse=True,
        )
        primary = ordered[0]
        others = ordered[1:]

        merged_refs = _merge_evidence_refs(ordered)
        merged_controls = sorted({c for item in ordered for c in item.compliance_controls})
        related_ids = list(
            dict.fromkeys(
                [
                    *primary.related_findings,
                    *(item.finding_id for item in others),
                    *(rid for item in others for rid in item.related_findings),
                ]
            )
        )

        contradictions = list(primary.contradictory_evidence)
        distinct_engines = {item.engine_id for item in ordered}

        for other in others:
            if other.evidence_state != primary.evidence_state:
                contradictions_detected += 1
                contradictions.append(
                    ContradictionRecord(
                        conflicting_finding_id=other.finding_id,
                        engine_id=other.engine_id,
                        tool_version=other.engine_version,
                        reported_state=other.evidence_state,
                        reported_severity=other.severity,
                        reported_confidence=other.confidence,
                        reason=(
                            f"Engine {other.engine_id} ({other.engine_version}) reported "
                            f"{other.evidence_state.value} while {primary.engine_id} reported "
                            f"{primary.evidence_state.value} at the same canonical rule/asset/location."
                        ),
                        evidence_references=list(other.evidence_references),
                    )
                )
            elif other.contradictory_evidence:
                contradictions.extend(other.contradictory_evidence)

        ver_status = primary.verification_status.model_copy()
        if any(other.evidence_state != primary.evidence_state for other in others):
            ver_status.status = "contradicted"
        elif len(distinct_engines) > 1 and ver_status.status == "unverified":
            ver_status.status = "corroborated"
            ver_status.verified_at = utc_now()

        correlated.append(
            primary.model_copy(
                update={
                    "evidence_references": merged_refs,
                    "compliance_controls": merged_controls,
                    "related_findings": related_ids,
                    "contradictory_evidence": contradictions,
                    "verification_status": ver_status,
                }
            )
        )

    input_count = len(findings)
    dedup_count = len(correlated)
    reduction_ratio = ((input_count - dedup_count) / input_count) if input_count > 0 else 0.0
    return CorrelationResult(
        input_count=input_count,
        deduplicated_count=dedup_count,
        duplicate_reduction_ratio=reduction_ratio,
        contradictions_detected=contradictions_detected,
        findings=correlated,
    )
