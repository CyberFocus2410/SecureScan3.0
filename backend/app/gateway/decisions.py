"""Release gate evaluator for SecureScan 3.0 Gateway (WO-15)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal, Sequence

from pydantic import BaseModel, ConfigDict, Field

from app.compliance.dpdp import DpdpAssessmentReport, FindingClassification
from app.compliance.frameworks import FrameworksAssessmentReport
from app.core.domain_enums import Severity
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import (
    CanonicalFinding,
    CanonicalObservation,
    EvidenceState,
    FindingLifecycleState,
    redact_evidence_text,
    redact_payload,
    sha256_hex,
    utc_now,
)
from app.gateway.policy_as_code import (
    PolicyRule,
    PolicyRuleType,
    PolicyWaiver,
    ReleasePolicyPack,
    WaiverValidationResult,
    default_release_policy,
    validate_waiver,
)
from app.risk.model import RiskAssessmentReport

DEFAULT_RELEASE_DISCLAIMER = (
    "Release gate decision applies strictly within assessed scope and verified evidence; "
    "not a security certificate, guaranteed compliance, or legal opinion."
)


class CrossTenantEvidenceError(ValueError):
    """Raised when findings, observations, or reports from another tenant are mixed into evaluation."""


class ReleaseDecision(StrEnum):
    """Exact four release-gate decisions required by Master Plan and WO-15."""

    READY = "Ready within assessed scope"
    CONDITIONALLY_READY = "Conditionally ready"
    BLOCKED = "Blocked"
    INSUFFICIENT_EVIDENCE = "Insufficient evidence"


class GateStatus(StrEnum):
    """Individual gate evaluation outcome."""

    PASS = "PASS"
    FAIL = "FAIL"
    INSUFFICIENT = "INSUFFICIENT"
    WAIVED = "WAIVED"
    CONDITIONAL = "CONDITIONAL"


class EngineAssessmentInput(BaseModel):
    """Lightweight engine status record interoperable with WO-07..WO-10 adapters."""

    model_config = ConfigDict(extra="forbid")

    engine_id: str = Field(..., min_length=1)
    tool_name: str = ""
    engine_version: str = "1.0.0"
    evidence_state: EvidenceState
    applicable_checks: int = Field(default=1, ge=0)
    assessed_checks: int = Field(default=1, ge=0)
    build_passed: bool | None = None
    tests_passed: bool | None = None
    errors: list[str] = Field(default_factory=list)
    scope: str = "full"


class GateEvaluationResult(BaseModel):
    """Breakdown entry for one release gate."""

    model_config = ConfigDict(extra="forbid")

    gate_id: str
    name: str
    mandatory: bool
    status: GateStatus
    decision_impact: ReleaseDecision
    evidence_state: EvidenceState
    reasons: list[str] = Field(default_factory=list)
    blocking_item_ids: list[str] = Field(default_factory=list)
    waiver_ids: list[str] = Field(default_factory=list)


class ReleaseGateResult(BaseModel):
    """Deterministic, auditable release-gate evaluation output."""

    model_config = ConfigDict(extra="forbid")

    decision: ReleaseDecision
    organization_id: str
    project_id: str
    scan_id: str
    repo_revision: str
    policy_id: str
    policy_version: str
    policy_digest_sha256: str
    evaluated_at: datetime
    assessed_scopes: list[str]
    mandatory_scopes: list[str]
    unverified_scopes: list[str]
    missing_engines: list[str]
    errored_engines: list[str]
    coverage_limitations: list[str]
    gate_breakdown: list[GateEvaluationResult]
    finding_counts: dict[str, int]
    waivers_applied: list[WaiverValidationResult] = Field(default_factory=list)
    waivers_rejected: list[WaiverValidationResult] = Field(default_factory=list)
    blocking_reasons: list[str] = Field(default_factory=list)
    insufficient_reasons: list[str] = Field(default_factory=list)
    conditional_reasons: list[str] = Field(default_factory=list)
    declared_score_percent: float | None = None
    averaging_prohibited: Literal[True] = True
    disclaimer: str = DEFAULT_RELEASE_DISCLAIMER
    decision_digest_sha256: str


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return utc_now()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_engine_record(
    item: NormalizedAdapterResult | EngineAssessmentInput | dict[str, Any],
) -> EngineAssessmentInput:
    if isinstance(item, EngineAssessmentInput):
        return item
    if isinstance(item, NormalizedAdapterResult):
        return EngineAssessmentInput(
            engine_id=item.engine_id,
            tool_name=item.adapter,
            engine_version=item.engine_version,
            evidence_state=item.evidence_state,
            applicable_checks=item.applicable_checks,
            assessed_checks=item.assessed_checks,
            errors=list(item.errors),
            scope=item.provenance.scope,
        )
    if isinstance(item, dict):
        if "adapter" in item and "provenance" in item:
            parsed = NormalizedAdapterResult.model_validate(item)
            return _normalize_engine_record(parsed)
        return EngineAssessmentInput.model_validate(item)
    raise TypeError(f"Unsupported engine result type: {type(item).__name__}")


def _is_active_finding(finding: CanonicalFinding) -> bool:
    if finding.validation_state == FindingLifecycleState.VERIFIED_FIXED:
        return False
    if finding.remediation_status.status == "verified_fixed":
        return False
    return finding.evidence_state in {
        EvidenceState.FAIL,
        EvidenceState.POTENTIAL_GAP,
    }


def _finding_matches_waiver(finding: CanonicalFinding, waiver: PolicyWaiver) -> bool:
    if waiver.finding_id and waiver.finding_id == finding.finding_id:
        return True
    if waiver.fingerprint and waiver.fingerprint == finding.fingerprint:
        return True
    if waiver.canonical_rule_id and waiver.canonical_rule_id == finding.canonical_rule_id:
        return True
    if waiver.rule_id and waiver.rule_id == finding.rule_id:
        return True
    return False


def _dedupe_preserve_order(items: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in items:
        text = redact_evidence_text(str(raw)).strip()
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out


class ReleaseGateEvaluator:
    """Evaluates WO-04 canonical evidence and WO-07..WO-12 outputs against policy-as-code."""

    @classmethod
    def evaluate(
        cls,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        repo_revision: str = "HEAD",
        assessed_scopes: Sequence[str] = ("SECURITY",),
        findings: Sequence[CanonicalFinding] = (),
        observations: Sequence[CanonicalObservation] = (),
        engine_results: Sequence[
            NormalizedAdapterResult | EngineAssessmentInput | dict[str, Any]
        ] = (),
        dpdp_report: DpdpAssessmentReport | None = None,
        frameworks_report: FrameworksAssessmentReport | None = None,
        risk_report: RiskAssessmentReport | None = None,
        policy: ReleasePolicyPack | None = None,
        waivers: Sequence[PolicyWaiver] = (),
        as_of_time: datetime | None = None,
        extra_coverage_limitations: Sequence[str] = (),
        declared_score_percent: float | None = None,
    ) -> ReleaseGateResult:
        """Evaluate all release gates without averaging away any mandatory blocker."""
        eval_time = _ensure_utc(as_of_time)
        active_policy = policy or default_release_policy()

        # 1. Gather & tenant-validate all WO-04 findings & observations
        merged_findings: dict[str, CanonicalFinding] = {}
        merged_observations: dict[str, CanonicalObservation] = {}
        normalized_engines: list[EngineAssessmentInput] = []

        for raw_eng in engine_results:
            if isinstance(raw_eng, NormalizedAdapterResult):
                for f in raw_eng.findings:
                    merged_findings[f.finding_id] = f
                for o in raw_eng.observations:
                    merged_observations[o.observation_id] = o
            elif isinstance(raw_eng, dict) and "adapter" in raw_eng and "provenance" in raw_eng:
                parsed_adapter = NormalizedAdapterResult.model_validate(raw_eng)
                for f in parsed_adapter.findings:
                    merged_findings[f.finding_id] = f
                for o in parsed_adapter.observations:
                    merged_observations[o.observation_id] = o
            normalized_engines.append(_normalize_engine_record(raw_eng))

        for f in findings:
            merged_findings[f.finding_id] = f
        for o in observations:
            merged_observations[o.observation_id] = o

        all_findings = list(merged_findings.values())
        all_observations = list(merged_observations.values())

        for f in all_findings:
            if f.organization_id != organization_id or f.project_id != project_id:
                raise CrossTenantEvidenceError(
                    f"Finding '{f.finding_id}' belongs to ({f.organization_id}/{f.project_id}), "
                    f"expected ({organization_id}/{project_id})."
                )
        for o in all_observations:
            if o.organization_id != organization_id or o.project_id != project_id:
                raise CrossTenantEvidenceError(
                    f"Observation '{o.observation_id}' belongs to ({o.organization_id}/{o.project_id}), "
                    f"expected ({organization_id}/{project_id})."
                )
        if risk_report is not None:
            if (
                risk_report.organization_id != organization_id
                or risk_report.project_id != project_id
            ):
                raise CrossTenantEvidenceError(
                    f"Risk report belongs to ({risk_report.organization_id}/{risk_report.project_id}), "
                    f"expected ({organization_id}/{project_id})."
                )

        all_waivers = [*active_policy.waivers, *waivers]
        waivers_applied: dict[str, WaiverValidationResult] = {}
        waivers_rejected: dict[str, WaiverValidationResult] = {}

        def _check_waivers_for_finding(finding: CanonicalFinding) -> WaiverValidationResult | None:
            rule_allows = (
                active_policy.allow_waivers_for_critical
                if finding.severity == Severity.CRITICAL
                else True
            )
            for w in all_waivers:
                if _finding_matches_waiver(finding, w):
                    res = validate_waiver(
                        w,
                        organization_id=organization_id,
                        project_id=project_id,
                        as_of_time=eval_time,
                        rule_allows_waiver=rule_allows,
                        related_actor_ids=(
                            finding.remediation_status.proposed_by,
                            finding.authorization.actor_id,
                        ),
                    )
                    if res.accepted:
                        waivers_applied[w.waiver_id] = res
                        return res
                    waivers_rejected[w.waiver_id] = res
            return None

        def _check_waivers_for_rule(
            rule_id: str,
            *,
            allow_waiver: bool = True,
        ) -> WaiverValidationResult | None:
            for w in all_waivers:
                if w.rule_id == rule_id or w.canonical_rule_id == rule_id:
                    res = validate_waiver(
                        w,
                        organization_id=organization_id,
                        project_id=project_id,
                        as_of_time=eval_time,
                        rule_allows_waiver=allow_waiver,
                    )
                    if res.accepted:
                        waivers_applied[w.waiver_id] = res
                        return res
                    waivers_rejected[w.waiver_id] = res
            return None

        # Index engine states (conservative worst-case per engine_id)
        engine_states: dict[str, list[EngineAssessmentInput]] = {}
        for eng in normalized_engines:
            engine_states.setdefault(eng.engine_id, []).append(eng)

        missing_engines: list[str] = []
        errored_engines: list[str] = []
        for eid in sorted(set(active_policy.mandatory_engines)):
            records = engine_states.get(eid, [])
            obs_for_eng = [o for o in all_observations if o.engine_id == eid]
            if not records and not obs_for_eng:
                missing_engines.append(eid)
                continue
            states = [r.evidence_state for r in records] + [
                o.evidence_state for o in obs_for_eng
            ]
            if EvidenceState.ERROR in states:
                errored_engines.append(eid)
            elif EvidenceState.NOT_VERIFIED in states and EvidenceState.PASS not in states:
                missing_engines.append(eid)
            elif all(s == EvidenceState.NOT_VERIFIED for s in states):
                missing_engines.append(eid)

        # Also track any non-mandatory engine that explicitly returned ERROR / NOT_VERIFIED
        for eid, records in sorted(engine_states.items()):
            states = [r.evidence_state for r in records]
            if EvidenceState.ERROR in states and eid not in errored_engines:
                errored_engines.append(eid)
            if (
                eid not in active_policy.mandatory_engines
                and eid not in missing_engines
                and all(s == EvidenceState.NOT_VERIFIED for s in states)
            ):
                missing_engines.append(eid)

        missing_engines = sorted(set(missing_engines))
        errored_engines = sorted(set(errored_engines))

        gate_breakdown: list[GateEvaluationResult] = []
        blocking_reasons: list[str] = []
        insufficient_reasons: list[str] = []
        conditional_reasons: list[str] = []

        # Gate 1: Provenance integrity (mandatory)
        incomplete_prov_ids = [
            f.finding_id
            for f in all_findings
            if not f.provenance.is_complete()
        ]
        if incomplete_prov_ids:
            msg = f"{len(incomplete_prov_ids)} finding(s) lack complete provenance or SHA-256 digest."
            insufficient_reasons.append(msg)
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-EVIDENCE-PROVENANCE",
                    name="Evidence Provenance Integrity",
                    mandatory=True,
                    status=GateStatus.INSUFFICIENT,
                    decision_impact=ReleaseDecision.INSUFFICIENT_EVIDENCE,
                    evidence_state=EvidenceState.NOT_VERIFIED,
                    reasons=[msg],
                    blocking_item_ids=incomplete_prov_ids,
                )
            )
        else:
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-EVIDENCE-PROVENANCE",
                    name="Evidence Provenance Integrity",
                    mandatory=True,
                    status=GateStatus.PASS,
                    decision_impact=ReleaseDecision.READY,
                    evidence_state=EvidenceState.PASS,
                    reasons=["100% of evaluated findings carry complete provenance."],
                )
            )

        # Gate 2: Mandatory engines present and healthy (mandatory)
        req_missing = [e for e in missing_engines if e in active_policy.mandatory_engines]
        req_errored = [e for e in errored_engines if e in active_policy.mandatory_engines]
        if req_missing or req_errored:
            reasons_m: list[str] = []
            impact = ReleaseDecision.INSUFFICIENT_EVIDENCE
            status_m = GateStatus.INSUFFICIENT
            ev_m = EvidenceState.NOT_VERIFIED
            if req_missing:
                reasons_m.append(
                    f"Required engine(s) missing or Not Verified: {', '.join(req_missing)}."
                )
            if req_errored:
                reasons_m.append(
                    f"Required engine(s) returned Error: {', '.join(req_errored)}."
                )
                ev_m = EvidenceState.ERROR
                if active_policy.treat_required_engine_error_as == "blocked":
                    impact = ReleaseDecision.BLOCKED
                    status_m = GateStatus.FAIL
            if impact == ReleaseDecision.BLOCKED:
                blocking_reasons.extend(reasons_m)
            else:
                insufficient_reasons.extend(reasons_m)
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-MANDATORY-ENGINES",
                    name="Mandatory Assessment Engines",
                    mandatory=True,
                    status=status_m,
                    decision_impact=impact,
                    evidence_state=ev_m,
                    reasons=reasons_m,
                    blocking_item_ids=sorted(set(req_missing + req_errored)),
                )
            )
        else:
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-MANDATORY-ENGINES",
                    name="Mandatory Assessment Engines",
                    mandatory=True,
                    status=GateStatus.PASS,
                    decision_impact=ReleaseDecision.READY,
                    evidence_state=EvidenceState.PASS,
                    reasons=["All mandatory engines produced verified non-error results."],
                )
            )

        # Gate 3: Mandatory scope coverage (mandatory)
        assessed_norm = [str(s).strip().upper() for s in assessed_scopes if str(s).strip()]
        unverified_scopes: list[str] = []
        for scope_name in active_policy.mandatory_scopes:
            if scope_name not in assessed_norm:
                unverified_scopes.append(scope_name)
        if "DPDP" in active_policy.mandatory_scopes and dpdp_report is None:
            if "DPDP" not in unverified_scopes:
                unverified_scopes.append("DPDP")

        if unverified_scopes:
            msg = f"Mandatory assessment scope(s) unverified: {', '.join(unverified_scopes)}."
            insufficient_reasons.append(msg)
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-SCOPE-COVERAGE",
                    name="Mandatory Scope Coverage",
                    mandatory=True,
                    status=GateStatus.INSUFFICIENT,
                    decision_impact=ReleaseDecision.INSUFFICIENT_EVIDENCE,
                    evidence_state=EvidenceState.NOT_VERIFIED,
                    reasons=[msg],
                    blocking_item_ids=unverified_scopes,
                )
            )
        else:
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-SCOPE-COVERAGE",
                    name="Mandatory Scope Coverage",
                    mandatory=True,
                    status=GateStatus.PASS,
                    decision_impact=ReleaseDecision.READY,
                    evidence_state=EvidenceState.PASS,
                    reasons=["All mandatory scopes are covered within assessed scope."],
                )
            )

        # Gate 4: Build assurance E03 (mandatory when require_build_pass)
        e03_records = engine_states.get("E03", [])
        e03_findings = [f for f in all_findings if f.engine_id == "E03"]
        build_failed = any(
            r.evidence_state == EvidenceState.FAIL or r.build_passed is False
            for r in e03_records
        ) or any(f.evidence_state == EvidenceState.FAIL and _is_active_finding(f) for f in e03_findings)
        build_error_or_nv = any(
            r.evidence_state in {EvidenceState.ERROR, EvidenceState.NOT_VERIFIED}
            for r in e03_records
        )
        if active_policy.require_build_pass:
            if build_failed:
                waiver_hit = _check_waivers_for_rule(
                    "G-ENG-BUILD", allow_waiver=active_policy.allow_waivers_for_build_or_tests
                )
                if waiver_hit is not None:
                    msg = f"Build failure waived by {waiver_hit.waiver_id}."
                    conditional_reasons.append(msg)
                    gate_breakdown.append(
                        GateEvaluationResult(
                            gate_id="G-ENG-BUILD",
                            name="Build & Dependency Integrity (E03)",
                            mandatory=True,
                            status=GateStatus.WAIVED,
                            decision_impact=ReleaseDecision.CONDITIONALLY_READY,
                            evidence_state=EvidenceState.FAIL,
                            reasons=[msg],
                            waiver_ids=[waiver_hit.waiver_id],
                        )
                    )
                else:
                    msg = "Build / dependency verification (E03) failed."
                    blocking_reasons.append(msg)
                    gate_breakdown.append(
                        GateEvaluationResult(
                            gate_id="G-ENG-BUILD",
                            name="Build & Dependency Integrity (E03)",
                            mandatory=True,
                            status=GateStatus.FAIL,
                            decision_impact=ReleaseDecision.BLOCKED,
                            evidence_state=EvidenceState.FAIL,
                            reasons=[msg],
                            blocking_item_ids=["E03"],
                        )
                    )
            elif build_error_or_nv:
                msg = "Build verification (E03) returned Error or Not Verified."
                insufficient_reasons.append(msg)
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-ENG-BUILD",
                        name="Build & Dependency Integrity (E03)",
                        mandatory=True,
                        status=GateStatus.INSUFFICIENT,
                        decision_impact=ReleaseDecision.INSUFFICIENT_EVIDENCE,
                        evidence_state=EvidenceState.NOT_VERIFIED,
                        reasons=[msg],
                        blocking_item_ids=["E03"],
                    )
                )
            else:
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-ENG-BUILD",
                        name="Build & Dependency Integrity (E03)",
                        mandatory=True,
                        status=GateStatus.PASS,
                        decision_impact=ReleaseDecision.READY,
                        evidence_state=EvidenceState.PASS,
                        reasons=["Build & dependency verification passed or not applicable."],
                    )
                )

        # Gate 5: Functional test assurance E05 (mandatory when require_tests_pass)
        e05_records = engine_states.get("E05", [])
        e05_findings = [f for f in all_findings if f.engine_id == "E05"]
        tests_failed = any(
            r.evidence_state == EvidenceState.FAIL or r.tests_passed is False
            for r in e05_records
        ) or any(f.evidence_state == EvidenceState.FAIL and _is_active_finding(f) for f in e05_findings)
        tests_error_or_nv = any(
            r.evidence_state in {EvidenceState.ERROR, EvidenceState.NOT_VERIFIED}
            for r in e05_records
        )
        if active_policy.require_tests_pass:
            if tests_failed:
                waiver_hit = _check_waivers_for_rule(
                    "G-ENG-TESTS", allow_waiver=active_policy.allow_waivers_for_build_or_tests
                )
                if waiver_hit is not None:
                    msg = f"Functional test failure waived by {waiver_hit.waiver_id}."
                    conditional_reasons.append(msg)
                    gate_breakdown.append(
                        GateEvaluationResult(
                            gate_id="G-ENG-TESTS",
                            name="Functional Test Suite (E05)",
                            mandatory=True,
                            status=GateStatus.WAIVED,
                            decision_impact=ReleaseDecision.CONDITIONALLY_READY,
                            evidence_state=EvidenceState.FAIL,
                            reasons=[msg],
                            waiver_ids=[waiver_hit.waiver_id],
                        )
                    )
                else:
                    msg = "Functional test suite (E05) failed."
                    blocking_reasons.append(msg)
                    gate_breakdown.append(
                        GateEvaluationResult(
                            gate_id="G-ENG-TESTS",
                            name="Functional Test Suite (E05)",
                            mandatory=True,
                            status=GateStatus.FAIL,
                            decision_impact=ReleaseDecision.BLOCKED,
                            evidence_state=EvidenceState.FAIL,
                            reasons=[msg],
                            blocking_item_ids=["E05"],
                        )
                    )
            elif tests_error_or_nv:
                msg = "Functional test verification (E05) returned Error or Not Verified."
                insufficient_reasons.append(msg)
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-ENG-TESTS",
                        name="Functional Test Suite (E05)",
                        mandatory=True,
                        status=GateStatus.INSUFFICIENT,
                        decision_impact=ReleaseDecision.INSUFFICIENT_EVIDENCE,
                        evidence_state=EvidenceState.NOT_VERIFIED,
                        reasons=[msg],
                        blocking_item_ids=["E05"],
                    )
                )
            else:
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-ENG-TESTS",
                        name="Functional Test Suite (E05)",
                        mandatory=True,
                        status=GateStatus.PASS,
                        decision_impact=ReleaseDecision.READY,
                        evidence_state=EvidenceState.PASS,
                        reasons=["Functional tests passed or not applicable."],
                    )
                )

        # Gate 6: Security & Threshold Findings (Critical/High mandatory blockers)
        active_fail_findings = [
            f for f in all_findings if f.evidence_state == EvidenceState.FAIL and _is_active_finding(f)
        ]
        potential_gap_findings = [
            f
            for f in all_findings
            if f.evidence_state == EvidenceState.POTENTIAL_GAP and _is_active_finding(f)
        ]

        unwaived_by_sev: dict[str, list[CanonicalFinding]] = {s.value: [] for s in Severity}
        waived_findings: list[tuple[CanonicalFinding, WaiverValidationResult]] = []

        for f in active_fail_findings:
            waiver_res = _check_waivers_for_finding(f)
            if waiver_res is not None:
                waived_findings.append((f, waiver_res))
            else:
                unwaived_by_sev[f.severity.value].append(f)

        finding_counts = {
            "TOTAL": len(all_findings),
            "ACTIVE_FAIL": len(active_fail_findings),
            "WAIVED": len(waived_findings),
            "POTENTIAL_GAP": len(potential_gap_findings),
            **{s.value: len(unwaived_by_sev[s.value]) for s in Severity},
        }

        mandatory_sev_values = {s.value for s in active_policy.mandatory_severities}
        crit_high_blockers: list[CanonicalFinding] = []
        advisory_exceeded: list[str] = []

        for sev_name, sev_list in unwaived_by_sev.items():
            threshold = active_policy.severity_thresholds.get(sev_name, 0)
            if len(sev_list) > threshold:
                if sev_name in mandatory_sev_values:
                    crit_high_blockers.extend(sev_list)
                else:
                    advisory_exceeded.append(
                        f"{len(sev_list)} {sev_name} finding(s) exceed threshold {threshold}"
                    )

        if crit_high_blockers:
            ids = [f.finding_id for f in crit_high_blockers]
            msg = (
                f"{len(crit_high_blockers)} unwaived mandatory severity blocker(s) "
                f"(Critical/High) detected."
            )
            blocking_reasons.append(msg)
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-SEC-CRIT-HIGH",
                    name="Critical & High Security Blockers",
                    mandatory=True,
                    status=GateStatus.FAIL,
                    decision_impact=ReleaseDecision.BLOCKED,
                    evidence_state=EvidenceState.FAIL,
                    reasons=[msg],
                    blocking_item_ids=ids,
                )
            )
        elif waived_findings:
            msg = f"{len(waived_findings)} security blocker(s) covered by active human-approved waivers."
            conditional_reasons.append(msg)
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-SEC-CRIT-HIGH",
                    name="Critical & High Security Blockers",
                    mandatory=True,
                    status=GateStatus.WAIVED,
                    decision_impact=ReleaseDecision.CONDITIONALLY_READY,
                    evidence_state=EvidenceState.FAIL,
                    reasons=[msg],
                    waiver_ids=[w.waiver_id for _, w in waived_findings],
                )
            )
        else:
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-SEC-CRIT-HIGH",
                    name="Critical & High Security Blockers",
                    mandatory=True,
                    status=GateStatus.PASS,
                    decision_impact=ReleaseDecision.READY,
                    evidence_state=EvidenceState.PASS,
                    reasons=["Zero unwaived Critical/High security blockers."],
                )
            )

        # Gate 7: DPDP & Global Compliance (WO-11 E22/E23)
        if dpdp_report is not None:
            dpdp_fail_ids: list[str] = []
            dpdp_error_ids: list[str] = []
            dpdp_nv_ids: list[str] = []
            dpdp_conditional_ids: list[str] = []
            dpdp_waiver_ids: list[str] = []

            for ctrl in dpdp_report.controls:
                if ctrl.evidence_state == EvidenceState.FAIL:
                    waiver_hit = _check_waivers_for_rule(
                        ctrl.control_id, allow_waiver=True
                    )
                    if waiver_hit is not None:
                        dpdp_waiver_ids.append(waiver_hit.waiver_id)
                        dpdp_conditional_ids.append(ctrl.control_id)
                    else:
                        dpdp_fail_ids.append(ctrl.control_id)
                elif ctrl.evidence_state == EvidenceState.ERROR:
                    dpdp_error_ids.append(ctrl.control_id)
                elif ctrl.evidence_state == EvidenceState.NOT_VERIFIED:
                    if ctrl.classification == FindingClassification.UNVERIFIED_ORGANIZATIONAL_OBLIGATION:
                        dpdp_conditional_ids.append(ctrl.control_id)
                    else:
                        dpdp_nv_ids.append(ctrl.control_id)
                elif ctrl.evidence_state in {EvidenceState.UPCOMING, EvidenceState.POTENTIAL_GAP}:
                    dpdp_conditional_ids.append(ctrl.control_id)

            if dpdp_fail_ids and active_policy.block_on_dpdp_fail:
                msg = f"DPDP mandatory failure on control(s): {', '.join(dpdp_fail_ids)}."
                blocking_reasons.append(msg)
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-DPDP-COMPLIANCE",
                        name="DPDP & Privacy Compliance (E22)",
                        mandatory=True,
                        status=GateStatus.FAIL,
                        decision_impact=ReleaseDecision.BLOCKED,
                        evidence_state=EvidenceState.FAIL,
                        reasons=[msg],
                        blocking_item_ids=dpdp_fail_ids,
                    )
                )
            elif dpdp_error_ids or (
                dpdp_nv_ids
                and (
                    "DPDP" in active_policy.mandatory_scopes
                    or active_policy.require_dpdp_verified_when_in_scope
                )
            ):
                ids = dpdp_error_ids or dpdp_nv_ids
                msg = f"DPDP compliance assessment incomplete/errored on control(s): {', '.join(ids)}."
                insufficient_reasons.append(msg)
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-DPDP-COMPLIANCE",
                        name="DPDP & Privacy Compliance (E22)",
                        mandatory=True,
                        status=GateStatus.INSUFFICIENT,
                        decision_impact=ReleaseDecision.INSUFFICIENT_EVIDENCE,
                        evidence_state=EvidenceState.ERROR if dpdp_error_ids else EvidenceState.NOT_VERIFIED,
                        reasons=[msg],
                        blocking_item_ids=ids,
                    )
                )
            elif dpdp_conditional_ids or dpdp_nv_ids:
                msg = (
                    "DPDP assessment has upcoming provisions, waived controls, or organizational "
                    "obligations requiring legal/human verification."
                )
                conditional_reasons.append(msg)
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-DPDP-COMPLIANCE",
                        name="DPDP & Privacy Compliance (E22)",
                        mandatory=False,
                        status=GateStatus.CONDITIONAL,
                        decision_impact=ReleaseDecision.CONDITIONALLY_READY,
                        evidence_state=EvidenceState.NOT_VERIFIED,
                        reasons=[msg],
                        blocking_item_ids=dpdp_conditional_ids + dpdp_nv_ids,
                        waiver_ids=dpdp_waiver_ids,
                    )
                )
            else:
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-DPDP-COMPLIANCE",
                        name="DPDP & Privacy Compliance (E22)",
                        mandatory=True,
                        status=GateStatus.PASS,
                        decision_impact=ReleaseDecision.READY,
                        evidence_state=EvidenceState.PASS,
                        reasons=["Evaluated DPDP technical controls passed within assessed scope."],
                    )
                )

        if frameworks_report is not None:
            fw_fail: list[str] = []
            fw_err: list[str] = []
            for fw in frameworks_report.frameworks:
                for c in fw.controls:
                    if c.evidence_state == EvidenceState.FAIL:
                        fw_fail.append(f"{fw.framework_id}:{c.control_id}")
                    elif c.evidence_state == EvidenceState.ERROR:
                        fw_err.append(f"{fw.framework_id}:{c.control_id}")
            if fw_fail:
                is_mand = "COMPLIANCE" in active_policy.mandatory_scopes or "DPDP" in active_policy.mandatory_scopes
                msg = f"Global compliance framework failure(s): {', '.join(fw_fail[:10])}."
                if is_mand:
                    blocking_reasons.append(msg)
                else:
                    conditional_reasons.append(msg)
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-GLOBAL-FRAMEWORKS",
                        name="Global Compliance Frameworks (E23)",
                        mandatory=is_mand,
                        status=GateStatus.FAIL if is_mand else GateStatus.CONDITIONAL,
                        decision_impact=ReleaseDecision.BLOCKED if is_mand else ReleaseDecision.CONDITIONALLY_READY,
                        evidence_state=EvidenceState.FAIL,
                        reasons=[msg],
                        blocking_item_ids=fw_fail,
                    )
                )
            elif fw_err:
                msg = f"Global compliance framework error(s): {', '.join(fw_err[:10])}."
                insufficient_reasons.append(msg)
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-GLOBAL-FRAMEWORKS",
                        name="Global Compliance Frameworks (E23)",
                        mandatory=True,
                        status=GateStatus.INSUFFICIENT,
                        decision_impact=ReleaseDecision.INSUFFICIENT_EVIDENCE,
                        evidence_state=EvidenceState.ERROR,
                        reasons=[msg],
                        blocking_item_ids=fw_err,
                    )
                )

        # Gate 8: Risk Assessment (WO-12 E24)
        if risk_report is not None:
            if risk_report.evidence_state == EvidenceState.ERROR:
                msg = "Financial & operational risk assessment (E24) returned Error."
                insufficient_reasons.append(msg)
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-RISK-E24",
                        name="Financial & Operational Risk (E24)",
                        mandatory=True,
                        status=GateStatus.INSUFFICIENT,
                        decision_impact=ReleaseDecision.INSUFFICIENT_EVIDENCE,
                        evidence_state=EvidenceState.ERROR,
                        reasons=[msg],
                        blocking_item_ids=["E24"],
                    )
                )
            elif risk_report.evidence_state == EvidenceState.NOT_VERIFIED:
                msg = "Financial & operational risk assessment (E24) is Not Verified."
                conditional_reasons.append(msg)
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-RISK-E24",
                        name="Financial & Operational Risk (E24)",
                        mandatory=False,
                        status=GateStatus.CONDITIONAL,
                        decision_impact=ReleaseDecision.CONDITIONALLY_READY,
                        evidence_state=EvidenceState.NOT_VERIFIED,
                        reasons=[msg],
                    )
                )
            else:
                gate_breakdown.append(
                    GateEvaluationResult(
                        gate_id="G-RISK-E24",
                        name="Financial & Operational Risk (E24)",
                        mandatory=False,
                        status=GateStatus.PASS,
                        decision_impact=ReleaseDecision.READY,
                        evidence_state=EvidenceState.PASS,
                        reasons=[
                            f"E24 scenario risk evaluated ({len(risk_report.scenarios)} scenario(s), "
                            "statutory ceilings excluded from expected loss)."
                        ],
                    )
                )

        # Gate 9: Custom Declarative Policy-as-Code Rules
        for rule in active_policy.rules:
            gate_res = cls._evaluate_custom_rule(
                rule=rule,
                all_findings=all_findings,
                active_fail_findings=active_fail_findings,
                engine_states=engine_states,
                assessed_norm=assessed_norm,
                dpdp_report=dpdp_report,
                check_finding_waiver=_check_waivers_for_finding,
                check_rule_waiver=_check_waivers_for_rule,
            )
            gate_breakdown.append(gate_res)
            if gate_res.decision_impact == ReleaseDecision.BLOCKED:
                blocking_reasons.extend(gate_res.reasons)
            elif gate_res.decision_impact == ReleaseDecision.INSUFFICIENT_EVIDENCE:
                insufficient_reasons.extend(gate_res.reasons)
            elif gate_res.decision_impact == ReleaseDecision.CONDITIONALLY_READY:
                conditional_reasons.extend(gate_res.reasons)

        # Gate 10: Advisory findings / potential gaps / non-mandatory engine gaps
        adv_reasons: list[str] = list(advisory_exceeded)
        non_mandatory_open = [
            f
            for f in active_fail_findings
            if f.severity.value not in mandatory_sev_values
            and not any(wf.finding_id == f.finding_id for wf, _ in waived_findings)
        ]
        if non_mandatory_open:
            adv_reasons.append(
                f"{len(non_mandatory_open)} non-blocking Medium/Low/Info finding(s) remain open."
            )
        if potential_gap_findings:
            adv_reasons.append(
                f"{len(potential_gap_findings)} Potential Gap finding(s) require manual/runtime corroboration."
            )
        non_mand_missing = [e for e in missing_engines if e not in active_policy.mandatory_engines]
        if non_mand_missing:
            adv_reasons.append(
                f"Optional/additional engine(s) not verified: {', '.join(non_mand_missing)}."
            )

        if adv_reasons:
            conditional_reasons.extend(adv_reasons)
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-ADVISORY-CONDITIONS",
                    name="Advisory Findings & Corroboration Conditions",
                    mandatory=False,
                    status=GateStatus.CONDITIONAL,
                    decision_impact=ReleaseDecision.CONDITIONALLY_READY,
                    evidence_state=EvidenceState.POTENTIAL_GAP
                    if potential_gap_findings
                    else EvidenceState.PASS,
                    reasons=adv_reasons,
                    blocking_item_ids=[f.finding_id for f in non_mandatory_open + potential_gap_findings],
                )
            )
        else:
            gate_breakdown.append(
                GateEvaluationResult(
                    gate_id="G-ADVISORY-CONDITIONS",
                    name="Advisory Findings & Corroboration Conditions",
                    mandatory=False,
                    status=GateStatus.PASS,
                    decision_impact=ReleaseDecision.READY,
                    evidence_state=EvidenceState.PASS,
                    reasons=["No open advisory findings or uncorroborated potential gaps."],
                )
            )

        # Final deterministic lattice decision (NO averaging!)
        impacts = {g.decision_impact for g in gate_breakdown}
        if ReleaseDecision.BLOCKED in impacts:
            final_decision = ReleaseDecision.BLOCKED
        elif ReleaseDecision.INSUFFICIENT_EVIDENCE in impacts:
            final_decision = ReleaseDecision.INSUFFICIENT_EVIDENCE
        elif ReleaseDecision.CONDITIONALLY_READY in impacts:
            final_decision = ReleaseDecision.CONDITIONALLY_READY
        else:
            final_decision = ReleaseDecision.READY

        # Always compute explicit coverage_limitations
        raw_limitations: list[str] = [
            f"Assessment covers only verified engines within declared scope(s): {', '.join(assessed_norm) or 'NONE'}."
        ]
        if missing_engines:
            raw_limitations.append(
                f"Engines missing or Not Verified (do not imply absence of vulnerabilities): {', '.join(missing_engines)}."
            )
        if errored_engines:
            raw_limitations.append(
                f"Engines that returned Error (never treated as Pass): {', '.join(errored_engines)}."
            )
        if dpdp_report is not None:
            raw_limitations.extend(dpdp_report.coverage_limitations)
        if frameworks_report is not None:
            raw_limitations.extend(frameworks_report.global_coverage_limitations)
        if risk_report is not None:
            raw_limitations.extend(risk_report.coverage_limitations)
        if waivers_rejected:
            raw_limitations.append(
                f"{len(waivers_rejected)} waiver(s) were rejected (expired, unapproved, or self-waived)."
            )
        if declared_score_percent is not None:
            raw_limitations.append(
                f"Aggregate check score ({declared_score_percent:.2f}%) is informational only and never overrides mandatory gates."
            )
        raw_limitations.extend(extra_coverage_limitations)
        coverage_limitations = _dedupe_preserve_order(raw_limitations)

        payload_for_digest = {
            "decision": final_decision.value,
            "organization_id": organization_id,
            "project_id": project_id,
            "scan_id": scan_id,
            "repo_revision": repo_revision,
            "policy_digest_sha256": active_policy.digest_sha256(),
            "assessed_scopes": assessed_norm,
            "mandatory_scopes": active_policy.mandatory_scopes,
            "unverified_scopes": sorted(set(unverified_scopes)),
            "missing_engines": missing_engines,
            "errored_engines": errored_engines,
            "gate_breakdown": [g.model_dump(mode="json") for g in gate_breakdown],
            "finding_counts": finding_counts,
        }
        decision_digest = sha256_hex(
            json.dumps(redact_payload(payload_for_digest), sort_keys=True, separators=(",", ":"))
        )

        return ReleaseGateResult(
            decision=final_decision,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            repo_revision=repo_revision,
            policy_id=active_policy.policy_id,
            policy_version=active_policy.version,
            policy_digest_sha256=active_policy.digest_sha256(),
            evaluated_at=eval_time,
            assessed_scopes=assessed_norm,
            mandatory_scopes=list(active_policy.mandatory_scopes),
            unverified_scopes=sorted(set(unverified_scopes)),
            missing_engines=missing_engines,
            errored_engines=errored_engines,
            coverage_limitations=coverage_limitations,
            gate_breakdown=gate_breakdown,
            finding_counts=finding_counts,
            waivers_applied=list(waivers_applied.values()),
            waivers_rejected=list(waivers_rejected.values()),
            blocking_reasons=_dedupe_preserve_order(blocking_reasons),
            insufficient_reasons=_dedupe_preserve_order(insufficient_reasons),
            conditional_reasons=_dedupe_preserve_order(conditional_reasons),
            declared_score_percent=declared_score_percent,
            decision_digest_sha256=decision_digest,
        )

    @staticmethod
    def _evaluate_custom_rule(
        *,
        rule: PolicyRule,
        all_findings: list[CanonicalFinding],
        active_fail_findings: list[CanonicalFinding],
        engine_states: dict[str, list[EngineAssessmentInput]],
        assessed_norm: list[str],
        dpdp_report: DpdpAssessmentReport | None,
        check_finding_waiver: Any,
        check_rule_waiver: Any,
    ) -> GateEvaluationResult:
        gate_id = f"G-POLICY-{rule.rule_id}"
        fail_impact = (
            ReleaseDecision.BLOCKED
            if rule.mandatory
            else ReleaseDecision.CONDITIONALLY_READY
        )
        fail_status = GateStatus.FAIL if rule.mandatory else GateStatus.CONDITIONAL

        if rule.rule_type == PolicyRuleType.MAX_FINDINGS_BY_SEVERITY:
            target_sevs = set(rule.severities) or {Severity.CRITICAL, Severity.HIGH}
            matching = [
                f
                for f in active_fail_findings
                if f.severity in target_sevs and check_finding_waiver(f) is None
            ]
            if len(matching) > rule.max_allowed:
                waiver = check_rule_waiver(rule.rule_id, allow_waiver=rule.allow_waiver)
                if waiver is not None:
                    return GateEvaluationResult(
                        gate_id=gate_id,
                        name=rule.name,
                        mandatory=rule.mandatory,
                        status=GateStatus.WAIVED,
                        decision_impact=ReleaseDecision.CONDITIONALLY_READY,
                        evidence_state=EvidenceState.FAIL,
                        reasons=[f"Policy rule '{rule.rule_id}' waived by {waiver.waiver_id}."],
                        waiver_ids=[waiver.waiver_id],
                    )
                return GateEvaluationResult(
                    gate_id=gate_id,
                    name=rule.name,
                    mandatory=rule.mandatory,
                    status=fail_status,
                    decision_impact=fail_impact,
                    evidence_state=EvidenceState.FAIL,
                    reasons=[
                        f"Policy rule '{rule.rule_id}': {len(matching)} finding(s) exceed max_allowed={rule.max_allowed}."
                    ],
                    blocking_item_ids=[f.finding_id for f in matching],
                )

        elif rule.rule_type == PolicyRuleType.REQUIRE_ENGINE:
            missing_or_bad = []
            has_error = False
            for eid in rule.required_engines:
                recs = engine_states.get(eid, [])
                if not recs:
                    missing_or_bad.append(eid)
                    continue
                states = {r.evidence_state for r in recs}
                if EvidenceState.ERROR in states:
                    has_error = True
                    missing_or_bad.append(eid)
                elif EvidenceState.NOT_VERIFIED in states and EvidenceState.PASS not in states:
                    missing_or_bad.append(eid)
            if missing_or_bad:
                return GateEvaluationResult(
                    gate_id=gate_id,
                    name=rule.name,
                    mandatory=rule.mandatory,
                    status=GateStatus.INSUFFICIENT,
                    decision_impact=ReleaseDecision.INSUFFICIENT_EVIDENCE,
                    evidence_state=EvidenceState.ERROR if has_error else EvidenceState.NOT_VERIFIED,
                    reasons=[
                        f"Policy rule '{rule.rule_id}': required engine(s) missing/unverified/errored: {', '.join(missing_or_bad)}."
                    ],
                    blocking_item_ids=missing_or_bad,
                )

        elif rule.rule_type == PolicyRuleType.BLOCK_CATEGORY:
            blocked_cats = {c.strip().lower() for c in rule.blocked_categories}
            blocked_states = set(rule.blocked_states)
            matched = [
                f
                for f in all_findings
                if f.validation_state != FindingLifecycleState.VERIFIED_FIXED
                and f.category.strip().lower() in blocked_cats
                and f.evidence_state in blocked_states
                and check_finding_waiver(f) is None
            ]
            if matched:
                waiver = check_rule_waiver(rule.rule_id, allow_waiver=rule.allow_waiver)
                if waiver is not None:
                    return GateEvaluationResult(
                        gate_id=gate_id,
                        name=rule.name,
                        mandatory=rule.mandatory,
                        status=GateStatus.WAIVED,
                        decision_impact=ReleaseDecision.CONDITIONALLY_READY,
                        evidence_state=EvidenceState.FAIL,
                        reasons=[f"Policy rule '{rule.rule_id}' waived by {waiver.waiver_id}."],
                        waiver_ids=[waiver.waiver_id],
                    )
                return GateEvaluationResult(
                    gate_id=gate_id,
                    name=rule.name,
                    mandatory=rule.mandatory,
                    status=fail_status,
                    decision_impact=fail_impact,
                    evidence_state=EvidenceState.FAIL,
                    reasons=[
                        f"Policy rule '{rule.rule_id}': {len(matched)} finding(s) in blocked category {sorted(blocked_cats)}."
                    ],
                    blocking_item_ids=[f.finding_id for f in matched],
                )

        elif rule.rule_type == PolicyRuleType.REQUIRE_SCOPE_VERIFIED:
            missing_scopes = [
                s.strip().upper()
                for s in rule.required_scopes
                if s.strip().upper() not in assessed_norm
            ]
            if missing_scopes:
                return GateEvaluationResult(
                    gate_id=gate_id,
                    name=rule.name,
                    mandatory=rule.mandatory,
                    status=GateStatus.INSUFFICIENT,
                    decision_impact=ReleaseDecision.INSUFFICIENT_EVIDENCE,
                    evidence_state=EvidenceState.NOT_VERIFIED,
                    reasons=[
                        f"Policy rule '{rule.rule_id}': scope(s) unverified: {', '.join(missing_scopes)}."
                    ],
                    blocking_item_ids=missing_scopes,
                )

        elif rule.rule_type == PolicyRuleType.REQUIRE_PROVENANCE:
            incomplete = [f.finding_id for f in all_findings if not f.provenance.is_complete()]
            if incomplete:
                return GateEvaluationResult(
                    gate_id=gate_id,
                    name=rule.name,
                    mandatory=rule.mandatory,
                    status=GateStatus.INSUFFICIENT,
                    decision_impact=ReleaseDecision.INSUFFICIENT_EVIDENCE,
                    evidence_state=EvidenceState.NOT_VERIFIED,
                    reasons=[f"Policy rule '{rule.rule_id}': incomplete provenance on {len(incomplete)} finding(s)."],
                    blocking_item_ids=incomplete,
                )

        elif rule.rule_type == PolicyRuleType.BLOCK_DPDP_FAILURES and dpdp_report is not None:
            failed_ctrls = [
                c.control_id
                for c in dpdp_report.controls
                if c.evidence_state == EvidenceState.FAIL
            ]
            if failed_ctrls:
                return GateEvaluationResult(
                    gate_id=gate_id,
                    name=rule.name,
                    mandatory=rule.mandatory,
                    status=fail_status,
                    decision_impact=fail_impact,
                    evidence_state=EvidenceState.FAIL,
                    reasons=[
                        f"Policy rule '{rule.rule_id}': DPDP control failures {', '.join(failed_ctrls)}."
                    ],
                    blocking_item_ids=failed_ctrls,
                )

        elif rule.rule_type == PolicyRuleType.REQUIRE_BUILD_PASS:
            e03 = engine_states.get("E03", [])
            if any(r.evidence_state == EvidenceState.FAIL or r.build_passed is False for r in e03):
                return GateEvaluationResult(
                    gate_id=gate_id,
                    name=rule.name,
                    mandatory=rule.mandatory,
                    status=fail_status,
                    decision_impact=fail_impact,
                    evidence_state=EvidenceState.FAIL,
                    reasons=[f"Policy rule '{rule.rule_id}': E03 build failed."],
                    blocking_item_ids=["E03"],
                )

        elif rule.rule_type == PolicyRuleType.REQUIRE_TESTS_PASS:
            e05 = engine_states.get("E05", [])
            if any(r.evidence_state == EvidenceState.FAIL or r.tests_passed is False for r in e05):
                return GateEvaluationResult(
                    gate_id=gate_id,
                    name=rule.name,
                    mandatory=rule.mandatory,
                    status=fail_status,
                    decision_impact=fail_impact,
                    evidence_state=EvidenceState.FAIL,
                    reasons=[f"Policy rule '{rule.rule_id}': E05 functional tests failed."],
                    blocking_item_ids=["E05"],
                )

        return GateEvaluationResult(
            gate_id=gate_id,
            name=rule.name,
            mandatory=rule.mandatory,
            status=GateStatus.PASS,
            decision_impact=ReleaseDecision.READY,
            evidence_state=EvidenceState.PASS,
            reasons=[f"Policy rule '{rule.rule_id}' satisfied."],
        )


def evaluate_release_gates(**kwargs: Any) -> ReleaseGateResult:
    """Convenience functional wrapper around ReleaseGateEvaluator.evaluate."""
    return ReleaseGateEvaluator.evaluate(**kwargs)
