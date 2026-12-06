"""Global security and privacy frameworks mapping & evaluator (WO-11 / E23)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.compliance.dpdp import (
    FindingClassification,
    MANDATORY_COVERAGE_DISCLAIMER,
    assert_no_prohibited_claims,
)
from app.compliance.policy_packs import (
    AuthoritativeSourceCitation,
    GlobalFrameworksPolicyPack,
    load_global_frameworks_pack,
)
from app.evidence.schemas import EvidenceState, sha256_hex


class FrameworkControlEvaluation(BaseModel):
    """Evaluated status for a single control within a §20 global framework."""

    model_config = ConfigDict(extra="forbid")

    framework_id: str
    control_id: str
    title: str
    control_nature: str
    evidence_state: EvidenceState
    classification: FindingClassification | None = None
    legal_review_required: bool
    mapped_security_controls: list[str]
    mapped_dpdp_controls: list[str]
    coverage_scope: str
    coverage_limitation: str
    rationale: str
    source_citation: AuthoritativeSourceCitation
    evidence_refs: list[str] = Field(default_factory=list)


class FrameworkSummary(BaseModel):
    """Per-framework summary preserving honest coverage limitations."""

    model_config = ConfigDict(extra="forbid")

    framework_id: str
    name: str
    version: str
    issuing_body: str
    jurisdiction: str
    authoritative_url: str
    coverage_limitations: str
    total_controls: int
    state_counts: dict[str, int]
    controls: list[FrameworkControlEvaluation]


class FrameworksAssessmentReport(BaseModel):
    """Complete E23 cross-framework compliance assessment report."""

    model_config = ConfigDict(extra="forbid")

    engine_id: str = "E23"
    pack_id: str
    pack_version: str
    pack_digest_sha256: str
    disclaimer: str = MANDATORY_COVERAGE_DISCLAIMER
    global_coverage_limitations: list[str]
    frameworks: list[FrameworkSummary]


def map_security_control_to_frameworks(
    security_control_id: str,
    pack: GlobalFrameworksPolicyPack | None = None,
    policies_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Return every global framework control mapped to a given SEC-xxx ID with authoritative source."""
    resolved = pack or load_global_frameworks_pack(policies_dir=policies_dir)
    matches: list[dict[str, Any]] = []
    for fw in resolved.frameworks:
        for ctrl in fw.controls:
            if security_control_id in ctrl.mapped_security_controls:
                matches.append(
                    {
                        "framework_id": fw.framework_id,
                        "framework_version": fw.version,
                        "control_id": ctrl.control_id,
                        "title": ctrl.title,
                        "source_citation": ctrl.source_citation.model_dump(mode="json"),
                    }
                )
    return matches


def map_dpdp_control_to_frameworks(
    dpdp_control_id: str,
    pack: GlobalFrameworksPolicyPack | None = None,
    policies_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Return every global framework control cross-mapped to a given DPDP-xxx ID."""
    resolved = pack or load_global_frameworks_pack(policies_dir=policies_dir)
    matches: list[dict[str, Any]] = []
    for fw in resolved.frameworks:
        for ctrl in fw.controls:
            if dpdp_control_id in ctrl.mapped_dpdp_controls:
                matches.append(
                    {
                        "framework_id": fw.framework_id,
                        "framework_version": fw.version,
                        "control_id": ctrl.control_id,
                        "title": ctrl.title,
                        "source_citation": ctrl.source_citation.model_dump(mode="json"),
                    }
                )
    return matches


def evaluate_global_frameworks(
    *,
    security_findings: list[dict[str, Any]] | None = None,
    verified_security_controls: set[str] | None = None,
    organizational_attestations: dict[str, bool] | None = None,
    framework_filter: set[str] | None = None,
    scope_note: str | None = None,
    policies_dir: Path | None = None,
) -> FrameworksAssessmentReport:
    """Evaluate all §20 frameworks from mapped technical findings and attestations."""
    pack = load_global_frameworks_pack(policies_dir=policies_dir)
    findings = security_findings or []
    verified_sec = verified_security_controls or set()
    org_attest = organizational_attestations or {}

    findings_by_sec: dict[str, list[dict[str, Any]]] = {}
    errors_by_sec: dict[str, list[dict[str, Any]]] = {}
    for item in findings:
        sec_ids = item.get("security_controls") or []
        if item.get("security_control_id"):
            sec_ids = [*sec_ids, item["security_control_id"]]
        if item.get("control_id") and str(item["control_id"]).startswith("SEC-"):
            sec_ids = [*sec_ids, item["control_id"]]

        ev_state = str(item.get("evidence_state", "")).strip()
        is_error = ev_state == EvidenceState.ERROR.value or str(item.get("status", "")).upper() in {
            "ERROR",
            "TIMEOUT",
        }
        target = errors_by_sec if is_error else findings_by_sec
        for sid in sec_ids:
            target.setdefault(str(sid), []).append(item)

    pack_digest = sha256_hex(pack.model_dump_json())
    framework_summaries: list[FrameworkSummary] = []

    for fw in pack.frameworks:
        if framework_filter and fw.framework_id not in framework_filter:
            continue

        evaluated_controls: list[FrameworkControlEvaluation] = []
        state_counts: dict[str, int] = {state.value: 0 for state in EvidenceState}

        for ctrl in fw.controls:
            matched_findings: list[dict[str, Any]] = []
            matched_errors: list[dict[str, Any]] = []
            for sid in ctrl.mapped_security_controls:
                matched_findings.extend(findings_by_sec.get(sid, []))
                matched_errors.extend(errors_by_sec.get(sid, []))

            evidence_refs = [
                str(f.get("finding_id") or f.get("id") or f.get("title") or "finding")
                for f in (matched_findings + matched_errors)
            ]

            if matched_errors:
                ev_state = EvidenceState.ERROR
                classification: FindingClassification | None = None
                legal_review_required = False
                rationale = (
                    f"Mapped security evaluation encountered {len(matched_errors)} engine error(s); "
                    "unavailable or failed engines never yield Pass."
                )
            elif matched_findings:
                ev_state = EvidenceState.FAIL
                classification = FindingClassification.TECHNICAL_VULNERABILITY
                legal_review_required = fw.framework_id in {
                    "CERT-IN",
                    "GDPR",
                    "PCI-DSS",
                    "HIPAA",
                    "CCPA-CPRA",
                }
                rationale = (
                    f"Detected {len(matched_findings)} mapped technical finding(s) affecting "
                    f"{ctrl.control_id}."
                )
            elif ctrl.control_nature == "organizational" and not org_attest.get(ctrl.control_id, False):
                ev_state = EvidenceState.NOT_VERIFIED
                classification = FindingClassification.UNVERIFIED_ORGANIZATIONAL_OBLIGATION
                legal_review_required = True
                rationale = (
                    f"Organizational obligation ({ctrl.control_id}) requires documented operational "
                    "or legal attestation; automated inspection cannot establish Pass."
                )
            elif ctrl.control_nature == "hybrid" and not org_attest.get(ctrl.control_id, False):
                ev_state = EvidenceState.NOT_VERIFIED
                classification = FindingClassification.UNVERIFIED_ORGANIZATIONAL_OBLIGATION
                legal_review_required = True
                rationale = (
                    f"Hybrid control ({ctrl.control_id}) requires organizational/infrastructure "
                    "attestation beyond static repository checks."
                )
            elif ctrl.mapped_security_controls and all(
                sid in verified_sec for sid in ctrl.mapped_security_controls
            ):
                ev_state = EvidenceState.PASS
                classification = None
                legal_review_required = False
                rationale = (
                    f"Verified technical evidence recorded within assessed scope for "
                    f"{', '.join(ctrl.mapped_security_controls)}."
                )
            elif org_attest.get(ctrl.control_id, False) and not ctrl.mapped_security_controls:
                ev_state = EvidenceState.PASS
                classification = None
                legal_review_required = False
                rationale = f"Verified organizational attestation recorded for {ctrl.control_id}."
            else:
                ev_state = EvidenceState.NOT_VERIFIED
                classification = None
                legal_review_required = False
                rationale = (
                    f"Insufficient verified evidence for {ctrl.control_id}; unknown never equals Pass."
                )

            state_counts[ev_state.value] += 1
            evaluated_controls.append(
                FrameworkControlEvaluation(
                    framework_id=fw.framework_id,
                    control_id=ctrl.control_id,
                    title=ctrl.title,
                    control_nature=ctrl.control_nature,
                    evidence_state=ev_state,
                    classification=classification,
                    legal_review_required=legal_review_required,
                    mapped_security_controls=list(ctrl.mapped_security_controls),
                    mapped_dpdp_controls=list(ctrl.mapped_dpdp_controls),
                    coverage_scope=ctrl.coverage_scope,
                    coverage_limitation=ctrl.coverage_limitation,
                    rationale=rationale,
                    source_citation=ctrl.source_citation,
                    evidence_refs=evidence_refs,
                )
            )

        framework_summaries.append(
            FrameworkSummary(
                framework_id=fw.framework_id,
                name=fw.name,
                version=fw.version,
                issuing_body=fw.issuing_body,
                jurisdiction=fw.jurisdiction,
                authoritative_url=fw.authoritative_url,
                coverage_limitations=fw.coverage_limitations,
                total_controls=len(evaluated_controls),
                state_counts=state_counts,
                controls=evaluated_controls,
            )
        )

    global_limitations = list(pack.global_coverage_limitations)
    if scope_note:
        global_limitations.append(scope_note)

    report = FrameworksAssessmentReport(
        pack_id=pack.pack_id,
        pack_version=pack.version,
        pack_digest_sha256=pack_digest,
        global_coverage_limitations=global_limitations,
        frameworks=framework_summaries,
    )
    assert_no_prohibited_claims(report.model_dump(mode="json"))
    return report
