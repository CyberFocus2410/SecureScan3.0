"""Comprehensive tests for WO-11: DPDP India & Global Compliance (E22, E23)."""
from __future__ import annotations

import json
import shutil
from datetime import date
from pathlib import Path

import pytest

from app.compliance import (
    FindingClassification,
    LegalDetermination,
    MANDATORY_PENALTY_CAVEAT,
    PolicyPackSignatureError,
    ProhibitedComplianceClaimError,
    assert_no_prohibited_claims,
    evaluate_commencement_schedule,
    evaluate_dpdp_controls,
    evaluate_global_frameworks,
    load_dpdp_policy_pack,
    load_global_frameworks_pack,
    map_dpdp_control_to_frameworks,
    map_security_control_to_frameworks,
    verify_all_policy_packs,
)
from app.compliance.policy_packs import compute_canonical_json_sha256, compute_file_sha256
from app.core.errors import PolicyLoadError
from app.evidence.schemas import EvidenceState
from app.schemas.enums import EffectiveDateStatus

pytestmark = pytest.mark.compliance

REPO_POLICIES_DIR = Path(__file__).resolve().parents[3] / "policies"

EXPECTED_SEC19_MODULES = {
    "DPDP-MOD-A",
    "DPDP-MOD-B",
    "DPDP-MOD-C",
    "DPDP-MOD-D",
    "DPDP-MOD-E",
    "DPDP-MOD-F",
    "DPDP-MOD-G",
    "DPDP-MOD-H",
    "DPDP-MOD-I",
    "DPDP-MOD-J",
}

EXPECTED_SEC20_FRAMEWORKS = {
    "CERT-IN",
    "OWASP-ASVS",
    "OWASP-TOP10",
    "OWASP-API-TOP10",
    "OWASP-LLM-TOP10",
    "GDPR",
    "ISO-27001",
    "SOC-2",
    "NIST-CSF",
    "PCI-DSS",
    "HIPAA",
    "CCPA-CPRA",
}


def _copy_policies(tmp_path: Path) -> Path:
    dest = tmp_path / "policies"
    shutil.copytree(REPO_POLICIES_DIR, dest)
    return dest


def test_all_policy_packs_verify_and_cite_versioned_authoritative_sources():
    """100% of controls across all policy packs must cite a versioned authoritative source."""
    verified = verify_all_policy_packs(REPO_POLICIES_DIR)
    assert set(verified.keys()) == {"dpdp_india_v1.json", "global_frameworks_v1.json"}

    dpdp_pack = load_dpdp_policy_pack(REPO_POLICIES_DIR)
    assert {m.module_id for m in dpdp_pack.modules} == EXPECTED_SEC19_MODULES
    assert len(dpdp_pack.controls) >= 18
    for phase in dpdp_pack.commencement_phases:
        assert phase.source_citation.version
        assert phase.source_citation.url.startswith("https://")
    for penalty in dpdp_pack.statutory_penalties:
        assert penalty.source_citation.version
        assert penalty.mandatory_caveat == MANDATORY_PENALTY_CAVEAT
    for ctrl in dpdp_pack.controls:
        assert ctrl.source_citation.document
        assert ctrl.source_citation.version
        assert ctrl.source_citation.clause
        assert ctrl.source_citation.url.startswith("https://")

    fw_pack = load_global_frameworks_pack(REPO_POLICIES_DIR)
    assert {fw.framework_id for fw in fw_pack.frameworks} == EXPECTED_SEC20_FRAMEWORKS
    for fw in fw_pack.frameworks:
        assert fw.version
        assert fw.coverage_limitations
        assert len(fw.controls) >= 3
        for ctrl in fw.controls:
            assert ctrl.source_citation.document
            assert ctrl.source_citation.version
            assert ctrl.source_citation.clause
            assert ctrl.source_citation.url.startswith("https://")


def test_policy_pack_signature_fails_closed_on_tampering(tmp_path: Path):
    """Any modification to a signed pack or manifest must raise PolicyPackSignatureError."""
    policies_dir = _copy_policies(tmp_path)

    # 1. Tamper with dpdp_india_v1.json JSON content
    dpdp_path = policies_dir / "dpdp_india_v1.json"
    tampered = json.loads(dpdp_path.read_text(encoding="utf-8"))
    tampered["controls"][0]["title"] = "Tampered Control Title"
    dpdp_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")

    with pytest.raises(PolicyPackSignatureError, match="SHA-256 mismatch"):
        load_dpdp_policy_pack(policies_dir)

    # 2. Tamper with global_frameworks_v1.json via trailing byte modification
    policies_dir_2 = _copy_policies(tmp_path / "case2")
    fw_path = policies_dir_2 / "global_frameworks_v1.json"
    fw_path.write_bytes(fw_path.read_bytes() + b" ")
    with pytest.raises(PolicyPackSignatureError, match="SHA-256 mismatch"):
        load_global_frameworks_pack(policies_dir_2)

    # 3. Missing manifest fails closed
    policies_dir_3 = _copy_policies(tmp_path / "case3")
    (policies_dir_3 / "manifest.json").unlink()
    with pytest.raises(PolicyPackSignatureError, match="manifest not found"):
        verify_all_policy_packs(policies_dir_3)


def test_unversioned_source_citation_rejected_even_if_resigned(tmp_path: Path):
    """Schema validation rejects placeholder/unversioned citations even with a matching manifest."""
    policies_dir = _copy_policies(tmp_path)
    dpdp_path = policies_dir / "dpdp_india_v1.json"
    data = json.loads(dpdp_path.read_text(encoding="utf-8"))
    data["controls"][0]["source_citation"]["version"] = "unversioned"
    raw = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    dpdp_path.write_bytes(raw)

    sha, size = compute_file_sha256(dpdp_path)
    canonical = compute_canonical_json_sha256(data)
    manifest_path = policies_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["packs"]["dpdp_india_v1.json"]["sha256"] = sha
    manifest["packs"]["dpdp_india_v1.json"]["canonical_sha256"] = canonical
    manifest["packs"]["dpdp_india_v1.json"]["byte_size"] = size
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    with pytest.raises(PolicyLoadError, match="non-placeholder"):
        load_dpdp_policy_pack(policies_dir)


def test_commencement_schedule_computed_from_as_of_date():
    """Verify phased commencement relative to 2026-12-06 and 2027-05-14."""
    # As of 2026-12-06: Phase 1 (2025-11-13) and Phase 2 (2026-11-13) are IN_FORCE; Phase 3 (2027-05-13) is UPCOMING.
    sched_2026 = evaluate_commencement_schedule(as_of_date=date(2026, 12, 6))
    phases_2026 = {p.phase_id: p for p in sched_2026.phases}
    assert phases_2026["phase_1"].status == EffectiveDateStatus.IN_FORCE
    assert phases_2026["phase_1"].effective_date == date(2025, 11, 13)
    assert phases_2026["phase_2"].status == EffectiveDateStatus.IN_FORCE
    assert phases_2026["phase_2"].effective_date == date(2026, 11, 13)
    assert "Rule 4" in phases_2026["phase_2"].rules_provisions
    assert phases_2026["phase_3"].status == EffectiveDateStatus.UPCOMING
    assert phases_2026["phase_3"].effective_date == date(2027, 5, 13)
    assert phases_2026["phase_3"].evidence_state == EvidenceState.UPCOMING

    # As of 2027-05-14: Phase 3 is also IN_FORCE.
    sched_2027 = evaluate_commencement_schedule(as_of_date="2027-05-14")
    phases_2027 = {p.phase_id: p for p in sched_2027.phases}
    assert phases_2027["phase_1"].status == EffectiveDateStatus.IN_FORCE
    assert phases_2027["phase_2"].status == EffectiveDateStatus.IN_FORCE
    assert phases_2027["phase_3"].status == EffectiveDateStatus.IN_FORCE


def test_dpdp_evaluation_distinguishes_upcoming_vs_in_force_and_classifications():
    """Verify WO-04 EvidenceStates, 4-way classification, and legal_review_required escalation."""
    # 1. On 2026-12-06: Phase 3 rules yield EvidenceState.UPCOMING; Phase 2 DPDP-019 is IN_FORCE.
    report_2026 = evaluate_dpdp_controls(
        as_of_date=date(2026, 12, 6),
        technical_findings=[
            {"finding_id": "F-1", "title": "SQL injection", "dpdp_controls": ["DPDP-006", "DPDP-018"]},
        ],
        observed_privacy_controls={"DPDP-019": False},
    )
    by_id_2026 = {c.control_id: c for c in report_2026.controls}
    assert by_id_2026["DPDP-006"].commencement_status == EffectiveDateStatus.UPCOMING
    assert by_id_2026["DPDP-006"].evidence_state == EvidenceState.UPCOMING
    assert by_id_2026["DPDP-006"].observation_classification == FindingClassification.TECHNICAL_VULNERABILITY
    assert by_id_2026["DPDP-006"].legal_review_required is True

    # Phase 2 Rule 4 (Consent Manager) is IN_FORCE on 2026-12-06 -> FAIL + missing_privacy_control
    assert by_id_2026["DPDP-019"].commencement_status == EffectiveDateStatus.IN_FORCE
    assert by_id_2026["DPDP-019"].evidence_state == EvidenceState.FAIL
    assert by_id_2026["DPDP-019"].classification == FindingClassification.MISSING_PRIVACY_CONTROL
    assert by_id_2026["DPDP-019"].legal_review_required is True

    # 2. On 2027-05-14: Phase 3 rules are IN_FORCE -> test all 4 classification types + Error + Not Applicable
    report_2027 = evaluate_dpdp_controls(
        as_of_date=date(2027, 5, 14),
        technical_findings=[
            {"finding_id": "F-SQLI", "title": "SQL injection", "dpdp_controls": ["DPDP-006"]},
            {"finding_id": "F-ERR", "title": "Scanner crash", "evidence_state": "Error", "dpdp_controls": ["DPDP-018"]},
        ],
        observed_privacy_controls={
            "DPDP-003": False,  # missing_privacy_control
            "DPDP-004": True,
        },
        verified_technical_controls={"DPDP-004"},
        legal_determinations={
            "DPDP-002": LegalDetermination(
                control_id="DPDP-002",
                established_failure=True,
                decided_by="Privacy Counsel",
                reference="LEGAL-MEMO-2027-01",
                notes="Notice omits itemized withdrawal link.",
            )
        },
        is_sdf=False,
        processes_children=False,
    )
    by_id_2027 = {c.control_id: c for c in report_2027.controls}

    # Technical vulnerability
    assert by_id_2027["DPDP-006"].evidence_state == EvidenceState.FAIL
    assert by_id_2027["DPDP-006"].classification == FindingClassification.TECHNICAL_VULNERABILITY
    assert by_id_2027["DPDP-006"].legal_review_required is True

    # Missing privacy control
    assert by_id_2027["DPDP-003"].evidence_state == EvidenceState.FAIL
    assert by_id_2027["DPDP-003"].classification == FindingClassification.MISSING_PRIVACY_CONTROL
    assert by_id_2027["DPDP-003"].legal_review_required is True

    # Unverified organizational obligation
    assert by_id_2027["DPDP-007"].evidence_state == EvidenceState.NOT_VERIFIED
    assert by_id_2027["DPDP-007"].classification == FindingClassification.UNVERIFIED_ORGANIZATIONAL_OBLIGATION
    assert by_id_2027["DPDP-007"].legal_review_required is True

    # Legally established failure (only via explicit LegalDetermination)
    assert by_id_2027["DPDP-002"].evidence_state == EvidenceState.FAIL
    assert by_id_2027["DPDP-002"].classification == FindingClassification.LEGALLY_ESTABLISHED_FAILURE
    assert by_id_2027["DPDP-002"].legal_review_required is True

    # Engine error maps to Error, never Pass
    assert by_id_2027["DPDP-018"].evidence_state == EvidenceState.ERROR
    assert by_id_2027["DPDP-018"].classification is None

    # Confirmed non-applicable controls
    assert by_id_2027["DPDP-013"].evidence_state == EvidenceState.NOT_APPLICABLE
    assert by_id_2027["DPDP-011"].evidence_state == EvidenceState.NOT_APPLICABLE

    # Verified clean technical control
    assert by_id_2027["DPDP-004"].evidence_state == EvidenceState.PASS
    assert by_id_2027["DPDP-004"].legal_review_required is False

    # Unknown technical control never yields Pass
    assert by_id_2027["DPDP-008"].evidence_state == EvidenceState.NOT_VERIFIED


def test_no_summed_or_predicted_penalties_and_prohibited_claims_rejected():
    """Statutory ceilings must never be summed or predicted; prohibited claims fail closed."""
    report = evaluate_dpdp_controls(as_of_date=date(2026, 12, 6))
    payload = report.model_dump(mode="json")
    serialized = json.dumps(payload)

    assert report.summation_prohibited is True
    assert report.prediction_prohibited is True
    assert report.predicted_fine is None
    assert report.penalty_caveat == MANDATORY_PENALTY_CAVEAT
    assert len(report.statutory_penalties) == 7

    for item in report.statutory_penalties:
        assert item.mandatory_caveat == MANDATORY_PENALTY_CAVEAT

    # Sum of numeric Schedule ceilings (250+200+200+150+50 crore = 8500000000 / 8500010000) must never appear
    assert "8500000000" not in serialized
    assert "8500010000" not in serialized
    assert "total_penalty" not in payload
    assert "sum_of_penalties" not in payload

    # Prohibited claims guard rejects certification / guarantee / predicted fine claims
    for bad_text in (
        "This system is certified under DPDP.",
        "The application is guaranteed compliant with GDPR.",
        "Scan proves 100% secure code.",
        "Predicted fine: INR 50 crore.",
    ):
        with pytest.raises(ProhibitedComplianceClaimError):
            assert_no_prohibited_claims(bad_text)


def test_global_frameworks_evaluation_and_cross_mapping():
    """Verify all 12 §20 frameworks evaluate honestly with coverage limitations surfaced."""
    report = evaluate_global_frameworks(
        security_findings=[
            {"finding_id": "SEC-FIND-1", "security_control_id": "SEC-011", "title": "SQL Injection"},
            {"finding_id": "SEC-ERR-1", "security_control_id": "SEC-001", "evidence_state": "Error"},
        ],
        verified_security_controls={"SEC-004", "SEC-010"},
    )
    assert len(report.frameworks) == 12
    assert len(report.global_coverage_limitations) >= 3
    assert report.disclaimer

    fw_map = {fw.framework_id: fw for fw in report.frameworks}
    assert set(fw_map.keys()) == EXPECTED_SEC20_FRAMEWORKS

    # Mapped SQLi (SEC-011) -> FAIL on OWASP-A05:2025, ASVS-V5.3.1, GDPR-ART32, PCIDSS-6.2
    asvs_ctrls = {c.control_id: c for c in fw_map["OWASP-ASVS"].controls}
    assert asvs_ctrls["ASVS-V5.3.1"].evidence_state == EvidenceState.FAIL
    assert asvs_ctrls["ASVS-V5.3.1"].classification == FindingClassification.TECHNICAL_VULNERABILITY

    # Mapped Error (SEC-001) -> ERROR (never Pass!)
    assert asvs_ctrls["ASVS-V3.1.1"].evidence_state == EvidenceState.ERROR

    # Verified technical controls without findings -> PASS within assessed scope
    api_ctrls = {c.control_id: c for c in fw_map["OWASP-API-TOP10"].controls}
    assert api_ctrls["API3:2023"].evidence_state == EvidenceState.PASS

    # Organizational control (CERTIN-02) without attestation -> NOT_VERIFIED
    certin_ctrls = {c.control_id: c for c in fw_map["CERT-IN"].controls}
    assert certin_ctrls["CERTIN-02"].evidence_state == EvidenceState.NOT_VERIFIED
    assert certin_ctrls["CERTIN-02"].classification == FindingClassification.UNVERIFIED_ORGANIZATIONAL_OBLIGATION
    assert certin_ctrls["CERTIN-02"].legal_review_required is True

    # Cross-mapping helpers return authoritative citations
    sec_mapped = map_security_control_to_frameworks("SEC-008")
    assert any(m["framework_id"] == "OWASP-API-TOP10" and m["control_id"] == "API1:2023" for m in sec_mapped)
    assert any(m["framework_id"] == "HIPAA" for m in sec_mapped)

    dpdp_mapped = map_dpdp_control_to_frameworks("DPDP-016")
    assert any(m["framework_id"] == "CERT-IN" for m in dpdp_mapped)
    assert any(m["framework_id"] == "ISO-27001" for m in dpdp_mapped)
