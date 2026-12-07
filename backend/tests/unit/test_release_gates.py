"""Unit tests for WO-15 Release Gate decisions and policy-as-code engine."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from app.compliance.dpdp import LegalDetermination, evaluate_dpdp_controls
from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.evidence.schemas import (
    AuthorizationMetadata,
    CanonicalFinding,
    CanonicalObservation,
    EvidenceReference,
    EvidenceState,
    FindingLifecycleState,
    FindingLocation,
    FindingProvenance,
    RemediationStatusRecord,
    sha256_hex,
)
from app.gateway.decisions import (
    CrossTenantEvidenceError,
    EngineAssessmentInput,
    GateStatus,
    ReleaseDecision,
    ReleaseGateEvaluator,
)
from app.gateway.policy_as_code import (
    PolicyRule,
    PolicyRuleType,
    PolicyValidationError,
    PolicyWaiver,
    ReleasePolicyPack,
    load_policy_file,
    load_policy_from_json,
    load_policy_from_yaml,
)
from app.risk.model import (
    AssetCriticality,
    FrequencySpec,
    LossMagnitudeSpec,
    PertRange,
    RiskScenarioInput,
    evaluate_risk_assessment,
)

pytestmark = pytest.mark.release_gates

_ORG_ID = "org-wo15-test"
_PROJ_ID = "proj-wo15-test"
_SCAN_ID = "scan-wo15-001"
_NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)


def _provenance(engine_id: str = "E06") -> FindingProvenance:
    return FindingProvenance(
        engine_id=engine_id,
        tool_version="1.102.0",
        repo_revision="a" * 40,
        environment="isolated-docker",
        scope="full",
        digest=sha256_hex(f"{engine_id}-prov"),
        validation_method="automated_adapter",
    )


def _finding(
    *,
    severity: Severity = Severity.HIGH,
    evidence_state: EvidenceState = EvidenceState.FAIL,
    validation_state: FindingLifecycleState = FindingLifecycleState.DISCOVERED,
    engine_id: str = "E06",
    rule_id: str = "CWE-89",
    canonical_rule_id: str = "CWE-89",
    category: str = "sast",
    title: str = "SQL Injection in query builder",
    organization_id: str = _ORG_ID,
    project_id: str = _PROJ_ID,
    proposed_by: str | None = None,
    actor_id: str | None = None,
) -> CanonicalFinding:
    fid = str(uuid4())
    return CanonicalFinding(
        finding_id=fid,
        organization_id=organization_id,
        project_id=project_id,
        scan_id=_SCAN_ID,
        asset_id="repo-main",
        category=category,
        title=title,
        description=f"Detailed description for {rule_id}",
        severity=severity,
        confidence=Confidence.HIGH,
        evidence_state=evidence_state,
        validation_state=validation_state,
        engine_id=engine_id,
        engine_version="1.102.0",
        rule_id=rule_id,
        canonical_rule_id=canonical_rule_id,
        location=FindingLocation(file_path="backend/app/db.py", start_line=42, end_line=45),
        evidence_references=[
            EvidenceReference(
                evidence_id=f"ev-{fid[:8]}",
                storage_uri=f"local://evidence/{fid}.json",
                artifact_digest_sha256=sha256_hex(fid),
                tier=EvidenceTier.E1_SOURCE_CODE,
            )
        ],
        provenance=_provenance(engine_id),
        authorization=AuthorizationMetadata(
            organization_id=organization_id,
            project_id=project_id,
            actor_id=actor_id,
        ),
        remediation_status=RemediationStatusRecord(
            status="verified_fixed"
            if validation_state == FindingLifecycleState.VERIFIED_FIXED
            else "open",
            proposed_by=proposed_by,
        ),
        fingerprint=sha256_hex(f"{fid}:{rule_id}"),
    )


def _passing_mandatory_engines() -> list[EngineAssessmentInput]:
    return [
        EngineAssessmentInput(
            engine_id="E03", tool_name="build-diagnostics", evidence_state=EvidenceState.PASS, build_passed=True
        ),
        EngineAssessmentInput(
            engine_id="E05", tool_name="pytest", evidence_state=EvidenceState.PASS, tests_passed=True
        ),
        EngineAssessmentInput(
            engine_id="E06", tool_name="semgrep", evidence_state=EvidenceState.PASS
        ),
        EngineAssessmentInput(
            engine_id="E10", tool_name="gitleaks", evidence_state=EvidenceState.PASS
        ),
        EngineAssessmentInput(
            engine_id="E11", tool_name="osv-scanner", evidence_state=EvidenceState.PASS
        ),
    ]


def test_ready_within_assessed_scope_when_all_mandatory_gates_pass():
    """All mandatory engines PASS with zero active findings -> Ready within assessed scope."""
    verified_fixed = _finding(
        severity=Severity.HIGH,
        evidence_state=EvidenceState.FAIL,
        validation_state=FindingLifecycleState.VERIFIED_FIXED,
    )
    result = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        repo_revision="a" * 40,
        assessed_scopes=["SECURITY"],
        findings=[verified_fixed],
        engine_results=_passing_mandatory_engines(),
        as_of_time=_NOW,
    )
    assert result.decision == ReleaseDecision.READY
    assert result.missing_engines == []
    assert result.errored_engines == []
    assert result.coverage_limitations
    assert len(result.gate_breakdown) >= 6
    assert all(g.status == GateStatus.PASS for g in result.gate_breakdown)


def test_master_plan_illustrative_case_mandatory_gate_never_averaged_away():
    """99% passing checks / 99.5% score CANNOT average away a single Critical/High or build blocker."""
    passing_checks = [
        _finding(
            severity=Severity.LOW,
            evidence_state=EvidenceState.PASS,
            rule_id=f"PASS-RULE-{i}",
            canonical_rule_id=f"PASS-RULE-{i}",
        )
        for i in range(99)
    ]
    single_critical = _finding(
        severity=Severity.CRITICAL,
        evidence_state=EvidenceState.FAIL,
        rule_id="CWE-89",
        canonical_rule_id="CWE-89",
    )
    result = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        assessed_scopes=["SECURITY"],
        findings=[*passing_checks, single_critical],
        engine_results=_passing_mandatory_engines(),
        declared_score_percent=99.0,
        as_of_time=_NOW,
    )
    assert result.decision == ReleaseDecision.BLOCKED
    assert result.averaging_prohibited is True
    assert result.declared_score_percent == 99.0
    crit_gate = next(g for g in result.gate_breakdown if g.gate_id == "G-SEC-CRIT-HIGH")
    assert crit_gate.status == GateStatus.FAIL
    assert single_critical.finding_id in crit_gate.blocking_item_ids


@pytest.mark.parametrize(
    "scenario,expected_decision",
    [
        ("build_fail", ReleaseDecision.BLOCKED),
        ("tests_fail", ReleaseDecision.BLOCKED),
        ("required_engine_error", ReleaseDecision.INSUFFICIENT_EVIDENCE),
        ("required_engine_not_verified", ReleaseDecision.INSUFFICIENT_EVIDENCE),
        ("required_engine_missing", ReleaseDecision.INSUFFICIENT_EVIDENCE),
        ("unverified_mandatory_scope", ReleaseDecision.INSUFFICIENT_EVIDENCE),
        ("medium_advisory_open", ReleaseDecision.CONDITIONALLY_READY),
        ("potential_gap_open", ReleaseDecision.CONDITIONALLY_READY),
        ("dpdp_fail_blocked", ReleaseDecision.BLOCKED),
        ("dpdp_upcoming_conditional", ReleaseDecision.CONDITIONALLY_READY),
    ],
)
def test_release_decision_matrix_all_four_outcomes(scenario: str, expected_decision: ReleaseDecision):
    """Matrix verification across all 4 ReleaseDecision values and mandatory triggers."""
    engines = _passing_mandatory_engines()
    findings: list[CanonicalFinding] = []
    assessed_scopes = ["SECURITY"]
    policy = ReleasePolicyPack()
    dpdp_report = None

    if scenario == "build_fail":
        engines[0] = EngineAssessmentInput(
            engine_id="E03", tool_name="build", evidence_state=EvidenceState.FAIL, build_passed=False
        )
    elif scenario == "tests_fail":
        engines[1] = EngineAssessmentInput(
            engine_id="E05", tool_name="pytest", evidence_state=EvidenceState.FAIL, tests_passed=False
        )
    elif scenario == "required_engine_error":
        engines[2] = EngineAssessmentInput(
            engine_id="E06", tool_name="semgrep", evidence_state=EvidenceState.ERROR, errors=["crash"]
        )
    elif scenario == "required_engine_not_verified":
        engines[3] = EngineAssessmentInput(
            engine_id="E10", tool_name="gitleaks", evidence_state=EvidenceState.NOT_VERIFIED
        )
    elif scenario == "required_engine_missing":
        engines = engines[:-1]  # E11 absent
    elif scenario == "unverified_mandatory_scope":
        policy = ReleasePolicyPack(mandatory_scopes=["SECURITY", "DPDP"])
    elif scenario == "medium_advisory_open":
        findings = [_finding(severity=Severity.MEDIUM, evidence_state=EvidenceState.FAIL)]
    elif scenario == "potential_gap_open":
        findings = [_finding(severity=Severity.HIGH, evidence_state=EvidenceState.POTENTIAL_GAP)]
    elif scenario == "dpdp_fail_blocked":
        assessed_scopes = ["SECURITY", "DPDP"]
        dpdp_report = evaluate_dpdp_controls(
            as_of_date=date(2026, 12, 7),
            technical_findings=[
                {
                    "finding_id": "f-dpdp-1",
                    "dpdp_control_id": "DPDP-019",
                    "evidence_state": EvidenceState.FAIL.value,
                }
            ],
        )
    elif scenario == "dpdp_upcoming_conditional":
        assessed_scopes = ["SECURITY", "DPDP"]
        dpdp_report = evaluate_dpdp_controls(
            as_of_date=date(2026, 12, 7),
            observed_privacy_controls={
                "DPDP-001": True,
                "DPDP-002": True,
                "DPDP-006": True,
                "DPDP-007": True,
                "DPDP-010": True,
            },
            verified_technical_controls={"DPDP-006", "DPDP-007", "DPDP-018"},
            organizational_attestations={"DPDP-018": True},
            is_sdf=False,
            processes_children=False,
        )

    result = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        assessed_scopes=assessed_scopes,
        findings=findings,
        engine_results=engines,
        dpdp_report=dpdp_report,
        policy=policy,
        as_of_time=_NOW,
        declared_score_percent=99.0,
    )
    assert result.decision == expected_decision
    assert result.coverage_limitations
    assert result.gate_breakdown


def test_required_engine_error_can_block_when_policy_configured():
    """Required engine Error produces Insufficient evidence by default and Blocked when configured."""
    engines = _passing_mandatory_engines()
    engines[2] = EngineAssessmentInput(
        engine_id="E06", tool_name="semgrep", evidence_state=EvidenceState.ERROR, errors=["timeout"]
    )
    policy = ReleasePolicyPack(treat_required_engine_error_as="blocked")
    result = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        engine_results=engines,
        policy=policy,
        as_of_time=_NOW,
    )
    assert result.decision == ReleaseDecision.BLOCKED
    assert "E06" in result.errored_engines


def test_policy_as_code_yaml_json_and_custom_rules(tmp_path: Path):
    """Declarative YAML and JSON policy-as-code rules parse cleanly and enforce custom blockers."""
    yaml_policy = """
policy_id: enterprise-strict-policy
version: "2.1.0"
mandatory_engines: ["E03", "E05", "E06"]
mandatory_scopes: ["SECURITY"]
severity_thresholds:
  CRITICAL: 0
  HIGH: 0
  MEDIUM: 1
rules:
  - rule_id: NO_SECRETS_ALLOWED
    name: Block any active secret findings
    rule_type: block_category
    mandatory: true
    blocked_categories: ["secrets"]
    allow_waiver: false
  - rule_id: MAX_ONE_MEDIUM
    name: Cap open Medium findings at 1
    rule_type: max_findings_by_severity
    mandatory: true
    severities: ["MEDIUM"]
    max_allowed: 1
"""
    policy_path = tmp_path / "release_policy.yaml"
    policy_path.write_text(yaml_policy, encoding="utf-8")
    loaded = load_policy_file(policy_path)
    assert loaded.policy_id == "enterprise-strict-policy"

    # Round-trip via JSON loader as well
    json_loaded = load_policy_from_json(loaded.model_dump_json())
    assert json_loaded.digest_sha256() == loaded.digest_sha256()

    engines = [e for e in _passing_mandatory_engines() if e.engine_id in {"E03", "E05", "E06"}]
    secret_finding = _finding(
        severity=Severity.MEDIUM,
        category="secrets",
        rule_id="GITLEAKS-PAT",
        canonical_rule_id="SECRET-GITHUB-TOKEN",
    )
    res = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        findings=[secret_finding],
        engine_results=engines,
        policy=loaded,
        as_of_time=_NOW,
    )
    assert res.decision == ReleaseDecision.BLOCKED
    gate = next(g for g in res.gate_breakdown if g.gate_id == "G-POLICY-NO_SECRETS_ALLOWED")
    assert gate.status == GateStatus.FAIL

    with pytest.raises(PolicyValidationError):
        load_policy_from_yaml("not: [valid: yaml")


def test_waiver_expiry_human_approval_and_anti_self_waiver():
    """Valid human waiver yields Conditionally ready; expired, agent-approved, or self-waived is rejected."""
    engines = _passing_mandatory_engines()
    high_finding = _finding(
        severity=Severity.HIGH,
        rule_id="CWE-79",
        canonical_rule_id="CWE-79",
        proposed_by="dev-alice",
    )

    # 1. Valid future human-approved waiver from distinct approver -> Conditionally ready
    valid_waiver = PolicyWaiver(
        waiver_id="W-001",
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        finding_id=high_finding.finding_id,
        requested_by="dev-alice",
        approved_by="sec-lead-bob",
        approved_by_type="human_user",
        human_approved=True,
        reason="WAF virtual patch verified while hotfix deploys in sprint 14.",
        approved_at=_NOW - timedelta(hours=2),
        expires_at=_NOW + timedelta(days=7),
    )
    res_cond = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        findings=[high_finding],
        engine_results=engines,
        waivers=[valid_waiver],
        as_of_time=_NOW,
    )
    assert res_cond.decision == ReleaseDecision.CONDITIONALLY_READY
    assert len(res_cond.waivers_applied) == 1
    assert res_cond.waivers_rejected == []

    # 2. Expired waiver -> rejected -> Blocked
    expired_waiver = valid_waiver.model_copy(
        update={"waiver_id": "W-EXPIRED", "expires_at": _NOW - timedelta(minutes=1)}
    )
    res_exp = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        findings=[high_finding],
        engine_results=engines,
        waivers=[expired_waiver],
        as_of_time=_NOW,
    )
    assert res_exp.decision == ReleaseDecision.BLOCKED
    assert res_exp.waivers_rejected[0].rejection_code == "WAIVER_EXPIRED"

    # 3. Self-waiver (requested_by == approved_by) -> rejected -> Blocked
    self_waiver = valid_waiver.model_copy(
        update={"waiver_id": "W-SELF", "approved_by": "dev-alice"}
    )
    res_self = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        findings=[high_finding],
        engine_results=engines,
        waivers=[self_waiver],
        as_of_time=_NOW,
    )
    assert res_self.decision == ReleaseDecision.BLOCKED
    assert res_self.waivers_rejected[0].rejection_code == "SELF_WAIVER_PROHIBITED"

    # 4. Self-waiver via remediation proposed_by -> rejected -> Blocked
    indirect_self_waiver = valid_waiver.model_copy(
        update={
            "waiver_id": "W-INDIRECT-SELF",
            "requested_by": "pm-carol",
            "approved_by": "dev-alice",
        }
    )
    res_indirect = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        findings=[high_finding],
        engine_results=engines,
        waivers=[indirect_self_waiver],
        as_of_time=_NOW,
    )
    assert res_indirect.decision == ReleaseDecision.BLOCKED
    assert res_indirect.waivers_rejected[0].rejection_code == "SELF_WAIVER_PROHIBITED"

    # 5. Agent-approved waiver -> rejected -> Blocked
    agent_waiver = valid_waiver.model_copy(
        update={
            "waiver_id": "W-AGENT",
            "approved_by": "agent-A18",
            "approved_by_type": "agent_principal",
        }
    )
    res_agent = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        findings=[high_finding],
        engine_results=engines,
        waivers=[agent_waiver],
        as_of_time=_NOW,
    )
    assert res_agent.decision == ReleaseDecision.BLOCKED
    assert res_agent.waivers_rejected[0].rejection_code == "NON_HUMAN_APPROVER_FORBIDDEN"


def test_cross_tenant_evidence_rejected_and_risk_limitations_propagated():
    """Mixing findings or risk reports from another tenant raises CrossTenantEvidenceError."""
    foreign_finding = _finding(organization_id="other-org", project_id="other-proj")
    with pytest.raises(CrossTenantEvidenceError):
        ReleaseGateEvaluator.evaluate(
            organization_id=_ORG_ID,
            project_id=_PROJ_ID,
            scan_id=_SCAN_ID,
            findings=[foreign_finding],
            engine_results=_passing_mandatory_engines(),
        )

    foreign_obs = CanonicalObservation(
        organization_id="other-org",
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        asset_id="repo-main",
        engine_id="E06",
        engine_version="1.102.0",
        rule_id="R1",
        category="sast",
        title="Cross-tenant observation",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        evidence_state=EvidenceState.PASS,
        location=FindingLocation(file_path="a.py", start_line=1),
        provenance=_provenance("E06"),
    )
    with pytest.raises(CrossTenantEvidenceError):
        ReleaseGateEvaluator.evaluate(
            organization_id=_ORG_ID,
            project_id=_PROJ_ID,
            scan_id=_SCAN_ID,
            observations=[foreign_obs],
            engine_results=_passing_mandatory_engines(),
        )

    risk_report = evaluate_risk_assessment(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        asset_id="repo-main",
        repo_revision="a" * 40,
        as_of_date=date(2026, 12, 7),
        scenarios=[
            RiskScenarioInput(
                scenario_id="SCN-1",
                title="Auth outage risk",
                asset_id="repo-main",
                asset_criticality=AssetCriticality.HIGH,
                currency="INR",
                frequency=FrequencySpec(
                    annual_frequency=PertRange(min=0.1, most_likely=0.2, max=0.5)
                ),
                loss_magnitude=LossMagnitudeSpec(
                    direct_loss=PertRange(min=10000.0, most_likely=50000.0, max=100000.0)
                ),
                assumptions=["Estimated from historical P1 incident logs."],
                uncertainty_notes=["Wide frequency band due to limited telemetry."],
                iterations=200,
            )
        ],
    )
    res = ReleaseGateEvaluator.evaluate(
        organization_id=_ORG_ID,
        project_id=_PROJ_ID,
        scan_id=_SCAN_ID,
        engine_results=_passing_mandatory_engines(),
        risk_report=risk_report,
        as_of_time=_NOW,
    )
    assert res.decision == ReleaseDecision.READY
    assert any("customer-supplied inputs" in lim for lim in res.coverage_limitations)
