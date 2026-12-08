"""Unit tests for WO-12: Financial and Operational Risk Engine (E24)."""
from __future__ import annotations

import json
import math
from datetime import date
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.compliance.dpdp import (
    MANDATORY_PENALTY_CAVEAT,
    ProhibitedComplianceClaimError,
)
from app.core.security import assert_no_raw_secret
from app.evidence.schemas import EvidenceState, sha256_hex
from app.risk import (
    AssetCriticality,
    CostRange,
    E24_ENGINE_ID,
    FrequencySpec,
    LossBreakdown,
    LossMagnitudeSpec,
    MonteCarloSummary,
    PertRange,
    RemediationRoiResult,
    RemediationScenarioInput,
    RiskAssessmentReport,
    RiskScenarioInput,
    ScenarioRiskEstimate,
    StatutoryPenaltyContext,
    build_e24_unavailable_or_error_finding,
    build_risk_canonical_finding,
    evaluate_remediation_roi,
    evaluate_risk_assessment,
    evaluate_risk_scenario,
    prioritize_remediations,
)

pytestmark = pytest.mark.financial_risk

REPO_POLICIES_DIR = Path(__file__).resolve().parents[3] / "policies"


def _sample_scenario(
    *,
    scenario_id: str = "SCN-SQLI-01",
    seed: int = 1337,
    iterations: int = 2000,
    freq_min: float = 0.05,
    freq_ml: float = 0.20,
    freq_max: float = 0.50,
    loss_min: float = 1_000_000.0,
    loss_ml: float = 2_500_000.0,
    loss_max: float = 6_000_000.0,
    linked_dpdp_controls: list[str] | None = None,
    assumptions: list[str] | None = None,
    uncertainty_notes: list[str] | None = None,
) -> RiskScenarioInput:
    return RiskScenarioInput(
        scenario_id=scenario_id,
        title="SQL Injection Data Exfiltration Impact",
        asset_id="asset-payments-api",
        asset_criticality=AssetCriticality.CRITICAL,
        currency="INR",
        time_horizon_years=1.0,
        frequency=FrequencySpec(
            annual_frequency=PertRange(min=freq_min, most_likely=freq_ml, max=freq_max),
            is_single_incident_probability=True,
        ),
        loss_magnitude=LossMagnitudeSpec(
            direct_loss=PertRange(min=loss_min, most_likely=loss_ml, max=loss_max),
        ),
        linked_finding_ids=["finding-sqli-1"],
        linked_dpdp_controls=linked_dpdp_controls or ["DPDP-006", "DPDP-018"],
        seed=seed,
        iterations=iterations,
        assumptions=(
            assumptions
            if assumptions is not None
            else [
                "Single-incident annual probability estimated at 20% most likely based on internet-facing exposure.",
                "Primary operational loss covers incident response, downtime, and customer notification in INR.",
            ]
        ),
        uncertainty_notes=(
            uncertainty_notes
            if uncertainty_notes is not None
            else [
                "Wide impact range reflects customer-supplied downtime sensitivity and uncertain containment duration.",
            ]
        ),
        missing_inputs=["Verified historical incident rate for this tenant"],
    )


def test_deterministic_expected_annual_loss_and_fair_decomposition():
    """Verify expected_annual_loss = frequency * loss_magnitude and FAIR TEF*Vuln + overlap guard."""
    # Illustrative case from RISK_ENGINE_SPEC.md: 20% probability * INR 25 lakh = INR 5 lakh.
    scenario = _sample_scenario()
    estimate = evaluate_risk_scenario(scenario)

    assert estimate.point_frequency == pytest.approx(0.20)
    assert estimate.point_loss_magnitude == pytest.approx(2_500_000.0)
    assert estimate.expected_annual_loss == pytest.approx(500_000.0)
    assert estimate.scenario_range.min == pytest.approx(0.05 * 1_000_000.0)
    assert estimate.scenario_range.most_likely == pytest.approx(500_000.0)
    assert estimate.scenario_range.max == pytest.approx(0.50 * 6_000_000.0)
    assert estimate.statutory_penalties_excluded is True

    # FAIR decomposition (TEF * Vuln) + structured LossBreakdown with correlated overlap deduction.
    fair_scenario = RiskScenarioInput(
        scenario_id="SCN-FAIR-02",
        title="Credential Compromise via Exposed Key",
        asset_id="asset-worker-cluster",
        asset_criticality=AssetCriticality.HIGH,
        currency="INR",
        frequency=FrequencySpec(
            threat_event_frequency=PertRange(min=2.0, most_likely=4.0, max=10.0),
            vulnerability_probability=PertRange(min=0.05, most_likely=0.10, max=0.25),
        ),
        loss_magnitude=LossMagnitudeSpec(
            breakdown=LossBreakdown(
                downtime_cost=PertRange(min=100_000.0, most_likely=300_000.0, max=800_000.0),
                recovery_cost=PertRange(min=50_000.0, most_likely=150_000.0, max=400_000.0),
                incident_response_cost=PertRange(min=50_000.0, most_likely=100_000.0, max=300_000.0),
                revenue_impact=PertRange(min=80_000.0, most_likely=200_000.0, max=500_000.0),
                correlated_overlap_deduction=PertRange(min=30_000.0, most_likely=50_000.0, max=100_000.0),
            )
        ),
        seed=99,
        iterations=1500,
        assumptions=["TEF reflects automated key scraping attempts; overlap deduction avoids double-counting downtime and lost revenue."],
        uncertainty_notes=["Overlap between downtime and lost revenue is customer-estimated."],
    )
    fair_est = evaluate_risk_scenario(fair_scenario)
    # Effective frequency = 4.0 * 0.10 = 0.40; net loss = 300k + 150k + 100k + 200k - 50k = 700k
    assert fair_est.point_frequency == pytest.approx(0.40)
    assert fair_est.point_loss_magnitude == pytest.approx(700_000.0)
    assert fair_est.expected_annual_loss == pytest.approx(280_000.0)
    assert fair_est.double_counting_guard_applied is True


def test_reproducible_monte_carlo_estimates_with_fixed_seed():
    """Fixed seed must yield bit-for-bit reproducible Monte Carlo quantiles and report digests."""
    s1 = _sample_scenario(seed=20261207, iterations=3000)
    s2 = _sample_scenario(seed=20261207, iterations=3000)
    s_diff = _sample_scenario(seed=99999, iterations=3000)

    e1 = evaluate_risk_scenario(s1)
    e2 = evaluate_risk_scenario(s2)
    e_diff = evaluate_risk_scenario(s_diff)

    assert e1.monte_carlo.model_dump() == e2.monte_carlo.model_dump()
    assert e1.monte_carlo.min <= e1.monte_carlo.p10 <= e1.monte_carlo.p50 <= e1.monte_carlo.p90 <= e1.monte_carlo.p95 <= e1.monte_carlo.max
    assert e1.monte_carlo.min >= e1.scenario_range.min
    assert e1.monte_carlo.max <= e1.scenario_range.max
    assert e1.monte_carlo.p50 != e_diff.monte_carlo.p50

    r1 = evaluate_risk_assessment(
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-1",
        asset_id="asset-payments-api",
        scenarios=[s1],
        seed=4242,
        iterations=2500,
        as_of_date=date(2026, 12, 7),
        policies_dir=REPO_POLICIES_DIR,
    )
    r2 = evaluate_risk_assessment(
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-1",
        asset_id="asset-payments-api",
        scenarios=[s2],
        seed=4242,
        iterations=2500,
        as_of_date=date(2026, 12, 7),
        policies_dir=REPO_POLICIES_DIR,
    )
    assert r1.report_digest_sha256 == r2.report_digest_sha256
    assert r1.aggregate_monte_carlo.model_dump() == r2.aggregate_monte_carlo.model_dump()


def test_validation_rejects_missing_assumptions_uncertainty_and_invalid_bounds():
    """Outputs and inputs without stated assumptions or uncertainty ranges must be rejected."""
    # 1. Input missing or placeholder assumptions / uncertainty_notes
    with pytest.raises(ValidationError):
        _sample_scenario(assumptions=[])

    with pytest.raises(ValidationError):
        _sample_scenario(assumptions=["TBD"])

    with pytest.raises(ValidationError):
        _sample_scenario(uncertainty_notes=["   "])

    with pytest.raises(ValidationError):
        _sample_scenario(uncertainty_notes=["N/A"])

    # 2. Direct output model validation rejects missing assumptions/uncertainty_notes
    valid_est = evaluate_risk_scenario(_sample_scenario())
    est_dict = valid_est.model_dump()
    est_dict["assumptions"] = []
    with pytest.raises(ValidationError):
        ScenarioRiskEstimate.model_validate(est_dict)

    mc_dict = valid_est.monte_carlo.model_dump()
    mc_dict["uncertainty_notes"] = ["unknown"]
    with pytest.raises(ValidationError):
        MonteCarloSummary.model_validate(mc_dict)

    report = evaluate_risk_assessment(
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-1",
        asset_id="asset-payments-api",
        scenarios=[_sample_scenario()],
        as_of_date=date(2026, 12, 7),
        policies_dir=REPO_POLICIES_DIR,
    )
    report_dict = report.model_dump()
    report_dict["assumptions"] = []
    with pytest.raises(ValidationError):
        RiskAssessmentReport.model_validate(report_dict)

    # 3. Invalid ranges, probabilities > 1, negative overlap, non-monotonic quantiles
    with pytest.raises(ValidationError):
        PertRange(min=10.0, most_likely=5.0, max=20.0)

    with pytest.raises(ValidationError):
        FrequencySpec(
            annual_frequency=PertRange(min=0.1, most_likely=0.5, max=1.5),
            is_single_incident_probability=True,
        )

    with pytest.raises(ValidationError):
        LossBreakdown(
            downtime_cost=PertRange(min=100.0, most_likely=200.0, max=300.0),
            correlated_overlap_deduction=PertRange(min=150.0, most_likely=250.0, max=400.0),
        )


def test_statutory_dpdp_penalties_strictly_separated_from_expected_loss():
    """Statutory DPDP ceilings from WO-11 must never be summed into operational loss or predicted as fines."""
    scenario = _sample_scenario(linked_dpdp_controls=["DPDP-006", "DPDP-019"])
    report_2026 = evaluate_risk_assessment(
        organization_id="org-1",
        project_id="proj-1",
        scan_id="scan-dpdp-1",
        asset_id="asset-payments-api",
        scenarios=[scenario],
        as_of_date=date(2026, 12, 7),
        include_dpdp_context=True,
        policies_dir=REPO_POLICIES_DIR,
    )

    assert report_2026.aggregate_expected_annual_loss == pytest.approx(500_000.0)
    ctx = report_2026.statutory_penalty_context
    assert ctx is not None
    assert ctx.engine_id == "E22"
    assert ctx.included_in_expected_loss is False
    assert ctx.summation_prohibited is True
    assert ctx.prediction_prohibited is True
    assert ctx.predicted_fine is None
    assert ctx.mandatory_caveat == MANDATORY_PENALTY_CAVEAT

    # As of 2026-12-07: DPDP-019 (Phase 2, 2026-11-13) is IN_FORCE; DPDP-006 (Phase 3, 2027-05-13) is UPCOMING.
    assert ctx.linked_control_commencement["DPDP-019"].startswith("IN_FORCE")
    assert ctx.linked_control_commencement["DPDP-006"].startswith("UPCOMING")

    # Referenced Schedule I ceilings exist for context (e.g. INR 250 crore for s.8(5)),
    # but expected operational loss remains strictly INR 500,000.
    ceilings = {c.schedule_item: c.statutory_ceiling_inr_numeric for c in ctx.referenced_ceilings}
    assert ceilings[1] == 2_500_000_000
    assert report_2026.aggregate_expected_annual_loss < 2_500_000_000

    serialized = json.dumps(report_2026.model_dump(mode="json"))
    assert "8500000000" not in serialized
    assert "8500010000" not in serialized

    # Tampering aggregate_expected_annual_loss to include a statutory penalty fails validation.
    tampered = report_2026.model_copy(
        update={"aggregate_expected_annual_loss": report_2026.aggregate_expected_annual_loss + 2_500_000_000}
    )
    with pytest.raises(ValidationError):
        RiskAssessmentReport.model_validate(tampered.model_dump())

    # Prohibited legal/prediction phrases fail closed (wrapped by Pydantic ValidationError).
    with pytest.raises(ValidationError, match="Prohibited compliance claim"):
        _sample_scenario(assumptions=["Predicted fine is INR 50 crore."])

    with pytest.raises(ValidationError, match="Prohibited compliance claim"):
        StatutoryPenaltyContext(
            pack_id="dpdp_india_v1",
            pack_version="1.0.0",
            pack_digest_sha256=sha256_hex("x"),
            as_of_date=date(2026, 12, 7),
            linked_control_commencement={"DPDP-006": "predicted fine INR 250 crore"},
        )


def test_remediation_roi_scenarios_and_prioritization():
    """Verify ALE delta, ROI percentage, payback period, uncertainty range, and prioritization."""
    baseline = _sample_scenario(
        scenario_id="SCN-BASE-SQLI",
        freq_min=0.05,
        freq_ml=0.20,
        freq_max=0.50,
        loss_min=1_000_000.0,
        loss_ml=2_500_000.0,
        loss_max=6_000_000.0,
    )
    residual = _sample_scenario(
        scenario_id="SCN-RES-SQLI",
        freq_min=0.005,
        freq_ml=0.02,
        freq_max=0.05,
        loss_min=500_000.0,
        loss_ml=1_000_000.0,
        loss_max=2_000_000.0,
    )
    roi_input = RemediationScenarioInput(
        scenario_id="REM-SQLI-PARAM",
        title="Parameterize SQL queries and enforce ORM allowlists",
        finding_ids=["finding-sqli-1"],
        currency="INR",
        baseline_risk=baseline,
        residual_risk=residual,
        implementation_cost=CostRange(min=80_000.0, most_likely=120_000.0, max=200_000.0),
        annual_maintenance_cost=CostRange(min=10_000.0, most_likely=20_000.0, max=40_000.0),
        time_horizon_years=1.0,
        seed=777,
        iterations=2500,
        assumptions=[
            "Query parameterization reduces SQLi probability by 90% and limits blast radius.",
            "Implementation requires 2 engineering weeks plus CI regression test updates.",
        ],
        uncertainty_notes=[
            "Maintenance cost reflects annual SAST rule tuning and code review effort.",
        ],
    )

    res1 = evaluate_remediation_roi(roi_input)
    res2 = evaluate_remediation_roi(roi_input)

    # Reproducible with fixed seed
    assert res1.model_dump() == res2.model_dump()
    # Baseline EAL = 500,000; Residual EAL = 0.02 * 1,000,000 = 20,000; Delta = 480,000
    assert res1.baseline_expected_annual_loss == pytest.approx(500_000.0)
    assert res1.residual_expected_annual_loss == pytest.approx(20_000.0)
    assert res1.expected_annual_risk_reduction == pytest.approx(480_000.0)
    # Total cost = 120,000 + 20,000 = 140,000; Net benefit = 480,000 - 140,000 = 340,000
    assert res1.expected_total_remediation_cost == pytest.approx(140_000.0)
    assert res1.expected_net_benefit == pytest.approx(340_000.0)
    assert res1.expected_roi_percent == pytest.approx((340_000.0 / 140_000.0) * 100.0)
    # Net annual savings = 480,000 - 20,000 = 460,000; Payback = 120,000 / 460,000 years
    assert res1.payback_period_years == pytest.approx(120_000.0 / 460_000.0)
    assert res1.payback_period_months == pytest.approx((120_000.0 / 460_000.0) * 12.0)
    assert res1.risk_reduced is True
    assert res1.statutory_penalties_excluded is True
    assert res1.roi_percent_distribution is not None
    assert res1.net_benefit_distribution.p10 <= res1.net_benefit_distribution.p50 <= res1.net_benefit_distribution.p95

    # Unfavorable remediation (cost exceeds risk reduction) reports negative net benefit & payback=None.
    unfavorable = RemediationScenarioInput(
        scenario_id="REM-EXPENSIVE",
        title="Over-engineered hardware HSM migration for low-risk cache",
        currency="INR",
        baseline_risk=residual,
        residual_risk=residual,
        implementation_cost=CostRange(min=400_000.0, most_likely=500_000.0, max=700_000.0),
        annual_maintenance_cost=CostRange(min=50_000.0, most_likely=50_000.0, max=50_000.0),
        seed=777,
        iterations=1000,
        assumptions=["Zero risk delta tested to verify honest negative ROI reporting."],
        uncertainty_notes=["Cost estimates represent vendor quotes."],
    )
    unfav_res = evaluate_remediation_roi(unfavorable)
    assert unfav_res.expected_annual_risk_reduction == pytest.approx(0.0)
    assert unfav_res.expected_net_benefit < 0.0
    assert unfav_res.payback_period_years is None
    assert unfav_res.payback_period_months is None
    assert unfav_res.risk_reduced is False

    ranked = prioritize_remediations([unfavorable, roi_input])
    assert [r.scenario_id for r in ranked] == ["REM-SQLI-PARAM", "REM-EXPENSIVE"]

    # Output validation rejects missing assumptions
    bad_roi = res1.model_dump()
    bad_roi["assumptions"] = []
    with pytest.raises(ValidationError):
        RemediationRoiResult.model_validate(bad_roi)


def test_e24_canonical_finding_and_report_provenance():
    """Verify E24 CanonicalFinding provenance, tenant scope, secret redaction, and non-Pass invariants."""
    raw_secret = "sk_live_51AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    scenario = _sample_scenario(
        assumptions=[f"API token {raw_secret} rotated post-incident per customer playbook."],
        uncertainty_notes=["Assumes containment within 4 hours."],
    )
    estimate = evaluate_risk_scenario(scenario)
    finding = build_risk_canonical_finding(
        estimate,
        organization_id="org-tenant-a",
        project_id="proj-alpha",
        scan_id="scan-2026-12",
        repo_revision="deadbeef1234",
        environment="isolated-sandbox",
        scope="payments-service",
        compliance_controls=["DPDP-006", "ISO-27001-A.8.24"],
    )

    assert finding.engine_id == E24_ENGINE_ID
    assert finding.provenance.engine_id == "E24"
    assert finding.provenance.is_complete() is True
    assert finding.authorization.organization_id == "org-tenant-a"
    assert finding.authorization.project_id == "proj-alpha"
    assert finding.evidence_state == EvidenceState.POTENTIAL_GAP
    assert len(finding.evidence_references) == 1
    assert math.isfinite(estimate.expected_annual_loss)

    # Raw secret must be redacted at parser boundary and never reach CanonicalFinding.
    serialized_finding = json.dumps(finding.model_dump(mode="json"))
    assert_no_raw_secret(serialized_finding, raw_secret)
    assert "[REDACTED:stripe-key]" in serialized_finding

    # E24 cannot claim EvidenceState.PASS for probabilistic estimates.
    with pytest.raises(ValueError, match="EvidenceState.PASS"):
        build_risk_canonical_finding(
            estimate,
            organization_id="org-tenant-a",
            project_id="proj-alpha",
            scan_id="scan-2026-12",
            evidence_state=EvidenceState.PASS,
        )

    with pytest.raises(ValueError, match="EvidenceState.PASS"):
        evaluate_risk_assessment(
            organization_id="org-tenant-a",
            project_id="proj-alpha",
            scan_id="scan-2026-12",
            asset_id="asset-payments-api",
            scenarios=[scenario],
            evidence_state=EvidenceState.PASS,
            policies_dir=REPO_POLICIES_DIR,
        )

    # Unavailable / error status yields honest NOT_VERIFIED or ERROR finding with complete provenance.
    err_finding = build_e24_unavailable_or_error_finding(
        organization_id="org-tenant-a",
        project_id="proj-alpha",
        scan_id="scan-2026-12",
        asset_id="asset-payments-api",
        reason=f"Missing cost assumptions; raw key {raw_secret} scrubbed.",
        evidence_state=EvidenceState.NOT_VERIFIED,
    )
    assert err_finding.evidence_state == EvidenceState.NOT_VERIFIED
    assert err_finding.provenance.engine_id == "E24"
    assert err_finding.provenance.is_complete() is True
    assert raw_secret not in err_finding.description
