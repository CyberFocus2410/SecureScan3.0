"""Remediation ROI scenario calculator for E24 Financial & Operational Risk (WO-12).

Evaluates cost of remediation vs. expected annual loss (ALE) reduction,
payback period, and seeded Monte Carlo uncertainty ranges while keeping
statutory DPDP/regulatory ceilings strictly excluded.
"""
from __future__ import annotations

import math
import random
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.compliance.dpdp import assert_no_prohibited_claims
from app.evidence.schemas import redact_evidence_text
from app.risk.model import (
    PertRange,
    RiskScenarioInput,
    _sample_scenario_losses,
    _validate_finite,
    evaluate_risk_scenario,
    summarize_samples,
    validate_currency_code,
    validate_required_statements,
)

CostRange = PertRange


class RemediationScenarioInput(BaseModel):
    """Input contract for evaluating ROI of a proposed remediation action."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    finding_ids: list[str] = Field(default_factory=list)
    currency: str = "INR"
    baseline_risk: RiskScenarioInput
    residual_risk: RiskScenarioInput
    implementation_cost: CostRange
    annual_maintenance_cost: CostRange = Field(
        default_factory=lambda: CostRange(min=0.0, most_likely=0.0, max=0.0)
    )
    time_horizon_years: float = Field(default=1.0, gt=0.0, le=10.0)
    seed: int = 42
    iterations: int = Field(default=5000, ge=100, le=200000)
    assumptions: list[str] = Field(..., min_length=1)
    uncertainty_notes: list[str] = Field(..., min_length=1)

    @field_validator("title", mode="before")
    @classmethod
    def _redact_title(cls, v: Any) -> str:
        return redact_evidence_text(str(v) if v is not None else "").strip()

    @field_validator("currency")
    @classmethod
    def _check_currency(cls, v: str) -> str:
        return validate_currency_code(v)

    @field_validator("time_horizon_years")
    @classmethod
    def _check_horizon(cls, v: float) -> float:
        val = _validate_finite(v, "time_horizon_years")
        if val <= 0.0 or val > 10.0:
            raise ValueError("time_horizon_years must be in (0, 10].")
        return val

    @field_validator("assumptions")
    @classmethod
    def _check_assumptions(cls, v: list[str]) -> list[str]:
        return validate_required_statements(v, "assumptions")

    @field_validator("uncertainty_notes")
    @classmethod
    def _check_uncertainty_notes(cls, v: list[str]) -> list[str]:
        return validate_required_statements(v, "uncertainty_notes")

    @model_validator(mode="after")
    def _validate_currency_alignment(self) -> "RemediationScenarioInput":
        if self.baseline_risk.currency != self.currency or self.residual_risk.currency != self.currency:
            raise ValueError(
                "baseline_risk, residual_risk, and RemediationScenarioInput must share the same currency."
            )
        return self


class UncertaintyDistributionSummary(BaseModel):
    """Signed uncertainty range summary (supports negative net benefits / ROI)."""

    model_config = ConfigDict(extra="forbid")

    min: float
    most_likely: float
    max: float
    mean: float
    p10: float
    p50: float
    p90: float
    p95: float

    @field_validator("min", "most_likely", "max", "mean", "p10", "p50", "p90", "p95")
    @classmethod
    def _check_finite(cls, v: float, info: Any) -> float:
        return _validate_finite(v, info.field_name)

    @model_validator(mode="after")
    def _check_quantiles(self) -> "UncertaintyDistributionSummary":
        if not (self.min <= self.p10 <= self.p50 <= self.p90 <= self.p95 <= self.max):
            raise ValueError(
                "Distribution quantiles must satisfy min <= p10 <= p50 <= p90 <= p95 <= max."
            )
        return self


class RemediationRoiResult(BaseModel):
    """Complete remediation ROI evaluation with uncertainty range and mandatory assumptions."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    finding_ids: list[str] = Field(default_factory=list)
    currency: str
    time_horizon_years: float = Field(..., gt=0.0)
    baseline_expected_annual_loss: float = Field(..., ge=0.0)
    residual_expected_annual_loss: float = Field(..., ge=0.0)
    expected_annual_risk_reduction: float
    expected_horizon_risk_reduction: float
    expected_implementation_cost: float = Field(..., ge=0.0)
    expected_total_remediation_cost: float = Field(..., ge=0.0)
    expected_net_benefit: float
    expected_roi_percent: float | None = None
    payback_period_years: float | None = Field(default=None, ge=0.0)
    payback_period_months: float | None = Field(default=None, ge=0.0)
    annual_risk_reduction_distribution: UncertaintyDistributionSummary
    total_cost_distribution: UncertaintyDistributionSummary
    net_benefit_distribution: UncertaintyDistributionSummary
    roi_percent_distribution: UncertaintyDistributionSummary | None = None
    risk_reduced: bool
    statutory_penalties_excluded: Literal[True] = True
    seed: int
    iterations: int = Field(..., ge=100)
    assumptions: list[str] = Field(..., min_length=1)
    uncertainty_notes: list[str] = Field(..., min_length=1)

    @field_validator("currency")
    @classmethod
    def _check_currency(cls, v: str) -> str:
        return validate_currency_code(v)

    @field_validator("assumptions")
    @classmethod
    def _check_assumptions(cls, v: list[str]) -> list[str]:
        return validate_required_statements(v, "assumptions")

    @field_validator("uncertainty_notes")
    @classmethod
    def _check_uncertainty_notes(cls, v: list[str]) -> list[str]:
        return validate_required_statements(v, "uncertainty_notes")

    @model_validator(mode="after")
    def _enforce_consistency_and_claims(self) -> "RemediationRoiResult":
        expected_delta = self.baseline_expected_annual_loss - self.residual_expected_annual_loss
        if not math.isclose(
            self.expected_annual_risk_reduction, expected_delta, rel_tol=1e-9, abs_tol=1e-9
        ):
            raise ValueError(
                "expected_annual_risk_reduction must equal baseline_expected_annual_loss - residual_expected_annual_loss."
            )
        assert_no_prohibited_claims(self.model_dump(mode="json"))
        return self


def _sample_cost_range(cost: CostRange, rng: random.Random, iterations: int) -> list[float]:
    return [rng.triangular(cost.min, cost.max, cost.most_likely) for _ in range(iterations)]


def _build_dist_summary(samples: list[float], most_likely: float) -> UncertaintyDistributionSummary:
    stats = summarize_samples(samples)
    return UncertaintyDistributionSummary(
        min=stats["min"],
        most_likely=most_likely,
        max=stats["max"],
        mean=stats["mean"],
        p10=stats["p10"],
        p50=stats["p50"],
        p90=stats["p90"],
        p95=stats["p95"],
    )


def evaluate_remediation_roi(scenario: RemediationScenarioInput) -> RemediationRoiResult:
    """Evaluate remediation ROI, ALE delta, payback period, and seeded uncertainty ranges."""
    baseline_est = evaluate_risk_scenario(scenario.baseline_risk)
    residual_est = evaluate_risk_scenario(scenario.residual_risk)

    baseline_eal = baseline_est.expected_annual_loss
    residual_eal = residual_est.expected_annual_loss
    ale_delta = baseline_eal - residual_eal
    horizon = scenario.time_horizon_years
    horizon_risk_reduction = ale_delta * horizon

    impl_cost_ml = scenario.implementation_cost.most_likely
    maint_cost_ml = scenario.annual_maintenance_cost.most_likely
    total_cost_ml = impl_cost_ml + maint_cost_ml * horizon
    net_benefit_ml = horizon_risk_reduction - total_cost_ml

    expected_roi_percent: float | None = (
        (net_benefit_ml / total_cost_ml) * 100.0 if total_cost_ml > 0.0 else None
    )

    net_annual_savings = ale_delta - maint_cost_ml
    if net_annual_savings > 0.0:
        payback_years: float | None = impl_cost_ml / net_annual_savings
        payback_months: float | None = payback_years * 12.0
    else:
        payback_years = None
        payback_months = None

    rng = random.Random(scenario.seed)
    base_samples = _sample_scenario_losses(
        scenario.baseline_risk.frequency.effective_annual_frequency_range(),
        scenario.baseline_risk.loss_magnitude.effective_loss_range(),
        rng=rng,
        iterations=scenario.iterations,
    )
    res_samples = _sample_scenario_losses(
        scenario.residual_risk.frequency.effective_annual_frequency_range(),
        scenario.residual_risk.loss_magnitude.effective_loss_range(),
        rng=rng,
        iterations=scenario.iterations,
    )
    impl_samples = _sample_cost_range(scenario.implementation_cost, rng, scenario.iterations)
    maint_samples = _sample_cost_range(scenario.annual_maintenance_cost, rng, scenario.iterations)

    delta_samples = [base_samples[i] - res_samples[i] for i in range(scenario.iterations)]
    cost_samples = [impl_samples[i] + maint_samples[i] * horizon for i in range(scenario.iterations)]
    net_benefit_samples = [
        (delta_samples[i] * horizon) - cost_samples[i] for i in range(scenario.iterations)
    ]

    roi_summary: UncertaintyDistributionSummary | None = None
    if all(c > 0.0 for c in cost_samples) and expected_roi_percent is not None:
        roi_samples = [
            (net_benefit_samples[i] / cost_samples[i]) * 100.0
            for i in range(scenario.iterations)
        ]
        roi_summary = _build_dist_summary(roi_samples, expected_roi_percent)

    merged_assumptions = list(dict.fromkeys([
        *scenario.assumptions,
        *scenario.baseline_risk.assumptions,
        *scenario.residual_risk.assumptions,
    ]))
    merged_notes = list(dict.fromkeys([
        *scenario.uncertainty_notes,
        *scenario.baseline_risk.uncertainty_notes,
        *scenario.residual_risk.uncertainty_notes,
    ]))

    return RemediationRoiResult(
        scenario_id=scenario.scenario_id,
        title=scenario.title,
        finding_ids=list(scenario.finding_ids),
        currency=scenario.currency,
        time_horizon_years=horizon,
        baseline_expected_annual_loss=baseline_eal,
        residual_expected_annual_loss=residual_eal,
        expected_annual_risk_reduction=ale_delta,
        expected_horizon_risk_reduction=horizon_risk_reduction,
        expected_implementation_cost=impl_cost_ml,
        expected_total_remediation_cost=total_cost_ml,
        expected_net_benefit=net_benefit_ml,
        expected_roi_percent=expected_roi_percent,
        payback_period_years=payback_years,
        payback_period_months=payback_months,
        annual_risk_reduction_distribution=_build_dist_summary(delta_samples, ale_delta),
        total_cost_distribution=_build_dist_summary(cost_samples, total_cost_ml),
        net_benefit_distribution=_build_dist_summary(net_benefit_samples, net_benefit_ml),
        roi_percent_distribution=roi_summary,
        risk_reduced=ale_delta > 0.0,
        seed=scenario.seed,
        iterations=scenario.iterations,
        assumptions=merged_assumptions,
        uncertainty_notes=merged_notes,
    )


def prioritize_remediations(
    scenarios: list[RemediationScenarioInput],
) -> list[RemediationRoiResult]:
    """Evaluate and rank remediation scenarios by expected net benefit and ROI."""
    if not scenarios:
        raise ValueError("At least one RemediationScenarioInput is required.")
    results = [evaluate_remediation_roi(s) for s in scenarios]
    return sorted(
        results,
        key=lambda r: (
            r.expected_net_benefit,
            r.expected_roi_percent if r.expected_roi_percent is not None else float("-inf"),
            r.expected_annual_risk_reduction,
        ),
        reverse=True,
    )
