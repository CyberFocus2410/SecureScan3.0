"""E24 Financial and Operational Risk Engine (WO-12).

Original FAIR-inspired expected annual loss, seeded Monte Carlo simulation,
assumption/uncertainty enforcement, WO-11 DPDP statutory penalty separation,
and WO-04 CanonicalFinding / provenance integration.

Attribution:
- Domain classification & P0 severity concepts align with the repository's
  existing `app.services.risk_intelligence.RiskIntelligenceEngine`.
- All quantitative FAIR-inspired loss calculations and Monte Carlo sampling
  here are original clean-room implementations; no external CyberRiskIQ source
  code is used (see HANDOFF.md H4 entry for external CyberRiskIQ licensing).
"""
from __future__ import annotations

import json
import math
import random
import re
from datetime import date, datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.compliance.dpdp import (
    MANDATORY_PENALTY_CAVEAT,
    ProhibitedComplianceClaimError,
    StatutoryPenaltyEntry,
    assert_no_prohibited_claims,
    evaluate_commencement_schedule,
)
from app.compliance.policy_packs import load_dpdp_policy_pack
from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.evidence.schemas import (
    AuthorizationMetadata,
    CanonicalFinding,
    EvidenceReference,
    EvidenceState,
    FindingLifecycleState,
    FindingLocation,
    FindingProvenance,
    redact_evidence_text,
    sha256_hex,
)

E24_ENGINE_ID = "E24"
E24_ENGINE_VERSION = "3.0.0"

MANDATORY_RISK_DISCLAIMER = (
    "Quantitative financial and operational risk estimates depend strictly on stated "
    "customer assumptions and bounded technical evidence; not an actuarial guarantee, "
    "legal advice, compliance certification, or predicted regulatory fine."
)

DEFAULT_RISK_COVERAGE_LIMITATIONS: tuple[str, ...] = (
    "Asset criticality, downtime cost, revenue impact, and incident frequency assumptions are "
    "customer-supplied inputs rather than directly observed runtime measurements.",
    "Statutory DPDP penalty ceilings referenced from WO-11 policy packs are legal maxima only "
    "and are strictly excluded from expected operational loss and remediation ROI.",
    "Automated technical findings alone cannot establish adjudicated legal liability or exact "
    "insurable loss outcomes.",
)

_PLACEHOLDER_STATEMENTS = frozenset(
    {"", "none", "n/a", "na", "tbd", "unknown", "unverified", "placeholder", "-"}
)
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_SUMMED_DPDP_CEILINGS = ("8500000000", "8500010000")


class AssetCriticality(StrEnum):
    """Asset criticality tier contextualizing operational risk scenarios."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


def _validate_finite_non_negative(value: float, field_name: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
        raise ValueError(f"{field_name} must be a finite number.")
    if value < 0.0:
        raise ValueError(f"{field_name} must be >= 0.")
    return float(value)


def _validate_finite(value: float, field_name: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
        raise ValueError(f"{field_name} must be a finite number.")
    return float(value)


def validate_required_statements(values: list[str], field_name: str) -> list[str]:
    """Require non-empty, non-placeholder, redacted, and legally honest statements."""
    if not isinstance(values, list) or len(values) == 0:
        raise ValueError(f"{field_name} must contain at least one explicit statement.")
    cleaned: list[str] = []
    for raw in values:
        if not isinstance(raw, str):
            raise ValueError(f"{field_name} entries must be strings.")
        text = redact_evidence_text(raw).strip()
        if text.lower() in _PLACEHOLDER_STATEMENTS:
            raise ValueError(f"{field_name} cannot contain empty or placeholder values ('{raw}').")
        assert_no_prohibited_claims(text)
        cleaned.append(text)
    return cleaned


def validate_currency_code(currency: str) -> str:
    """Validate 3-letter uppercase ISO currency code."""
    cleaned = str(currency or "").strip().upper()
    if not _CURRENCY_RE.match(cleaned):
        raise ValueError("currency must be a 3-letter uppercase ISO currency code (e.g., INR, USD).")
    return cleaned


def _linear_percentile(sorted_values: list[float], percentile: float) -> float:
    """Compute exact linear-interpolated percentile in [0, 100] from sorted samples."""
    if not sorted_values:
        raise ValueError("Cannot compute percentile of empty sample list.")
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (percentile / 100.0) * (len(sorted_values) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_values[lo]
    weight = rank - lo
    return sorted_values[lo] * (1.0 - weight) + sorted_values[hi] * weight


def summarize_samples(samples: list[float]) -> dict[str, float]:
    """Return deterministic summary statistics over finite numeric samples."""
    if not samples:
        raise ValueError("samples must not be empty.")
    ordered = sorted(samples)
    n = len(ordered)
    mean = sum(ordered) / n
    variance = sum((x - mean) ** 2 for x in ordered) / n
    std_dev = math.sqrt(max(0.0, variance))
    return {
        "min": ordered[0],
        "p10": _linear_percentile(ordered, 10.0),
        "p50": _linear_percentile(ordered, 50.0),
        "p90": _linear_percentile(ordered, 90.0),
        "p95": _linear_percentile(ordered, 95.0),
        "max": ordered[-1],
        "mean": mean,
        "std_dev": std_dev,
    }


class PertRange(BaseModel):
    """Three-point distribution parameter (min <= most_likely <= max, all >= 0)."""

    model_config = ConfigDict(extra="forbid")

    min: float
    most_likely: float
    max: float

    @field_validator("min", "most_likely", "max")
    @classmethod
    def _check_finite_non_neg(cls, v: float, info: Any) -> float:
        return _validate_finite_non_negative(v, info.field_name)

    @model_validator(mode="after")
    def _check_ordering(self) -> "PertRange":
        if self.min > self.most_likely or self.most_likely > self.max:
            raise ValueError(
                f"Range must satisfy min <= most_likely <= max "
                f"(got {self.min}, {self.most_likely}, {self.max})."
            )
        return self

    def pert_mean(self) -> float:
        """Return PERT expected value (min + 4 * most_likely + max) / 6."""
        return (self.min + 4.0 * self.most_likely + self.max) / 6.0

    def triangular_mean(self) -> float:
        """Return triangular distribution mean (min + most_likely + max) / 3."""
        return (self.min + self.most_likely + self.max) / 3.0


class FrequencySpec(BaseModel):
    """Annualized loss event frequency (direct probability/rate or FAIR TEF * Vuln)."""

    model_config = ConfigDict(extra="forbid")

    annual_frequency: PertRange | None = None
    is_single_incident_probability: bool = False
    threat_event_frequency: PertRange | None = None
    vulnerability_probability: PertRange | None = None

    @model_validator(mode="after")
    def _validate_mode_and_bounds(self) -> "FrequencySpec":
        has_direct = self.annual_frequency is not None
        has_fair = (
            self.threat_event_frequency is not None
            and self.vulnerability_probability is not None
        )
        partial_fair = (self.threat_event_frequency is None) != (
            self.vulnerability_probability is None
        )
        if partial_fair:
            raise ValueError(
                "FAIR decomposition requires both threat_event_frequency and vulnerability_probability."
            )
        if has_direct == has_fair:
            raise ValueError(
                "Provide either annual_frequency OR (threat_event_frequency and vulnerability_probability)."
            )
        if has_direct and self.is_single_incident_probability:
            if self.annual_frequency is None:
                raise ValueError("annual_frequency is required when direct frequency mode is selected.")
            if self.annual_frequency.max > 1.0:
                raise ValueError(
                    "Single-incident annual probability cannot exceed 1.0."
                )
        if has_fair:
            if self.vulnerability_probability is None:
                raise ValueError("vulnerability_probability is required in FAIR mode.")
            if self.vulnerability_probability.max > 1.0:
                raise ValueError(
                    "vulnerability_probability must be within [0.0, 1.0]."
                )
        return self

    def effective_annual_frequency_range(self) -> PertRange:
        """Resolve effective annualized Loss Event Frequency (LEF) PertRange."""
        if self.annual_frequency is not None:
            return self.annual_frequency
        if self.threat_event_frequency is None or self.vulnerability_probability is None:
            raise ValueError("Both threat_event_frequency and vulnerability_probability are required.")
        return PertRange(
            min=self.threat_event_frequency.min * self.vulnerability_probability.min,
            most_likely=(
                self.threat_event_frequency.most_likely
                * self.vulnerability_probability.most_likely
            ),
            max=self.threat_event_frequency.max * self.vulnerability_probability.max,
        )


def _zero_range() -> PertRange:
    return PertRange(min=0.0, most_likely=0.0, max=0.0)


class LossBreakdown(BaseModel):
    """Non-overlapping operational loss breakdown with correlated overlap guard.

    Statutory/regulatory fines are intentionally absent and must NEVER be included here.
    """

    model_config = ConfigDict(extra="forbid")

    downtime_cost: PertRange = Field(default_factory=_zero_range)
    recovery_cost: PertRange = Field(default_factory=_zero_range)
    incident_response_cost: PertRange = Field(default_factory=_zero_range)
    revenue_impact: PertRange = Field(default_factory=_zero_range)
    third_party_contractual_cost: PertRange = Field(default_factory=_zero_range)
    correlated_overlap_deduction: PertRange = Field(default_factory=_zero_range)

    @model_validator(mode="after")
    def _validate_net_loss(self) -> "LossBreakdown":
        components = (
            self.downtime_cost,
            self.recovery_cost,
            self.incident_response_cost,
            self.revenue_impact,
            self.third_party_contractual_cost,
        )
        net_min = sum(c.min for c in components) - self.correlated_overlap_deduction.min
        net_ml = (
            sum(c.most_likely for c in components)
            - self.correlated_overlap_deduction.most_likely
        )
        net_max = sum(c.max for c in components) - self.correlated_overlap_deduction.max
        if net_min < 0.0 or net_ml < 0.0 or net_max < 0.0:
            raise ValueError(
                "correlated_overlap_deduction cannot exceed total operational loss components."
            )
        if net_min > net_ml or net_ml > net_max:
            raise ValueError(
                "Net operational loss after correlated_overlap_deduction must satisfy "
                "min <= most_likely <= max."
            )
        return self

    def net_loss_range(self) -> PertRange:
        """Compute net operational loss PertRange after correlated overlap deduction."""
        components = (
            self.downtime_cost,
            self.recovery_cost,
            self.incident_response_cost,
            self.revenue_impact,
            self.third_party_contractual_cost,
        )
        return PertRange(
            min=sum(c.min for c in components) - self.correlated_overlap_deduction.min,
            most_likely=(
                sum(c.most_likely for c in components)
                - self.correlated_overlap_deduction.most_likely
            ),
            max=sum(c.max for c in components) - self.correlated_overlap_deduction.max,
        )


class LossMagnitudeSpec(BaseModel):
    """Operational loss magnitude defined directly or via structured non-overlapping components."""

    model_config = ConfigDict(extra="forbid")

    direct_loss: PertRange | None = None
    breakdown: LossBreakdown | None = None

    @model_validator(mode="after")
    def _validate_one_mode(self) -> "LossMagnitudeSpec":
        if (self.direct_loss is None) == (self.breakdown is None):
            raise ValueError("Provide exactly one of direct_loss or breakdown.")
        return self

    def effective_loss_range(self) -> PertRange:
        if self.direct_loss is not None:
            return self.direct_loss
        if self.breakdown is None:
            raise ValueError("Loss breakdown is required when direct_loss is not provided.")
        return self.breakdown.net_loss_range()


class RiskScenarioInput(BaseModel):
    """Validated input specification for a single financial/operational risk scenario."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    asset_id: str = Field(..., min_length=1)
    asset_criticality: AssetCriticality = AssetCriticality.HIGH
    currency: str = "INR"
    time_horizon_years: float = Field(default=1.0, gt=0.0, le=10.0)
    frequency: FrequencySpec
    loss_magnitude: LossMagnitudeSpec
    linked_finding_ids: list[str] = Field(default_factory=list)
    linked_dpdp_controls: list[str] = Field(default_factory=list)
    seed: int = 42
    iterations: int = Field(default=5000, ge=100, le=200000)
    assumptions: list[str] = Field(..., min_length=1)
    uncertainty_notes: list[str] = Field(..., min_length=1)
    missing_inputs: list[str] = Field(default_factory=list)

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

    @field_validator("missing_inputs")
    @classmethod
    def _redact_missing(cls, v: list[str]) -> list[str]:
        return [redact_evidence_text(str(item)).strip() for item in v if str(item).strip()]


class MonteCarloSummary(BaseModel):
    """Reproducible seeded Monte Carlo simulation summary with mandatory assumptions."""

    model_config = ConfigDict(extra="forbid")

    seed: int
    iterations: int = Field(..., ge=100)
    distribution: Literal["triangular"] = "triangular"
    currency: str
    mean: float = Field(..., ge=0.0)
    std_dev: float = Field(..., ge=0.0)
    min: float = Field(..., ge=0.0)
    p10: float = Field(..., ge=0.0)
    p50: float = Field(..., ge=0.0)
    p90: float = Field(..., ge=0.0)
    p95: float = Field(..., ge=0.0)
    max: float = Field(..., ge=0.0)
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
    def _validate_quantiles(self) -> "MonteCarloSummary":
        if not (self.min <= self.p10 <= self.p50 <= self.p90 <= self.p95 <= self.max):
            raise ValueError("Monte Carlo percentiles must be monotonic: min <= p10 <= p50 <= p90 <= p95 <= max.")
        return self


class ScenarioRiskEstimate(BaseModel):
    """Complete E24 output for one operational risk scenario."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    asset_id: str = Field(..., min_length=1)
    asset_criticality: AssetCriticality
    currency: str
    time_horizon_years: float = Field(..., gt=0.0)
    point_frequency: float = Field(..., ge=0.0)
    point_loss_magnitude: float = Field(..., ge=0.0)
    expected_annual_loss: float = Field(..., ge=0.0)
    pert_expected_annual_loss: float = Field(..., ge=0.0)
    expected_horizon_loss: float = Field(..., ge=0.0)
    scenario_range: PertRange
    monte_carlo: MonteCarloSummary
    sensitivity_drivers: dict[str, float]
    double_counting_guard_applied: bool
    statutory_penalties_excluded: Literal[True] = True
    assumptions: list[str] = Field(..., min_length=1)
    uncertainty_notes: list[str] = Field(..., min_length=1)
    missing_inputs: list[str] = Field(default_factory=list)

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
    def _validate_consistency_and_claims(self) -> "ScenarioRiskEstimate":
        expected = self.point_frequency * self.point_loss_magnitude
        if not math.isclose(self.expected_annual_loss, expected, rel_tol=1e-9, abs_tol=1e-9):
            raise ValueError("expected_annual_loss must equal point_frequency * point_loss_magnitude.")
        assert_no_prohibited_claims(self.model_dump(mode="json"))
        return self


class StatutoryPenaltyContext(BaseModel):
    """DPDP statutory penalty ceilings referenced from WO-11, strictly separated from loss."""

    model_config = ConfigDict(extra="forbid")

    engine_id: str = "E22"
    pack_id: str
    pack_version: str
    pack_digest_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    as_of_date: date
    summation_prohibited: Literal[True] = True
    prediction_prohibited: Literal[True] = True
    included_in_expected_loss: Literal[False] = False
    predicted_fine: None = None
    mandatory_caveat: str = MANDATORY_PENALTY_CAVEAT
    linked_control_commencement: dict[str, str] = Field(default_factory=dict)
    referenced_ceilings: list[StatutoryPenaltyEntry] = Field(default_factory=list)

    @model_validator(mode="after")
    def _enforce_legal_honesty(self) -> "StatutoryPenaltyContext":
        if self.mandatory_caveat != MANDATORY_PENALTY_CAVEAT:
            raise ValueError("mandatory_caveat must match WO-11 MANDATORY_PENALTY_CAVEAT.")
        for entry in self.referenced_ceilings:
            if entry.mandatory_caveat != MANDATORY_PENALTY_CAVEAT:
                raise ValueError("Every statutory ceiling entry must preserve MANDATORY_PENALTY_CAVEAT.")
        serialized = json.dumps(self.model_dump(mode="json"), default=str)
        assert_no_prohibited_claims(serialized)
        for forbidden_sum in _SUMMED_DPDP_CEILINGS:
            if forbidden_sum in serialized:
                raise ProhibitedComplianceClaimError(
                    "Summed DPDP statutory penalty ceiling detected in output."
                )
        return self


class RiskAssessmentReport(BaseModel):
    """Complete E24 risk report with provenance, assumptions, and statutory separation."""

    model_config = ConfigDict(extra="forbid")

    engine_id: Literal["E24"] = "E24"
    engine_version: str = E24_ENGINE_VERSION
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    scan_id: str = Field(..., min_length=1)
    asset_id: str = Field(..., min_length=1)
    currency: str
    as_of_date: date
    disclaimer: str = MANDATORY_RISK_DISCLAIMER
    coverage_limitations: list[str] = Field(..., min_length=1)
    scenarios: list[ScenarioRiskEstimate] = Field(..., min_length=1)
    aggregate_expected_annual_loss: float = Field(..., ge=0.0)
    aggregate_monte_carlo: MonteCarloSummary
    statutory_penalty_context: StatutoryPenaltyContext | None = None
    assumptions: list[str] = Field(..., min_length=1)
    uncertainty_notes: list[str] = Field(..., min_length=1)
    provenance: FindingProvenance
    evidence_state: EvidenceState
    report_digest_sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")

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
    def _enforce_report_invariants(self) -> "RiskAssessmentReport":
        if self.provenance.engine_id != E24_ENGINE_ID or not self.provenance.is_complete():
            raise ValueError("RiskAssessmentReport requires complete E24 provenance.")
        if self.evidence_state == EvidenceState.PASS and self.provenance.fallback:
            raise ValueError("Fallback risk run cannot emit EvidenceState.PASS.")
        expected_agg = sum(s.expected_annual_loss for s in self.scenarios)
        if not math.isclose(self.aggregate_expected_annual_loss, expected_agg, rel_tol=1e-9, abs_tol=1e-9):
            raise ValueError(
                "aggregate_expected_annual_loss must equal the sum of operational scenario "
                "expected_annual_loss values only (statutory ceilings must never be added)."
            )
        for scenario in self.scenarios:
            if scenario.currency != self.currency:
                raise ValueError("All scenarios in a RiskAssessmentReport must share report currency.")
        payload = self.model_dump(mode="json")
        assert_no_prohibited_claims(payload)
        serialized = json.dumps(payload, default=str)
        for forbidden_sum in _SUMMED_DPDP_CEILINGS:
            if forbidden_sum in serialized:
                raise ProhibitedComplianceClaimError(
                    "Summed DPDP statutory penalty ceiling detected in RiskAssessmentReport."
                )
        return self


def _sample_scenario_losses(
    freq_range: PertRange,
    loss_range: PertRange,
    *,
    rng: random.Random,
    iterations: int,
) -> list[float]:
    """Generate seeded triangular Monte Carlo annual loss samples."""
    samples: list[float] = []
    f_min, f_mode, f_max = freq_range.min, freq_range.most_likely, freq_range.max
    l_min, l_mode, l_max = loss_range.min, loss_range.most_likely, loss_range.max
    for _ in range(iterations):
        f_draw = rng.triangular(f_min, f_max, f_mode)
        l_draw = rng.triangular(l_min, l_max, l_mode)
        samples.append(f_draw * l_draw)
    return samples


def evaluate_risk_scenario(scenario: RiskScenarioInput) -> ScenarioRiskEstimate:
    """Evaluate expected annual loss, scenario range, sensitivity, and seeded Monte Carlo."""
    freq_range = scenario.frequency.effective_annual_frequency_range()
    loss_range = scenario.loss_magnitude.effective_loss_range()

    # Deterministic single-point expected annual loss = frequency * loss_magnitude.
    point_freq = freq_range.most_likely
    point_loss = loss_range.most_likely
    expected_annual_loss = point_freq * point_loss
    pert_eal = freq_range.pert_mean() * loss_range.pert_mean()
    expected_horizon_loss = expected_annual_loss * scenario.time_horizon_years

    scenario_range = PertRange(
        min=freq_range.min * loss_range.min,
        most_likely=expected_annual_loss,
        max=freq_range.max * loss_range.max,
    )

    rng = random.Random(scenario.seed)
    samples = _sample_scenario_losses(
        freq_range,
        loss_range,
        rng=rng,
        iterations=scenario.iterations,
    )
    stats = summarize_samples(samples)

    uncertainty_notes = list(scenario.uncertainty_notes)
    double_counting_guard = scenario.loss_magnitude.breakdown is not None

    mc_summary = MonteCarloSummary(
        seed=scenario.seed,
        iterations=scenario.iterations,
        distribution="triangular",
        currency=scenario.currency,
        mean=stats["mean"],
        std_dev=stats["std_dev"],
        min=stats["min"],
        p10=stats["p10"],
        p50=stats["p50"],
        p90=stats["p90"],
        p95=stats["p95"],
        max=stats["max"],
        assumptions=list(scenario.assumptions),
        uncertainty_notes=uncertainty_notes,
    )

    # One-at-a-time deterministic sensitivity around point estimate.
    sensitivity_drivers = {
        "frequency_low_eal": freq_range.min * point_loss,
        "frequency_high_eal": freq_range.max * point_loss,
        "loss_low_eal": point_freq * loss_range.min,
        "loss_high_eal": point_freq * loss_range.max,
        "frequency_swing": (freq_range.max - freq_range.min) * point_loss,
        "loss_swing": point_freq * (loss_range.max - loss_range.min),
    }

    return ScenarioRiskEstimate(
        scenario_id=scenario.scenario_id,
        title=scenario.title,
        asset_id=scenario.asset_id,
        asset_criticality=scenario.asset_criticality,
        currency=scenario.currency,
        time_horizon_years=scenario.time_horizon_years,
        point_frequency=point_freq,
        point_loss_magnitude=point_loss,
        expected_annual_loss=expected_annual_loss,
        pert_expected_annual_loss=pert_eal,
        expected_horizon_loss=expected_horizon_loss,
        scenario_range=scenario_range,
        monte_carlo=mc_summary,
        sensitivity_drivers=sensitivity_drivers,
        double_counting_guard_applied=double_counting_guard,
        assumptions=list(scenario.assumptions),
        uncertainty_notes=uncertainty_notes,
        missing_inputs=list(scenario.missing_inputs),
    )


def build_statutory_penalty_context(
    *,
    linked_dpdp_controls: list[str] | None = None,
    as_of_date: date | datetime | str | None = None,
    policies_dir: Path | None = None,
) -> StatutoryPenaltyContext:
    """Import DPDP Schedule penalty ceilings from WO-11 without summing or predicting fines."""
    pack = load_dpdp_policy_pack(policies_dir=policies_dir)
    schedule = evaluate_commencement_schedule(as_of_date=as_of_date, pack=pack)
    phase_map = {p.phase_id: p for p in schedule.phases}
    pack_digest = sha256_hex(pack.model_dump_json())

    requested_controls = {cid.strip() for cid in (linked_dpdp_controls or []) if cid and cid.strip()}
    control_commencement: dict[str, str] = {}
    linked_items: set[int] = set()

    for ctrl in pack.controls:
        if not requested_controls or ctrl.id in requested_controls:
            phase = phase_map[ctrl.commencement_phase]
            control_commencement[ctrl.id] = (
                f"{phase.status.value} (effective {ctrl.effective_date.isoformat()})"
            )
            if ctrl.id in requested_controls:
                linked_items.add(ctrl.linked_penalty_item)

    referenced: list[StatutoryPenaltyEntry] = []
    for item in pack.statutory_penalties:
        if not requested_controls or item.schedule_item in linked_items:
            referenced.append(
                StatutoryPenaltyEntry(
                    schedule_item=item.schedule_item,
                    related_act_section=item.related_act_section,
                    breach_description=item.breach_description,
                    statutory_ceiling_inr_display=item.statutory_ceiling_inr_display,
                    statutory_ceiling_inr_numeric=item.statutory_ceiling_inr_numeric,
                    mandatory_caveat=item.mandatory_caveat,
                    linked_controls=list(item.linked_controls),
                    source_citation=item.source_citation,
                )
            )

    return StatutoryPenaltyContext(
        pack_id=pack.pack_id,
        pack_version=pack.version,
        pack_digest_sha256=pack_digest,
        as_of_date=schedule.as_of_date,
        linked_control_commencement=control_commencement,
        referenced_ceilings=referenced,
    )


def evaluate_risk_assessment(
    *,
    organization_id: str,
    project_id: str,
    scan_id: str,
    asset_id: str,
    scenarios: list[RiskScenarioInput],
    repo_revision: str = "HEAD",
    environment: str = "isolated",
    scope: str = "assessed_scope",
    seed: int = 42,
    iterations: int = 5000,
    as_of_date: date | datetime | str | None = None,
    include_dpdp_context: bool = True,
    policies_dir: Path | None = None,
    evidence_state: EvidenceState = EvidenceState.POTENTIAL_GAP,
    extra_assumptions: list[str] | None = None,
    extra_uncertainty_notes: list[str] | None = None,
) -> RiskAssessmentReport:
    """Evaluate a portfolio of risk scenarios and build a complete E24 RiskAssessmentReport."""
    if not scenarios:
        raise ValueError("At least one RiskScenarioInput is required.")
    if evidence_state == EvidenceState.PASS:
        raise ValueError(
            "E24 risk scenarios rely on customer assumptions and cannot emit EvidenceState.PASS."
        )

    estimates = [evaluate_risk_scenario(s) for s in scenarios]
    currency = estimates[0].currency
    for est in estimates[1:]:
        if est.currency != currency:
            raise ValueError("All scenarios in evaluate_risk_assessment must use the same currency.")

    # Reproducible joint Monte Carlo aggregation over all scenarios (operational loss only).
    rng = random.Random(seed)
    per_scenario_samples = [
        _sample_scenario_losses(
            s.frequency.effective_annual_frequency_range(),
            s.loss_magnitude.effective_loss_range(),
            rng=rng,
            iterations=iterations,
        )
        for s in scenarios
    ]
    aggregate_samples = [
        sum(per_scenario_samples[idx][i] for idx in range(len(scenarios)))
        for i in range(iterations)
    ]
    agg_stats = summarize_samples(aggregate_samples)

    merged_assumptions: list[str] = []
    seen_assump: set[str] = set()
    for est in estimates:
        for item in est.assumptions:
            if item not in seen_assump:
                merged_assumptions.append(item)
                seen_assump.add(item)
    for item in extra_assumptions or []:
        if item not in seen_assump:
            merged_assumptions.append(item)
            seen_assump.add(item)

    merged_notes: list[str] = []
    seen_notes: set[str] = set()
    for est in estimates:
        for item in est.uncertainty_notes:
            if item not in seen_notes:
                merged_notes.append(item)
                seen_notes.add(item)
    for item in extra_uncertainty_notes or []:
        if item not in seen_notes:
            merged_notes.append(item)
            seen_notes.add(item)

    agg_mc = MonteCarloSummary(
        seed=seed,
        iterations=iterations,
        distribution="triangular",
        currency=currency,
        mean=agg_stats["mean"],
        std_dev=agg_stats["std_dev"],
        min=agg_stats["min"],
        p10=agg_stats["p10"],
        p50=agg_stats["p50"],
        p90=agg_stats["p90"],
        p95=agg_stats["p95"],
        max=agg_stats["max"],
        assumptions=merged_assumptions,
        uncertainty_notes=merged_notes,
    )

    linked_dpdp: list[str] = []
    for s in scenarios:
        for cid in s.linked_dpdp_controls:
            if cid not in linked_dpdp:
                linked_dpdp.append(cid)

    statutory_context: StatutoryPenaltyContext | None = None
    eval_date = (
        evaluate_commencement_schedule(as_of_date=as_of_date, policies_dir=policies_dir).as_of_date
        if include_dpdp_context or as_of_date is None
        else (
            as_of_date.date()
            if isinstance(as_of_date, datetime)
            else (
                as_of_date
                if isinstance(as_of_date, date)
                else datetime.strptime(str(as_of_date)[:10], "%Y-%m-%d").date()
            )
        )
    )
    if include_dpdp_context:
        statutory_context = build_statutory_penalty_context(
            linked_dpdp_controls=linked_dpdp,
            as_of_date=eval_date,
            policies_dir=policies_dir,
        )

    aggregate_eal = sum(est.expected_annual_loss for est in estimates)

    canonical_body = {
        "engine_id": E24_ENGINE_ID,
        "engine_version": E24_ENGINE_VERSION,
        "organization_id": organization_id,
        "project_id": project_id,
        "scan_id": scan_id,
        "asset_id": asset_id,
        "currency": currency,
        "as_of_date": eval_date.isoformat(),
        "scenarios": [e.model_dump(mode="json") for e in estimates],
        "aggregate_expected_annual_loss": aggregate_eal,
        "aggregate_monte_carlo": agg_mc.model_dump(mode="json"),
        "statutory_penalty_context": (
            statutory_context.model_dump(mode="json") if statutory_context else None
        ),
    }
    report_digest = sha256_hex(
        json.dumps(canonical_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    )

    provenance = FindingProvenance(
        engine_id=E24_ENGINE_ID,
        tool_version=E24_ENGINE_VERSION,
        repo_revision=repo_revision,
        environment=environment,
        scope=scope,
        digest=report_digest,
        validation_method="fair_monte_carlo_v1",
        execution_ref=f"risk-e24-{scan_id}",
        fallback=False,
    )

    return RiskAssessmentReport(
        organization_id=organization_id,
        project_id=project_id,
        scan_id=scan_id,
        asset_id=asset_id,
        currency=currency,
        as_of_date=eval_date,
        coverage_limitations=list(DEFAULT_RISK_COVERAGE_LIMITATIONS),
        scenarios=estimates,
        aggregate_expected_annual_loss=aggregate_eal,
        aggregate_monte_carlo=agg_mc,
        statutory_penalty_context=statutory_context,
        assumptions=merged_assumptions,
        uncertainty_notes=merged_notes,
        provenance=provenance,
        evidence_state=evidence_state,
        report_digest_sha256=report_digest,
    )


def _severity_from_criticality(criticality: AssetCriticality) -> Severity:
    if criticality == AssetCriticality.CRITICAL:
        return Severity.CRITICAL
    if criticality == AssetCriticality.HIGH:
        return Severity.HIGH
    if criticality == AssetCriticality.MEDIUM:
        return Severity.MEDIUM
    return Severity.LOW


def build_risk_canonical_finding(
    estimate: ScenarioRiskEstimate,
    *,
    organization_id: str,
    project_id: str,
    scan_id: str,
    repo_revision: str = "HEAD",
    environment: str = "isolated",
    scope: str = "assessed_scope",
    file_path: str = "risk/assumptions.json",
    evidence_state: EvidenceState = EvidenceState.POTENTIAL_GAP,
    compliance_controls: list[str] | None = None,
) -> CanonicalFinding:
    """Emit a WO-04 CanonicalFinding for an E24 risk scenario with complete provenance."""
    if evidence_state == EvidenceState.PASS:
        raise ValueError(
            "E24 probabilistic risk estimates cannot emit EvidenceState.PASS."
        )

    serialized_estimate = json.dumps(
        estimate.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    estimate_digest = sha256_hex(serialized_estimate)

    excerpt = (
        f"EAL={estimate.currency} {estimate.expected_annual_loss:,.2f} "
        f"(p50={estimate.monte_carlo.p50:,.2f}, p95={estimate.monte_carlo.p95:,.2f}); "
        f"assumptions={len(estimate.assumptions)}; statutory_penalties_excluded=True"
    )
    evidence_ref = EvidenceReference(
        evidence_id=f"e24-{estimate.scenario_id}-{estimate_digest[:12]}",
        storage_uri=f"evidence://{organization_id}/{project_id}/e24/{estimate.scenario_id}.json",
        artifact_digest_sha256=estimate_digest,
        tier=EvidenceTier.E4_ORG_ATTESTATION,
        redacted_excerpt=excerpt,
        content_type="application/json",
    )

    provenance = FindingProvenance(
        engine_id=E24_ENGINE_ID,
        tool_version=E24_ENGINE_VERSION,
        repo_revision=repo_revision,
        environment=environment,
        scope=scope,
        digest=estimate_digest,
        validation_method="fair_monte_carlo_v1",
        execution_ref=f"risk-e24-{scan_id}-{estimate.scenario_id}",
        fallback=False,
    )

    fingerprint = sha256_hex(
        f"{E24_ENGINE_ID}:{estimate.scenario_id}:{estimate.asset_id}:{estimate_digest}"
    )

    description = (
        f"Modeled expected annual operational loss: {estimate.currency} "
        f"{estimate.expected_annual_loss:,.2f} (range {estimate.scenario_range.min:,.2f} - "
        f"{estimate.scenario_range.max:,.2f}; Monte Carlo p50={estimate.monte_carlo.p50:,.2f}, "
        f"p95={estimate.monte_carlo.p95:,.2f}). "
        f"Assumptions: {'; '.join(estimate.assumptions)}. "
        f"Uncertainty: {'; '.join(estimate.uncertainty_notes)}. "
        f"Statutory regulatory ceilings are excluded from expected operational loss."
    )

    return CanonicalFinding(
        organization_id=organization_id,
        project_id=project_id,
        scan_id=scan_id,
        asset_id=estimate.asset_id,
        category="financial_operational_risk",
        title=f"Financial & Operational Risk Scenario: {estimate.title}",
        description=description,
        severity=_severity_from_criticality(estimate.asset_criticality),
        confidence=Confidence.MEDIUM,
        evidence_state=evidence_state,
        validation_state=FindingLifecycleState.DISCOVERED,
        engine_id=E24_ENGINE_ID,
        engine_version=E24_ENGINE_VERSION,
        rule_id=f"E24-RISK-{estimate.scenario_id}",
        canonical_rule_id=f"RISK-{estimate.scenario_id}",
        location=FindingLocation(file_path=file_path, start_line=1, end_line=1),
        evidence_references=[evidence_ref],
        compliance_controls=list(compliance_controls or []),
        provenance=provenance,
        authorization=AuthorizationMetadata(
            organization_id=organization_id,
            project_id=project_id,
        ),
        fingerprint=fingerprint,
        raw_artifact_digest=estimate_digest,
    )


def build_e24_unavailable_or_error_finding(
    *,
    organization_id: str,
    project_id: str,
    scan_id: str,
    asset_id: str,
    reason: str,
    evidence_state: Literal[EvidenceState.NOT_VERIFIED, EvidenceState.ERROR] = EvidenceState.NOT_VERIFIED,
    repo_revision: str = "HEAD",
    environment: str = "isolated",
    scope: str = "assessed_scope",
) -> CanonicalFinding:
    """Emit an honest NOT_VERIFIED or ERROR CanonicalFinding when inputs/engine fail."""
    safe_reason = redact_evidence_text(reason).strip() or "E24 inputs unavailable."
    payload_digest = sha256_hex(f"{E24_ENGINE_ID}:{scan_id}:{asset_id}:{safe_reason}")
    return CanonicalFinding(
        organization_id=organization_id,
        project_id=project_id,
        scan_id=scan_id,
        asset_id=asset_id,
        category="financial_operational_risk",
        title="Financial & Operational Risk Assessment Incomplete",
        description=safe_reason,
        severity=Severity.INFO,
        confidence=Confidence.LOW,
        evidence_state=evidence_state,
        validation_state=FindingLifecycleState.DISCOVERED,
        engine_id=E24_ENGINE_ID,
        engine_version=E24_ENGINE_VERSION,
        rule_id="E24-ASSESSMENT-STATUS",
        canonical_rule_id="E24-ASSESSMENT-STATUS",
        location=FindingLocation(file_path="risk/assumptions.json", start_line=1, end_line=1),
        evidence_references=[
            EvidenceReference(
                evidence_id=f"e24-status-{payload_digest[:12]}",
                storage_uri=f"evidence://{organization_id}/{project_id}/e24/status.json",
                artifact_digest_sha256=payload_digest,
                tier=EvidenceTier.E4_ORG_ATTESTATION,
                redacted_excerpt=safe_reason,
            )
        ],
        provenance=FindingProvenance(
            engine_id=E24_ENGINE_ID,
            tool_version=E24_ENGINE_VERSION,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            digest=payload_digest,
            validation_method="fair_monte_carlo_v1",
            execution_ref=f"risk-e24-{scan_id}-status",
            fallback=False,
        ),
        authorization=AuthorizationMetadata(
            organization_id=organization_id,
            project_id=project_id,
        ),
        fingerprint=payload_digest,
        raw_artifact_digest=payload_digest,
    )
