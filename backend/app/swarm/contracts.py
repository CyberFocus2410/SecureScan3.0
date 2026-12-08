"""Strict Pydantic v2 input/output contracts for all 24 SecureScan Swarm agents (WO-06).

Invariants enforced at the contract boundary:
- All models use ConfigDict(extra="forbid") — unknown fields are rejected, never stripped.
- Schema violations raise SchemaViolationError — invalid model output is NEVER silently repaired.
- A24 (Assurance & Reporting) rejects any finding missing non-empty `evidence_refs`.
- A22 (Remediation) enforces `requires_human_approval=True` and `auto_apply=False`.
- A23 (Independent Verification) enforces independence from the patch proposer (`A22`).
- A21 (Correlation) enforces `edge_label="inferred"` on AI-inferred graph links.
- A19/A20 enforce versioned policy pack citations and explicit financial assumptions.
"""
from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from app.core.domain_enums import Confidence, Severity
from app.evidence.schemas import EvidenceState, redact_evidence_text

VALID_AGENT_IDS: frozenset[str] = frozenset(f"A{i:02d}" for i in range(1, 25))
SPECIALIST_AGENT_IDS: frozenset[str] = frozenset(f"A{i:02d}" for i in range(2, 25))


class SchemaViolationError(ValueError):
    """Raised when agent input or output violates its strict Pydantic contract."""


def _require_non_empty_str(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty.")
    return cleaned


def _redact_strict_str(value: Any, *, field_name: str = "text") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    return redact_evidence_text(value)


class UntrustedContextBlock(BaseModel):
    """Delimiter-wrapped untrusted input block passed to an agent."""

    model_config = ConfigDict(extra="forbid")

    source_type: Literal[
        "repo_content",
        "scanner_output",
        "upstream_observation",
        "api_schema",
        "policy_excerpt",
        "test_output",
    ]
    provenance_ref: str = Field(..., min_length=1)
    nonce: str = Field(..., min_length=8)
    wrapped_content: str = Field(..., min_length=1)

    @model_validator(mode="after")
    def _validate_delimiter_envelope(self) -> "UntrustedContextBlock":
        start_marker = f"<<<UNTRUSTED_DATA:{self.nonce}:source={self.source_type}>>>"
        end_marker = f"<<<END_UNTRUSTED_DATA:{self.nonce}>>>"
        if not self.wrapped_content.startswith(start_marker) or not self.wrapped_content.endswith(end_marker):
            raise ValueError("UntrustedContextBlock must be enclosed in matching nonce delimiters.")
        return self


class SwarmUsage(BaseModel):
    """Token and step accounting reported per agent task."""

    model_config = ConfigDict(extra="forbid")

    prompt_tokens: int = Field(..., ge=0)
    completion_tokens: int = Field(..., ge=0)
    total_tokens: int = Field(..., ge=0)
    steps_taken: int = Field(..., ge=0)
    tool_calls: int = Field(..., ge=0)
    model_id: str = Field(..., min_length=1)


class SwarmCoverageSummary(BaseModel):
    """Honest coverage accounting — never hides unverified or errored scope."""

    model_config = ConfigDict(extra="forbid")

    assessed_items: int = Field(..., ge=0)
    total_items: int = Field(..., ge=0)
    not_verified_items: int = Field(..., ge=0)
    limitations: list[str] = Field(default_factory=list)


class SwarmObservation(BaseModel):
    """Typed, secret-redacted observation emitted by an agent."""

    model_config = ConfigDict(extra="forbid")

    observation_id: str = Field(..., min_length=1)
    summary: str = Field(..., min_length=1)
    severity_hint: Severity | None = None
    confidence_hint: Confidence | None = None
    evidence_refs: list[str] = Field(default_factory=list)

    @field_validator("summary", mode="before")
    @classmethod
    def _scrub_summary(cls, v: Any) -> str:
        scrubbed = _redact_strict_str(v, field_name="summary")
        if not scrubbed.strip():
            raise ValueError("summary must not be empty.")
        return scrubbed


class SwarmBaseInput(BaseModel):
    """Base input contract shared across all 24 agents."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    assessment_id: str = Field(..., min_length=1)
    agent_id: str
    repo_revision: str = Field(..., min_length=1)
    evidence_ids: list[str] = Field(default_factory=list)
    untrusted_context: list[UntrustedContextBlock] = Field(default_factory=list)


class SwarmBaseOutput(BaseModel):
    """Base output contract shared across all 24 agents."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str
    task_id: str = Field(..., min_length=1)
    status: Literal["completed", "blocked", "insufficient_evidence", "error"]
    observations: list[SwarmObservation] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    proposed_next_steps: list[str] = Field(default_factory=list)
    uncertainty: str = ""
    coverage: SwarmCoverageSummary
    usage: SwarmUsage

    @field_validator("uncertainty", mode="before")
    @classmethod
    def _scrub_uncertainty(cls, v: Any) -> str:
        return _redact_strict_str(v, field_name="uncertainty")


# ---------------------------------------------------------------------------
# Group 1: Planning & Context (A01-A04)
# ---------------------------------------------------------------------------


class PlannedTaskNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(..., min_length=1)
    agent_id: str
    depends_on: list[str] = Field(default_factory=list)
    purpose: str = Field(..., min_length=1)

    @field_validator("agent_id")
    @classmethod
    def _must_be_registered_specialist(cls, v: str) -> str:
        if v not in SPECIALIST_AGENT_IDS:
            raise ValueError(f"A01 may only schedule registered agents A02-A24, got '{v}'.")
        return v


class A01MasterOrchestratorInput(SwarmBaseInput):
    agent_id: Literal["A01"] = "A01"
    requested_stages: list[str] = Field(default_factory=list)
    available_engines: dict[str, str] = Field(default_factory=dict)


class A01MasterOrchestratorOutput(SwarmBaseOutput):
    agent_id: Literal["A01"] = "A01"
    planned_tasks: list[PlannedTaskNode] = Field(..., min_length=1)
    lifecycle_stage: str = Field(..., min_length=1)
    policy_override_requested: Literal[False] = False


class A02ArchitectureInput(SwarmBaseInput):
    agent_id: Literal["A02"] = "A02"
    component_hints: list[str] = Field(default_factory=list)


class TopologyEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(..., min_length=1)
    target: str = Field(..., min_length=1)
    relation: str = Field(..., min_length=1)


class A02ArchitectureOutput(SwarmBaseOutput):
    agent_id: Literal["A02"] = "A02"
    frameworks: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    trust_boundaries: list[str] = Field(default_factory=list)
    topology_edges: list[TopologyEdge] = Field(default_factory=list)


class CodeSnippetRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(..., min_length=1)
    start_line: int = Field(..., ge=1)
    end_line: int = Field(..., ge=1)
    redacted_excerpt: str = ""

    @field_validator("redacted_excerpt", mode="before")
    @classmethod
    def _scrub(cls, v: Any) -> str:
        return _redact_strict_str(v, field_name="redacted_excerpt")


class A03RepositoryIntelligenceInput(SwarmBaseInput):
    agent_id: Literal["A03"] = "A03"
    target_paths: list[str] = Field(default_factory=list)


class A03RepositoryIntelligenceOutput(SwarmBaseOutput):
    agent_id: Literal["A03"] = "A03"
    indexed_files: list[str] = Field(default_factory=list)
    retrieved_snippets: list[CodeSnippetRef] = Field(default_factory=list)
    change_summary: str = ""


class ThreatScenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    threat_id: str = Field(..., min_length=1)
    stride_category: str = Field(..., min_length=1)
    affected_asset: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)


class A04ThreatModelingInput(SwarmBaseInput):
    agent_id: Literal["A04"] = "A04"
    architecture_summary: str = ""


class A04ThreatModelingOutput(SwarmBaseOutput):
    agent_id: Literal["A04"] = "A04"
    assets: list[str] = Field(default_factory=list)
    threat_scenarios: list[ThreatScenario] = Field(default_factory=list)
    security_requirements: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Group 2: Engineering (A05-A11)
# ---------------------------------------------------------------------------


class CodeIssueItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., min_length=1)
    file_path: str = Field(..., min_length=1)
    line: int = Field(..., ge=1)
    message: str = Field(..., min_length=1)


class A05CodeIntelligenceInput(SwarmBaseInput):
    agent_id: Literal["A05"] = "A05"
    file_paths: list[str] = Field(default_factory=list)


class A05CodeIntelligenceOutput(SwarmBaseOutput):
    agent_id: Literal["A05"] = "A05"
    code_issues: list[CodeIssueItem] = Field(default_factory=list)
    complexity_hotspots: list[str] = Field(default_factory=list)


class A06BuildRuntimeInput(SwarmBaseInput):
    agent_id: Literal["A06"] = "A06"
    build_targets: list[str] = Field(default_factory=list)


class A06BuildRuntimeOutput(SwarmBaseOutput):
    agent_id: Literal["A06"] = "A06"
    build_diagnostics: list[str] = Field(default_factory=list)
    runtime_failures: list[str] = Field(default_factory=list)


class A07FunctionalTestingInput(SwarmBaseInput):
    agent_id: Literal["A07"] = "A07"
    test_suites: list[str] = Field(default_factory=list)


class A07FunctionalTestingOutput(SwarmBaseOutput):
    agent_id: Literal["A07"] = "A07"
    test_cases_evaluated: int = Field(..., ge=0)
    behavioral_gaps: list[str] = Field(default_factory=list)


class ApiEndpointRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: str = Field(..., min_length=1)
    path: str = Field(..., min_length=1)
    auth_required: bool


class A08ApiIntelligenceInput(SwarmBaseInput):
    agent_id: Literal["A08"] = "A08"
    spec_paths: list[str] = Field(default_factory=list)


class A08ApiIntelligenceOutput(SwarmBaseOutput):
    agent_id: Literal["A08"] = "A08"
    endpoints: list[ApiEndpointRecord] = Field(default_factory=list)
    integration_risks: list[str] = Field(default_factory=list)


class A09DatabaseIntelligenceInput(SwarmBaseInput):
    agent_id: Literal["A09"] = "A09"
    schema_paths: list[str] = Field(default_factory=list)


class A09DatabaseIntelligenceOutput(SwarmBaseOutput):
    agent_id: Literal["A09"] = "A09"
    data_models: list[str] = Field(default_factory=list)
    query_findings: list[str] = Field(default_factory=list)
    permission_notes: list[str] = Field(default_factory=list)


class A10PerformanceInput(SwarmBaseInput):
    agent_id: Literal["A10"] = "A10"
    target_routes: list[str] = Field(default_factory=list)


class A10PerformanceOutput(SwarmBaseOutput):
    agent_id: Literal["A10"] = "A10"
    bottlenecks: list[str] = Field(default_factory=list)
    resource_metrics: dict[str, float] = Field(default_factory=dict)


class A11AccessibilityUxInput(SwarmBaseInput):
    agent_id: Literal["A11"] = "A11"
    ui_routes: list[str] = Field(default_factory=list)


class A11AccessibilityUxOutput(SwarmBaseOutput):
    agent_id: Literal["A11"] = "A11"
    accessibility_issues: list[str] = Field(default_factory=list)
    ux_errors: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Group 3: Cybersecurity (A12-A17)
# ---------------------------------------------------------------------------


class SecurityFindingCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    severity: Severity
    file_path: str = Field(..., min_length=1)
    evidence_refs: list[str] = Field(..., min_length=1)


class A12ApplicationSecurityInput(SwarmBaseInput):
    agent_id: Literal["A12"] = "A12"
    scan_scope: list[str] = Field(default_factory=list)


class A12ApplicationSecurityOutput(SwarmBaseOutput):
    agent_id: Literal["A12"] = "A12"
    security_findings: list[SecurityFindingCandidate] = Field(default_factory=list)


class A13AuthAuthzInput(SwarmBaseInput):
    agent_id: Literal["A13"] = "A13"
    auth_routes: list[str] = Field(default_factory=list)


class A13AuthAuthzOutput(SwarmBaseOutput):
    agent_id: Literal["A13"] = "A13"
    auth_boundaries: list[str] = Field(default_factory=list)
    access_control_gaps: list[str] = Field(default_factory=list)


class CredentialExposureRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(..., min_length=1)
    secret_type: str = Field(..., min_length=1)
    redacted_preview: str = Field(..., min_length=1)

    @field_validator("file_path", "secret_type", "redacted_preview", mode="before")
    @classmethod
    def _scrub_exposure_fields(cls, v: Any) -> str:
        return _redact_strict_str(v)


class A14CredentialIntelligenceInput(SwarmBaseInput):
    agent_id: Literal["A14"] = "A14"
    secret_scan_scope: list[str] = Field(default_factory=list)


class A14CredentialIntelligenceOutput(SwarmBaseOutput):
    agent_id: Literal["A14"] = "A14"
    credential_exposures: list[CredentialExposureRecord] = Field(default_factory=list)
    rotation_recommendations: list[str] = Field(default_factory=list)


class VulnerablePackageItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    package_name: str = Field(..., min_length=1)
    version: str = Field(..., min_length=1)
    advisory_id: str = Field(..., min_length=1)


class A15SupplyChainInput(SwarmBaseInput):
    agent_id: Literal["A15"] = "A15"
    manifest_paths: list[str] = Field(default_factory=list)


class A15SupplyChainOutput(SwarmBaseOutput):
    agent_id: Literal["A15"] = "A15"
    vulnerable_packages: list[VulnerablePackageItem] = Field(default_factory=list)
    license_notes: list[str] = Field(default_factory=list)


class A16CloudInfrastructureInput(SwarmBaseInput):
    agent_id: Literal["A16"] = "A16"
    iac_paths: list[str] = Field(default_factory=list)


class A16CloudInfrastructureOutput(SwarmBaseOutput):
    agent_id: Literal["A16"] = "A16"
    infra_misconfigs: list[str] = Field(default_factory=list)
    container_policy_gaps: list[str] = Field(default_factory=list)


class A17AiSecurityInput(SwarmBaseInput):
    agent_id: Literal["A17"] = "A17"
    llm_surface_paths: list[str] = Field(default_factory=list)


class A17AiSecurityOutput(SwarmBaseOutput):
    agent_id: Literal["A17"] = "A17"
    ai_risks: list[str] = Field(default_factory=list)
    rag_boundary_notes: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Group 4: Compliance & Business (A18-A20)
# ---------------------------------------------------------------------------


class A18PrivacyDpdpInput(SwarmBaseInput):
    agent_id: Literal["A18"] = "A18"
    as_of_date: str = Field(..., min_length=1)
    policy_pack_version: str = Field(..., min_length=1)


class A18PrivacyDpdpOutput(SwarmBaseOutput):
    agent_id: Literal["A18"] = "A18"
    personal_data_flows: list[str] = Field(default_factory=list)
    dpdp_safeguard_gaps: list[str] = Field(default_factory=list)


class ComplianceControlCitation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    control_id: str = Field(..., min_length=1)
    policy_pack_version: str = Field(..., min_length=1)
    source_citation: str = Field(..., min_length=1)
    evidence_state: EvidenceState


class A19RegulatoryComplianceInput(SwarmBaseInput):
    agent_id: Literal["A19"] = "A19"
    frameworks: list[str] = Field(default_factory=list)
    policy_pack_version: str = Field(..., min_length=1)


class A19RegulatoryComplianceOutput(SwarmBaseOutput):
    agent_id: Literal["A19"] = "A19"
    applicable_regulations: list[ComplianceControlCitation] = Field(default_factory=list)
    certification_claimed: Literal[False] = False


class LossScenarioItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(..., min_length=1)
    frequency_per_year_min: float = Field(..., ge=0.0)
    frequency_per_year_max: float = Field(..., ge=0.0)
    loss_min_usd: float = Field(..., ge=0.0)
    loss_max_usd: float = Field(..., ge=0.0)


class A20FinancialRiskInput(SwarmBaseInput):
    agent_id: Literal["A20"] = "A20"
    asset_criticality: str = Field(..., min_length=1)


class A20FinancialRiskOutput(SwarmBaseOutput):
    agent_id: Literal["A20"] = "A20"
    loss_scenarios: list[LossScenarioItem] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    statutory_maxima_summed: Literal[False] = False

    @model_validator(mode="after")
    def _require_assumptions_for_scenarios(self) -> "A20FinancialRiskOutput":
        if self.loss_scenarios and not self.assumptions:
            raise ValueError("Financial loss scenarios require explicit non-empty assumptions.")
        return self


# ---------------------------------------------------------------------------
# Group 5: Correlation, Remediation, Independent Verification & Reporting (A21-A24)
# ---------------------------------------------------------------------------


class CorrelationCluster(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cluster_id: str = Field(..., min_length=1)
    finding_ids: list[str] = Field(..., min_length=1)
    root_cause_summary: str = Field(..., min_length=1)


class InferredGraphLink(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_node: str = Field(..., min_length=1)
    target_node: str = Field(..., min_length=1)
    edge_label: Literal["inferred"] = "inferred"
    rationale: str = Field(..., min_length=1)


class A21CorrelationInput(SwarmBaseInput):
    agent_id: Literal["A21"] = "A21"
    specialist_evidence_ids: list[str] = Field(default_factory=list)


class A21CorrelationOutput(SwarmBaseOutput):
    agent_id: Literal["A21"] = "A21"
    correlated_clusters: list[CorrelationCluster] = Field(default_factory=list)
    inferred_graph_links: list[InferredGraphLink] = Field(default_factory=list)
    root_cause_hypotheses: list[str] = Field(default_factory=list)


class ProposedPatchRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    patch_id: str = Field(..., min_length=1)
    finding_id: str = Field(..., min_length=1)
    file_path: str = Field(..., min_length=1)
    unified_diff: str = Field(..., min_length=1)
    worktree_ref: str = Field(..., min_length=1)


class A22RemediationInput(SwarmBaseInput):
    agent_id: Literal["A22"] = "A22"
    finding_id: str = Field(..., min_length=1)
    target_files: list[str] = Field(default_factory=list)


class A22RemediationOutput(SwarmBaseOutput):
    agent_id: Literal["A22"] = "A22"
    proposed_patches: list[ProposedPatchRecord] = Field(default_factory=list)
    config_corrections: list[str] = Field(default_factory=list)
    proposed_by_agent_id: Literal["A22"] = "A22"
    requires_human_approval: Literal[True] = True
    auto_apply: Literal[False] = False


class VerificationCheckResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_name: str = Field(..., min_length=1)
    passed: bool
    evidence_ref: str = Field(..., min_length=1)


class A23IndependentVerificationInput(SwarmBaseInput):
    agent_id: Literal["A23"] = "A23"
    finding_id: str = Field(..., min_length=1)
    proposed_by_agent_id: str = Field(..., min_length=1)
    patch_ref: str = Field(..., min_length=1)


class A23IndependentVerificationOutput(SwarmBaseOutput):
    agent_id: Literal["A23"] = "A23"
    proposed_by_agent_id: str = Field(..., min_length=1)
    independent_verifier_id: Literal["A23"] = "A23"
    verification_results: list[VerificationCheckResult] = Field(default_factory=list)
    retest_evidence_refs: list[str] = Field(default_factory=list)
    verified_fixed: bool = False
    self_approved: Literal[False] = False

    @model_validator(mode="after")
    def _enforce_independence_and_retest_proof(self) -> "A23IndependentVerificationOutput":
        if self.proposed_by_agent_id.strip() == self.independent_verifier_id:
            raise ValueError("Independent verification cannot share actor identity with patch proposer.")
        if self.verified_fixed:
            if not self.retest_evidence_refs or any(not r.strip() for r in self.retest_evidence_refs):
                raise ValueError("verified_fixed=True requires non-empty retest_evidence_refs.")
            if not self.verification_results or not all(r.passed for r in self.verification_results):
                raise ValueError("verified_fixed=True requires all verification_results to pass.")
        return self


class A24FindingProvenance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engine_id: str = Field(..., min_length=1)
    tool_version: str = Field(..., min_length=1)
    repo_revision: str = Field(..., min_length=1)
    digest: str = Field(..., min_length=16)


class A24ReportedFinding(BaseModel):
    """Finding emitted in A24 Assurance Report — strictly requires non-empty evidence_refs."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    severity: Severity
    evidence_state: EvidenceState
    evidence_refs: list[str] = Field(..., min_length=1)
    provenance: A24FindingProvenance

    @field_validator("evidence_refs")
    @classmethod
    def _validate_non_empty_refs(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("A24 finding requires non-empty evidence_refs.")
        for item in v:
            _require_non_empty_str(item, field_name="evidence_refs[]")
        return v

    @field_validator("title", mode="before")
    @classmethod
    def _scrub_title(cls, v: Any) -> str:
        return _require_non_empty_str(_redact_strict_str(v, field_name="title"), field_name="title")


class A24AssuranceReportingInput(SwarmBaseInput):
    agent_id: Literal["A24"] = "A24"
    verification_summary_ids: list[str] = Field(default_factory=list)
    requested_report_format: Literal["json", "markdown", "sarif_summary"] = "json"


class A24AssuranceReportingOutput(SwarmBaseOutput):
    agent_id: Literal["A24"] = "A24"
    findings: list[A24ReportedFinding] = Field(default_factory=list)
    release_blockers: list[str] = Field(default_factory=list)
    coverage_limitations: list[str] = Field(..., min_length=1)
    executive_summary: str = Field(..., min_length=1)

    @field_validator("coverage_limitations")
    @classmethod
    def _validate_limitations_non_blank(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("A24 output must state at least one coverage limitation.")
        return [_require_non_empty_str(item, field_name="coverage_limitations[]") for item in v]

    @field_validator("executive_summary", mode="before")
    @classmethod
    def _scrub_exec_summary(cls, v: Any) -> str:
        return _require_non_empty_str(_redact_strict_str(v, field_name="executive_summary"), field_name="executive_summary")


AGENT_CONTRACTS: dict[str, tuple[type[SwarmBaseInput], type[SwarmBaseOutput]]] = {
    "A01": (A01MasterOrchestratorInput, A01MasterOrchestratorOutput),
    "A02": (A02ArchitectureInput, A02ArchitectureOutput),
    "A03": (A03RepositoryIntelligenceInput, A03RepositoryIntelligenceOutput),
    "A04": (A04ThreatModelingInput, A04ThreatModelingOutput),
    "A05": (A05CodeIntelligenceInput, A05CodeIntelligenceOutput),
    "A06": (A06BuildRuntimeInput, A06BuildRuntimeOutput),
    "A07": (A07FunctionalTestingInput, A07FunctionalTestingOutput),
    "A08": (A08ApiIntelligenceInput, A08ApiIntelligenceOutput),
    "A09": (A09DatabaseIntelligenceInput, A09DatabaseIntelligenceOutput),
    "A10": (A10PerformanceInput, A10PerformanceOutput),
    "A11": (A11AccessibilityUxInput, A11AccessibilityUxOutput),
    "A12": (A12ApplicationSecurityInput, A12ApplicationSecurityOutput),
    "A13": (A13AuthAuthzInput, A13AuthAuthzOutput),
    "A14": (A14CredentialIntelligenceInput, A14CredentialIntelligenceOutput),
    "A15": (A15SupplyChainInput, A15SupplyChainOutput),
    "A16": (A16CloudInfrastructureInput, A16CloudInfrastructureOutput),
    "A17": (A17AiSecurityInput, A17AiSecurityOutput),
    "A18": (A18PrivacyDpdpInput, A18PrivacyDpdpOutput),
    "A19": (A19RegulatoryComplianceInput, A19RegulatoryComplianceOutput),
    "A20": (A20FinancialRiskInput, A20FinancialRiskOutput),
    "A21": (A21CorrelationInput, A21CorrelationOutput),
    "A22": (A22RemediationInput, A22RemediationOutput),
    "A23": (A23IndependentVerificationInput, A23IndependentVerificationOutput),
    "A24": (A24AssuranceReportingInput, A24AssuranceReportingOutput),
}


def validate_agent_input(agent_id: str, payload: dict[str, Any] | SwarmBaseInput) -> SwarmBaseInput:
    """Strictly validate typed input for agent_id; never repairs invalid input."""
    if agent_id not in AGENT_CONTRACTS:
        raise SchemaViolationError(f"Unknown agent ID '{agent_id}'.")
    input_cls, _ = AGENT_CONTRACTS[agent_id]
    try:
        model = input_cls.model_validate(payload)
    except ValidationError as exc:
        raise SchemaViolationError(f"Invalid input contract for {agent_id}: {exc}") from exc
    if model.agent_id != agent_id:
        raise SchemaViolationError(f"Input agent_id mismatch: expected {agent_id}, got {model.agent_id}.")
    return model


def validate_agent_output(agent_id: str, raw_output: str | dict[str, Any] | SwarmBaseOutput) -> SwarmBaseOutput:
    """Strictly parse and validate agent output; NEVER silently repairs malformed JSON or schema violations."""
    if agent_id not in AGENT_CONTRACTS:
        raise SchemaViolationError(f"Unknown agent ID '{agent_id}'.")
    _, output_cls = AGENT_CONTRACTS[agent_id]

    if isinstance(raw_output, str):
        try:
            parsed: Any = json.loads(raw_output)
        except json.JSONDecodeError as exc:
            raise SchemaViolationError(f"Malformed JSON output for {agent_id}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise SchemaViolationError(f"Output JSON for {agent_id} must be an object, got {type(parsed).__name__}.")
    elif isinstance(raw_output, SwarmBaseOutput):
        parsed = raw_output.model_dump()
    elif isinstance(raw_output, dict):
        parsed = raw_output
    else:
        raise SchemaViolationError(f"Unsupported output payload type for {agent_id}: {type(raw_output).__name__}.")

    try:
        model = output_cls.model_validate(parsed)
    except ValidationError as exc:
        raise SchemaViolationError(f"Output contract violation for {agent_id}: {exc}") from exc
    if model.agent_id != agent_id:
        raise SchemaViolationError(f"Output agent_id mismatch: expected {agent_id}, got {model.agent_id}.")
    return model
