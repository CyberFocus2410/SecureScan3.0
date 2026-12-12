"""Authoritative multi-dimensional capability semantics and standardized adapter contracts (WP-02)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class CapabilityState(StrEnum):
    """Authoritative capability states across registration, readiness, and verification."""

    REGISTERED = "REGISTERED"
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"
    READINESS_ONLY = "READINESS_ONLY"
    INSTALLED = "INSTALLED"
    READY = "READY"
    OPERATIONAL = "OPERATIONAL"
    VERIFIED = "VERIFIED"
    CREDENTIALS_REQUIRED = "CREDENTIALS_REQUIRED"
    CONFIGURATION_REQUIRED = "CONFIGURATION_REQUIRED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"


class AssessmentOutcome(StrEnum):
    """Standardized 12-state execution outcome classification for scanner adapters."""

    MISSING_BINARY = "MISSING_BINARY"
    MISSING_ARTIFACT = "MISSING_ARTIFACT"
    UNSUPPORTED_LANGUAGE = "UNSUPPORTED_LANGUAGE"
    MISSING_CONFIGURATION = "MISSING_CONFIGURATION"
    MISSING_CREDENTIALS = "MISSING_CREDENTIALS"
    NETWORK_POLICY_BLOCKED = "NETWORK_POLICY_BLOCKED"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"
    INVALID_OUTPUT = "INVALID_OUTPUT"
    EXECUTION_FAILURE = "EXECUTION_FAILURE"
    COMPLETED_WITH_FINDINGS = "COMPLETED_WITH_FINDINGS"
    COMPLETED_NO_FINDINGS = "COMPLETED_NO_FINDINGS"


@dataclass(frozen=True)
class ToolCapabilityDimensions:
    """Eight independent capability dimensions (never collapsed into a single misleading flag)."""

    registration: str  # REGISTERED | NOT_IMPLEMENTED
    installation: str  # INSTALLED | NOT_INSTALLED | BUILTIN | NOT_VERIFIED
    implementation_completeness: str  # FULL_ASSESSMENT | READINESS_ONLY | PARTIAL_PARSER | NOT_IMPLEMENTED
    infrastructure_readiness: str  # READY | BLOCKED | CONFIGURATION_REQUIRED | UNAVAILABLE
    credential_readiness: str  # NOT_REQUIRED | CONFIGURED | CREDENTIALS_REQUIRED
    target_applicability: str  # APPLICABLE | TARGET_DEPENDENT | REQUIRES_VERIFIED_TARGET | NOT_APPLICABLE
    execution_status: str  # CapabilityState value representing current runnable posture
    verification_coverage: str  # VERIFIED | FIXTURE_VERIFIED | UNVERIFIED

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class AdapterContract:
    """Declarative execution, input, output, network, and evidence contract for a scanner adapter."""

    tool_id: str
    display_name: str
    version: str
    engine_id: str
    category: str
    mode: str
    tier: str
    supported_operations: tuple[str, ...] = ("static_analysis",)
    input_requirements: tuple[str, ...] = ("source_repository",)
    applicable_languages: tuple[str, ...] = ("any",)
    applicable_artifacts: tuple[str, ...] = ("source_files",)
    execution_backend: str = "docker_sandbox"
    docker_image: str | None = None
    binary_name: str | None = None
    timeout_seconds: int = 120
    memory_limit: str = "512m"
    network_policy: str = "none"  # none | verified_egress_proxy | ssrf_guarded_http
    credential_requirements: tuple[str, ...] = ()
    offline_intel_dataset: str | None = None
    output_schema: str = "json"
    acceptable_exit_codes: tuple[int, ...] = (0, 1)
    parser_available: bool = True
    readiness_only: bool = False
    evidence_requirements: tuple[str, ...] = (
        "tool_identity",
        "tool_version",
        "execution_receipt",
        "redacted_snippet",
        "provenance_digest",
    )
    known_limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in (
            "supported_operations",
            "input_requirements",
            "applicable_languages",
            "applicable_artifacts",
            "credential_requirements",
            "acceptable_exit_codes",
            "evidence_requirements",
            "known_limitations",
        ):
            data[key] = list(data[key])
        return data


# Authoritative mapping from tool category / tool ID to 24-engine taxonomy (E01-E24).
CATEGORY_TO_ENGINE_ID: dict[str, str] = {
    "sast": "E06",
    "secrets": "E10",
    "sca": "E11",
    "supply_chain": "E11",
    "iac": "E12",
    "container": "E12",
    "cicd": "E12",
    "cloud": "E13",
    "host_cis": "E13",
    "dast": "E07",
    "api_security": "E09",
    "tls": "E14",
    "crypto": "E14",
    "database": "E16",
    "dpdp": "E22",
    "ai_security": "E15",
    "threat_intel": "E15",
    "mobile": "E06",
}

TOOL_ENGINE_OVERRIDES: dict[str, str] = {
    "authz_bola": "E08",
    "api_security": "E09",
    "graphql-cop": "E09",
    "schemathesis": "E09",
    "restler": "E09",
    "arjun": "E09",
    "domain_transport": "E14",
    "dpdp_controls": "E22",
    "playwright-dpdp": "E22",
    "presidio": "E22",
    "openpii-classifier": "E22",
    "db_static": "E16",
    "sqlfluff": "E16",
    "pgaudit-rls": "E16",
    "nosql-hardening": "E16",
}

# Tools that require an offline vulnerability/advisory database snapshot to run authentically offline.
OFFLINE_INTEL_DATASET_BY_TOOL: dict[str, str] = {
    "dependency-check": "nvd_dc",
    "osv-scanner": "osv",
    "trivy": "trivy_db",
    "grype": "grype_db",
    "cargo-audit": "rustsec",
    "bundler-audit": "ruby_advisory_db",
    "pip-audit": "osv",
    "govulncheck": "go_vulndb",
}

@dataclass(frozen=True)
class ToolVerificationRecord:
    """Traceable operational benchmark verification record (WP-02A BLOCKER-04)."""

    tool_id: str
    tool_version: str
    adapter_version: str
    supported_operation: str
    fixture_id: str
    expected_result: str
    actual_result: str
    verified_at: str
    execution_environment: str
    evidence_ref: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


# Traceable WP-02A benchmark verification ledger — ONLY tools with passing,
# independently reproducible positive + negative benchmark evidence are VERIFIED.
VERIFIED_TOOL_RECORDS: dict[str, ToolVerificationRecord] = {
    "bandit": ToolVerificationRecord(
        tool_id="bandit",
        tool_version="1.8.0",
        adapter_version="core-managed",
        supported_operation="python_ast_sast",
        fixture_id="wp02_bench_py_pos_neg",
        expected_result="TP>=1 on shell=True/md5, TN=0 on clean.py",
        actual_result="TP=3 findings, TN=0 findings",
        verified_at="2026-12-11T14:00:00Z",
        execution_environment="docker:securescan-012b-static:local (--network=none)",
        evidence_ref="docs/WP02A_BENCHMARK_RESULTS.md#bandit",
    ),
    "custom": ToolVerificationRecord(
        tool_id="custom",
        tool_version="1.0.0",
        adapter_version="core-managed",
        supported_operation="deterministic_pattern_sast",
        fixture_id="wp02_bench_py_pos_neg",
        expected_result="TP>=1 on vuln.py, TN=0 on clean.py",
        actual_result="TP=1 finding, TN=0 findings",
        verified_at="2026-12-11T14:00:00Z",
        execution_environment="builtin_python",
        evidence_ref="docs/WP02A_BENCHMARK_RESULTS.md#custom",
    ),
    "license-checker": ToolVerificationRecord(
        tool_id="license-checker",
        tool_version="5.0.0",
        adapter_version="5.0.0",
        supported_operation="license_inventory_spdx_policy",
        fixture_id="wp02_bench_lic_pos_neg",
        expected_result="TP>=1 on AGPL-3.0, TN=0 on MIT+LICENSE",
        actual_result="TP=1 finding, TN=0 findings",
        verified_at="2026-12-11T14:00:00Z",
        execution_environment="builtin_python",
        evidence_ref="docs/WP02A_BENCHMARK_RESULTS.md#license-checker",
    ),
    "bomctl": ToolVerificationRecord(
        tool_id="bomctl",
        tool_version="0.4.3",
        adapter_version="0.4.3",
        supported_operation="sbom_schema_purl_validation",
        fixture_id="wp02_bench_sbom_pos_neg",
        expected_result="TP>=1 on missing purl, TN=0 on valid CycloneDX",
        actual_result="TP=1 finding, TN=0 findings",
        verified_at="2026-12-11T14:00:00Z",
        execution_environment="builtin_python",
        evidence_ref="docs/WP02A_BENCHMARK_RESULTS.md#bomctl",
    ),
    "promptfoo": ToolVerificationRecord(
        tool_id="promptfoo",
        tool_version="0.103.0",
        adapter_version="0.103.0",
        supported_operation="llm_eval_config_audit",
        fixture_id="wp02_bench_pf_pos_neg",
        expected_result="TP>=1 on exec provider/missing assert, TN=0 on safe config",
        actual_result="TP=2 findings, TN=0 findings",
        verified_at="2026-12-11T14:00:00Z",
        execution_environment="builtin_python",
        evidence_ref="docs/WP02A_BENCHMARK_RESULTS.md#promptfoo",
    ),
    "psalm": ToolVerificationRecord(
        tool_id="psalm",
        tool_version="7.35.0",
        adapter_version="7.35.0",
        supported_operation="php_taint_sast",
        fixture_id="wp02_bench_php_pos_neg",
        expected_result="TP>=1 TaintedHtml on vuln.php, TN=0 on clean.php",
        actual_result="TP=1 TaintedHtml finding, TN=0 findings",
        verified_at="2026-12-11T14:00:00Z",
        execution_environment="docker:securescan-lang:local (--network=none)",
        evidence_ref="docs/WP02A_BENCHMARK_RESULTS.md#psalm",
    ),
    "scancode": ToolVerificationRecord(
        tool_id="scancode",
        tool_version="32.3.0",
        adapter_version="32.3.0",
        supported_operation="license_copyright_detection",
        fixture_id="wp02_bench_lic_pos_neg",
        expected_result="TP>=1 on AGPL-3.0, TN=0 on MIT",
        actual_result="TP=1 AGPL-3.0 finding, TN=0 findings",
        verified_at="2026-12-11T14:00:00Z",
        execution_environment="docker:securescan-sast-heavy:local (--network=none)",
        evidence_ref="docs/WP02A_BENCHMARK_RESULTS.md#scancode",
    ),
    "talisman": ToolVerificationRecord(
        tool_id="talisman",
        tool_version="1.37.0",
        adapter_version="1.37.0",
        supported_operation="git_history_secret_detection",
        fixture_id="wp02a_talisman_git_pos_neg",
        expected_result="TP>=1 on committed synthetic private key, TN=0 on clean repo",
        actual_result="TP>=1 secret finding (redacted), TN=0 findings",
        verified_at="2026-12-11T14:00:00Z",
        execution_environment="docker:securescan-012b-static:local (--network=none)",
        evidence_ref="docs/WP02A_BENCHMARK_RESULTS.md#talisman",
    ),
}

BENCHMARK_VERIFIED_TOOLS: frozenset[str] = frozenset(VERIFIED_TOOL_RECORDS.keys())


def get_valid_verification_record(tool_id: str, current_version: str) -> ToolVerificationRecord | None:
    """Return verification record ONLY if tool_id is recorded AND adapter version matches."""
    rec = VERIFIED_TOOL_RECORDS.get(tool_id)
    if rec is None:
        return None
    if current_version and rec.adapter_version != current_version:
        return None
    return rec

# Tools verified against deterministic synthetic fixtures (credential/connector/network-gated).
FIXTURE_VERIFIED_TOOLS: frozenset[str] = frozenset({
    "codeql",
    "dependency-check",
    "steampipe",
    "cartography",
    "garak",
    "prowler",
    "scoutsuite",
    "pyrit",
    "ggshield",
    "scorecard",
    "scorecard-gate",
    "socket-cli",
    "osv-scanner",
    "trivy",
    "grype",
})


def resolve_engine_id(tool_id: str, category: str) -> str:
    """Resolve the authoritative E01-E24 engine identifier for a tool."""
    if tool_id in TOOL_ENGINE_OVERRIDES:
        return TOOL_ENGINE_OVERRIDES[tool_id]
    return CATEGORY_TO_ENGINE_ID.get(category, "E06")


def classify_execution_outcome(
    *,
    status: str,
    error_code: str | None,
    findings_count: int,
    readiness_only: bool = False,
) -> tuple[AssessmentOutcome, str]:
    """Map an adapter execution result to (AssessmentOutcome, canonical_evidence_state).

    Never treats zero findings as proof of absence of vulnerabilities (returns
    ``COMPLETED_NO_FINDINGS`` with ``Pass`` only for completed assessment runs,
    never for readiness-only probes or blocked/unverified executions).
    """
    code = (error_code or "").upper()
    st = (status or "").upper()

    if readiness_only:
        return AssessmentOutcome.MISSING_CONFIGURATION, "Not Verified"
    if code in ("MISSING_CLI", "MISSING_BINARY", "MISSING_IMAGE"):
        return AssessmentOutcome.MISSING_BINARY, "Not Verified"
    if code in ("MISSING_ARTIFACT", "NO_LOCKFILE", "NO_SBOM", "NO_BUILD_ARTIFACT"):
        return AssessmentOutcome.MISSING_ARTIFACT, "Not Applicable"
    if code in ("APPLICABLE_FILES_ABSENT", "UNSUPPORTED_LANGUAGE", "TARGET_NOT_VERIFIED"):
        return AssessmentOutcome.UNSUPPORTED_LANGUAGE, "Not Applicable"
    if code in ("CREDENTIALS_NOT_CONFIGURED", "MISSING_CREDENTIALS"):
        return AssessmentOutcome.MISSING_CREDENTIALS, "Not Verified"
    if code in ("NETWORK_POLICY_BLOCKED", "EGRESS_DENIED"):
        return AssessmentOutcome.NETWORK_POLICY_BLOCKED, "Not Verified"
    if code in (
        "MISSING_VULN_DB_SNAPSHOT",
        "STALE_VULN_DB_SNAPSHOT",
        "MISSING_QUERY_PACK",
        "CONFIGURATION_REQUIRED",
        "EXECUTION_DISABLED",
    ):
        return AssessmentOutcome.MISSING_CONFIGURATION, "Not Verified"
    if code in ("TIMEOUT", "EXECUTION_TIMEOUT"):
        return AssessmentOutcome.TIMEOUT, "Error"
    if code in ("CANCELLED", "JOB_CANCELLED"):
        return AssessmentOutcome.CANCELLED, "Not Verified"
    if code in ("INVALID_OUTPUT", "PARSE_ERROR"):
        return AssessmentOutcome.INVALID_OUTPUT, "Error"
    if st in ("FAILED", "ERROR"):
        return AssessmentOutcome.EXECUTION_FAILURE, "Error"
    if st == "NOT_APPLICABLE":
        return AssessmentOutcome.UNSUPPORTED_LANGUAGE, "Not Applicable"
    if st == "NOT_VERIFIED":
        return AssessmentOutcome.MISSING_CONFIGURATION, "Not Verified"
    if st == "COMPLETED":
        if findings_count > 0:
            return AssessmentOutcome.COMPLETED_WITH_FINDINGS, "Fail"
        return AssessmentOutcome.COMPLETED_NO_FINDINGS, "Pass"
    return AssessmentOutcome.EXECUTION_FAILURE, "Error"
