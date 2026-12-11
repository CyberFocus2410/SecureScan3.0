"""Unified Engineering Assessment Result Contracts (WP-04 Task 10).

Explicitly separates engineering outcomes (code quality, build, runtime, functional tests)
from cybersecurity control states: build or test success NEVER implies a universal security Pass.
"""
from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class EngineeringOutcome(StrEnum):
    COMPLETED_CLEAN = "COMPLETED_CLEAN"
    COMPLETED_WITH_FINDINGS = "COMPLETED_WITH_FINDINGS"
    BUILD_SUCCEEDED = "BUILD_SUCCEEDED"
    BUILD_FAILED = "BUILD_FAILED"
    RUNTIME_STARTED = "RUNTIME_STARTED"
    RUNTIME_FAILED = "RUNTIME_FAILED"
    TESTS_PASSED = "TESTS_PASSED"
    TESTS_FAILED = "TESTS_FAILED"
    NO_TESTS_DISCOVERED = "NO_TESTS_DISCOVERED"
    BLOCKED = "BLOCKED"
    NOT_EXECUTED = "NOT_EXECUTED"
    ISOLATION_UNAVAILABLE = "ISOLATION_UNAVAILABLE"
    DEPENDENCY_CACHE_UNAVAILABLE = "DEPENDENCY_CACHE_UNAVAILABLE"
    UNSUPPORTED_LANGUAGE = "UNSUPPORTED_LANGUAGE"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"
    ERROR = "ERROR"


class EngineeringDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engine_id: Literal["E01", "E02", "E03", "E04", "E05"]
    tool_name: str
    tool_version: str
    rule_id: str
    diagnostic_category: str  # syntax, type_check, complexity, maintainability, unused_code, build, runtime, functional_test
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    is_security_vulnerability: Literal[False] = False
    title: str
    description: str
    file_path: str
    start_line: int = Field(default=1, ge=1)
    end_line: int = Field(default=1, ge=1)
    redacted_snippet: str = ""
    evidence_digest: Optional[str] = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ResourceObservations(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duration_ms: int = 0
    exit_code: Optional[int] = None
    peak_memory_mb: Optional[float] = None
    cpu_seconds: Optional[float] = None
    execution_environment: str = "none"


class TestSuiteSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    framework: Optional[str] = None
    discovered_files: int = 0
    total_tests: int = 0
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    errors: int = 0
    coverage_percent: Optional[float] = None


class EngineeringStageResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: str
    organization_id: Optional[str] = None
    project_id: Optional[str] = None
    source_revision: str = "HEAD"
    engine_id: Literal["E01", "E02", "E03", "E04", "E05"]
    tool_name: str
    tool_version: str
    runtime_version: Optional[str] = None
    execution_environment: str
    operation: str
    applicable: bool = True
    outcome: EngineeringOutcome
    failure_classification: Optional[str] = None
    customer_defect_vs_infra: Literal["customer_defect", "infrastructure_restriction", "not_applicable", "none"] = "none"
    diagnostics: list[EngineeringDiagnostic] = Field(default_factory=list)
    test_summary: Optional[TestSuiteSummary] = None
    resources: ResourceObservations = Field(default_factory=ResourceObservations)
    coverage_limitations: list[str] = Field(default_factory=list)
    evidence_references: list[str] = Field(default_factory=list)
    execution_receipt_ref: Optional[str] = None
    security_pass_implied: Literal[False] = False


class EngineeringAssessmentSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: str
    source_revision: str
    intensity: str = "STANDARD"
    observed_stack: dict[str, Any] = Field(default_factory=dict)
    inferred_stack: dict[str, Any] = Field(default_factory=dict)
    stages: list[EngineeringStageResult] = Field(default_factory=list)
    executed_engines: list[str] = Field(default_factory=list)
    omitted_or_blocked_engines: dict[str, str] = Field(default_factory=dict)
    security_pass_implied: Literal[False] = False
