"""SecureScan 3.0 WP-04 Engineering Assurance package (E02-E05)."""
from app.engineering.contracts import (
    EngineeringAssessmentSummary,
    EngineeringDiagnostic,
    EngineeringOutcome,
    EngineeringStageResult,
    ResourceObservations,
    TestSuiteSummary,
)
from app.engineering.discovery import (
    LANGUAGE_SUPPORT_MATRIX,
    RepositoryDiscoveryResult,
    discover_repository_stack,
)
from app.engineering.e02_runner import run_e02_code_quality
from app.engineering.orchestrator import (
    run_e03_build_stage,
    run_e04_runtime_stage,
    run_e05_functional_stage,
    run_engineering_pipeline,
)

__all__ = [
    "EngineeringAssessmentSummary",
    "EngineeringDiagnostic",
    "EngineeringOutcome",
    "EngineeringStageResult",
    "LANGUAGE_SUPPORT_MATRIX",
    "RepositoryDiscoveryResult",
    "ResourceObservations",
    "TestSuiteSummary",
    "discover_repository_stack",
    "run_e02_code_quality",
    "run_e03_build_stage",
    "run_e04_runtime_stage",
    "run_e05_functional_stage",
    "run_engineering_pipeline",
]
