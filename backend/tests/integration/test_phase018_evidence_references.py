"""Independent coverage reference checks using only offline synthetic records."""
from uuid import uuid4

import pytest

# Initialize the app schema before using its evaluator and shared fixtures.
# The real cold CLI command is tested separately by the signoff review.
import app.main  # noqa: F401

from app.models.models import AuditModel, EVIDENCE_REVISION, RepositoryModel, ScannerRunModel, ToolRunModel


@pytest.mark.parametrize("defect", ["missing", "other_audit", "wrong_engine", "wrong_version", "failed_external", "wrong_policy"])
def test_ci_refuses_invalid_execution_reference(db_session, complete_component_evidence, defect):
    from app.cli.ci_gate import CiGateEvaluator
    from app.services.assessment_outcome import REQUIRED_STATIC_COMPONENTS

    repo = RepositoryModel(
        github_owner="fixture", github_repo="reference", canonical_url="https://github.com/fixture/reference",
    )
    db_session.add(repo)
    db_session.flush()
    audit = AuditModel(
        repository_id=repo.id, session_id=str(uuid4()), scopes=["SECURITY"], status="COMPLETED",
        coverage_json={"evidence_revision": EVIDENCE_REVISION},
    )
    db_session.add(audit)
    db_session.flush()

    for component in REQUIRED_STATIC_COMPONENTS:
        evidence = complete_component_evidence(db_session, audit, component)
        if component == "semgrep":
            db_session.flush()
            run = db_session.get(ScannerRunModel, evidence["execution_ref"])
            if defect == "missing":
                evidence["execution_ref"] = str(uuid4())
            elif defect == "other_audit":
                unrelated = AuditModel(repository_id=repo.id, session_id=str(uuid4()), scopes=["SECURITY"])
                db_session.add(unrelated)
                db_session.flush()
                run.audit_id = unrelated.id
            elif defect == "wrong_engine":
                run.scanner = "bandit"
            elif defect == "wrong_version":
                run.version = "different-fixture-version"
            elif defect == "failed_external":
                run.provenance = {**run.provenance, "external_status": "FAILED"}
            elif defect == "wrong_policy":
                evidence["assessment_plan"] = "unsupported-plan"
        db_session.add(ToolRunModel(
            audit_id=audit.id, tool=component, version="fixture", exit_status="COMPLETED",
            coverage_metrics=evidence,
        ))
    db_session.commit()

    decision = CiGateEvaluator.evaluate(audit.id, db=db_session)
    assert not decision["passed"]
    assert decision["mandatory_coverage"]["components"]["semgrep"] == "NOT_VERIFIED"
