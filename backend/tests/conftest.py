"""Global pytest configuration: set up sys.path and test database isolation."""
import sys
from pathlib import Path

# Add backend and root directories to sys.path
backend_dir = Path(__file__).resolve().parent.parent
root_dir = backend_dir.parent

if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))
if str(root_dir) not in sys.path:
    sys.path.insert(0, str(root_dir))

import pytest
from app.core.db import SessionLocal


def pytest_configure(config: pytest.Config) -> None:
    """Register WO-12/WO-13 markers without modifying protected pyproject.toml."""
    config.addinivalue_line(
        "markers",
        "financial_risk: Financial and operational risk engine tests (WO-12)",
    )
    config.addinivalue_line(
        "markers",
        "remediation: Verified AI remediation / Resolve tests (WO-13)",
    )


@pytest.fixture(autouse=True)
def isolate_rate_limit_requests():
    """Give each test its own request history while keeping rate limiting active."""
    from app.core.rate_limit import auth_limiter, limiter

    limiter.reset()
    auth_limiter.reset()
    try:
        yield
    finally:
        limiter.reset()
        auth_limiter.reset()


@pytest.fixture
def db_session():
    """Yield an isolated database session for unit and integration tests."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.rollback()
        session.close()



@pytest.fixture
def allow_inert_source_fixture(monkeypatch):
    """Substitute the unavailable capability for a test-owned source fixture only."""
    monkeypatch.setattr("app.core.assessment_execution.execution_capabilities", lambda: {"static": "AVAILABLE"})


@pytest.fixture
def complete_component_evidence():
    """Build synthetic persisted evidence using the same relationships as worker output."""
    from uuid import uuid4
    from app.core.evidence import NPM_INPUT_VALIDATION, NPM_SCOPE_RECONCILIATION
    from app.core.sbom_evidence import component_inventory_digest
    from app.models.models import ControlResultModel, ScannerRunModel
    from app.services.assessment_outcome import SCANNERS, ASSESSMENT_PLAN

    def create(db, audit, component):
        evidence = {"assessment_plan": ASSESSMENT_PLAN, "component": component}
        if component in SCANNERS:
            run_id = str(uuid4())
            db.add(ScannerRunModel(
                id=run_id, audit_id=audit.id, scanner=component, version="fixture", status="COMPLETED",
                provenance={"engine": component, "validation": "RECORDED_EXECUTION"},
            ))
            evidence["execution_ref"] = run_id
        elif component == "sbom":
            evidence.update(
                inputs=[{"kind": "EMPTY_MANIFEST_VALID", "path": "package.json", "sha256": "a" * 64,
                         "input_validation": NPM_INPUT_VALIDATION,
                         "scope_validation": NPM_SCOPE_RECONCILIATION,
                         "component_inventory_sha256": component_inventory_digest([])}],
                components_count=0, scope="root-dependency-inventory",
            )
        elif component in {"security_controls", "dpdp_controls"}:
            control_id = str(uuid4())
            db.add(ControlResultModel(
                id=control_id, audit_id=audit.id, domain="SECURITY" if component == "security_controls" else "DPDP",
                control_id="SYNTHETIC-1", title="Fixture control", state="NOT_VERIFIED",
                rationale="Synthetic fixture", evidence_tier="E1_SOURCE_CODE",
            ))
            evidence["control_refs"] = [control_id]
        return evidence
    return create
