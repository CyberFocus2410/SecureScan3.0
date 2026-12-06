from unittest.mock import Mock, patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.v1 import dpdp
from app.cli.ci_gate import main
from app.core.assessment_execution import execution_capabilities
from app.core.config import settings
from app.core.db import SessionLocal
from app.main import app
from app.models.models import AuditModel, EVIDENCE_REVISION, RepositoryModel, ScannerRunModel, ToolRunModel
from app.reporting.collector import collect_audit_report_data
from app.services.assessment_outcome import ASSESSMENT_PLAN, REQUIRED_STATIC_COMPONENTS


@pytest.fixture
def seeded():
    with SessionLocal() as db:
        repo = RepositoryModel(github_owner="fixture", github_repo="inert", canonical_url="https://github.com/fixture/inert")
        db.add(repo)
        db.flush()
        audit = AuditModel(repository_id=repo.id, session_id=str(uuid4()), scopes=["SECURITY"], status="COMPLETED")
        db.add(audit)
        db.commit()
        yield db, audit


@pytest.mark.parametrize("endpoint, worktree_exists", [("data-flows", True), ("data-flows", False), ("readiness", True)])
def test_no_source_parser_under_unavailable_isolation(seeded, monkeypatch, tmp_path, endpoint, worktree_exists):
    _, audit = seeded
    assert execution_capabilities()["static"] == "UNAVAILABLE"
    if worktree_exists:
        (tmp_path / audit.id).mkdir()
    monkeypatch.setattr(settings, "WORKTREE_STORAGE_DIR", tmp_path)
    flows = Mock(return_value=[])
    readiness = Mock(return_value={})
    with patch("app.dpdp.evidence.extract_data_flows_from_worktree", flows), patch("app.dpdp.readiness.DpdpReadinessEngine.evaluate", readiness):
        response = TestClient(app).get(f"/api/v1/audits/{audit.id}/dpdp/{endpoint}", headers={"X-Session-ID": audit.session_id})
    if endpoint == "data-flows":
        assert not flows.called, f"HTTP {response.status_code}; source parser invoked with worktree_exists={worktree_exists}"
    else:
        assert not readiness.called or readiness.call_args.kwargs.get("worktree_dir") is None, f"HTTP {response.status_code}; source worktree passed to readiness engine"


@pytest.mark.parametrize("mode, exit_code", [("complete",0), ("conflicting",1), ("missing",1), ("historical",1), ("unsupported-waiver",1)])
def test_ci_process_exit_for_required_evidence(seeded, mode, exit_code, complete_component_evidence):
    db, audit = seeded
    if mode != "historical":
        audit.coverage_json = {"evidence_revision": EVIDENCE_REVISION}
    for component in REQUIRED_STATIC_COMPONENTS:
        if mode == "missing" and component == "sbom":
            continue
        state = "NOT_APPLICABLE" if mode == "unsupported-waiver" and component == "sbom" else "COMPLETED"
        evidence = complete_component_evidence(db, audit, component)
        if state == "NOT_APPLICABLE":
            evidence["applicability_checked"] = True
        db.add(ToolRunModel(audit_id=audit.id, tool=component, version="fixture", exit_status=state, coverage_metrics=evidence))
        if mode == "conflicting" and component == "gitleaks":
            db.add(ToolRunModel(audit_id=audit.id, tool=component, version="fixture", exit_status="FAILED", coverage_metrics=evidence))
    db.commit()
    assert main(["--audit-id", audit.id]) == exit_code


def test_historical_run_marked_in_enabled_api(seeded):
    db, audit = seeded
    db.add(ScannerRunModel(audit_id=audit.id, scanner="osv-scanner", version="1.9.2", status="COMPLETED"))
    db.commit()
    response = TestClient(app).get(f"/api/v1/audits/{audit.id}/scanner-runs", headers={"X-Session-ID": audit.session_id})
    assert response.status_code == 200
    run, = response.json()
    report = collect_audit_report_data(audit.id, db)
    assert report["metadata"]["evidence_status"] == "REASSESSMENT_REQUIRED"
    assert run["status"] == "COMPLETED"
    assert not run["evidence_classification"]["eligible_for_current_assurance"]
    assert run.get("evidence_status") == "REASSESSMENT_REQUIRED" or run["status"] == "NOT_VERIFIED", (
        f"Historical run exposed as {run['scanner']}/{run['version']}/{run['status']} with no historical or unverified marker"
    )


def test_malformed_sbom_keeps_actual_worker_incomplete(seeded, monkeypatch, tmp_path, allow_inert_source_fixture):
    from types import SimpleNamespace
    from app.models.models import RepositoryAccessModel
    from app.scanners.base import ScannerExecutionResult, ScannerMetadata
    from app.schemas.enums import ScannerName
    from app.workers import audit_worker

    db, audit = seeded
    audit.status = "QUEUED"
    db.add(RepositoryAccessModel(repository_id=audit.repository_id, session_id=audit.session_id))
    db.commit()
    (tmp_path / "package-lock.json").write_text("{invalid JSON", encoding="utf-8")
    monkeypatch.setattr(audit_worker, "execution_capabilities", lambda: {"static": "AVAILABLE"})
    monkeypatch.setattr(audit_worker, "detect_languages_and_frameworks", lambda path: (["JavaScript"], []))

    factories = ("GitleaksAdapter", "TruffleHogAdapter", "SemgrepAdapter", "OsvScannerAdapter", "BanditAdapter",
                 "CustomRulesScanner", "IacConfigScanner", "DatabaseStaticScanner", "ApiSecurityScanner", "AiSecurityScanner")
    for factory, component in zip(factories, REQUIRED_STATIC_COMPONENTS):
        adapter = SimpleNamespace(
            tool_name=component,
            metadata=lambda: ScannerMetadata(ScannerName.CUSTOM, "fixture", "fixture", []),
            supports=lambda *args: True,
            prepare=lambda *args: {},
            execute=Mock(return_value=ScannerExecutionResult(
                ScannerName.CUSTOM, "fixture", "COMPLETED", 1, source_tool=component,
            )),
        )
        monkeypatch.setattr(audit_worker, factory, lambda adapter=adapter: adapter)

    audit_worker.execute_scan_pipeline(audit.id, worktree_dir=tmp_path)
    db.refresh(audit)
    assert audit.coverage_json["mandatory_coverage"]["components"]["sbom"] != "COMPLETED"
    assert main(["--audit-id", audit.id]) == 1
    assert audit.coverage_json["mandatory_coverage"]["components"]["sbom"] == "FAILED"
    assert audit.status == "PARTIAL"



@pytest.mark.parametrize("operation", ["flows", "readiness", "inventory", "repository", "archive", "runner"])
def test_direct_source_services_refuse_before_io(tmp_path, monkeypatch, operation):
    from io import BytesIO
    from fastapi import HTTPException
    from app.dpdp.evidence import extract_data_flows_from_worktree
    from app.dpdp.readiness import DpdpReadinessEngine
    from app.scanners.runner import execute_sandboxed_command
    from app.services.github_import import clone_shallow_worktree
    from app.services.repo_upload import extract_zip_safely
    from app.services.sbom import inspect_dependency_inventory

    calls = {
        "flows": lambda: extract_data_flows_from_worktree(tmp_path),
        "readiness": lambda: DpdpReadinessEngine.evaluate(worktree_dir=tmp_path),
        "inventory": lambda: inspect_dependency_inventory(tmp_path),
        "repository": lambda: clone_shallow_worktree("https://github.com/fixture/inert", tmp_path),
        "archive": lambda: extract_zip_safely(BytesIO(b"inert"), tmp_path),
        "runner": lambda: execute_sandboxed_command(["inert"], tmp_path),
    }
    def forbidden(*args, **kwargs):
        pytest.fail("Source service attempted I/O before capability refusal")
    with monkeypatch.context() as isolated:
        isolated.setattr("os.walk", forbidden)
        isolated.setattr("pathlib.Path.exists", forbidden)
        isolated.setattr("pathlib.Path.read_bytes", forbidden)
        isolated.setattr("subprocess.run", forbidden)
        isolated.setattr("socket.create_connection", forbidden)
        with pytest.raises(HTTPException) as failure:
            calls[operation]()
    assert failure.value.status_code == 503


def test_persisted_historical_dpdp_reads_do_not_recalculate(seeded, monkeypatch):
    db, audit = seeded
    audit.coverage_json = {
        "dpdp_readiness": {"readiness_score": 12, "controls": []},
        "dpdp_data_flows": [{"field_name": "email", "category": "contact", "description": "Fixture",
                            "file_path": "fixture.py", "line_number": 1}],
    }
    db.commit()
    with patch("app.dpdp.evidence.extract_data_flows_from_worktree") as flows, patch("app.dpdp.readiness.DpdpReadinessEngine.evaluate") as readiness:
        client = TestClient(app)
        headers = {"X-Session-ID": audit.session_id}
        status = client.get(f"/api/v1/audits/{audit.id}/dpdp/readiness", headers=headers)
        evidence = client.get(f"/api/v1/audits/{audit.id}/dpdp/data-flows", headers=headers)
        assert status.status_code == evidence.status_code == 200
        assert status.json()["evidence_status"] == "REASSESSMENT_REQUIRED"
        assert status.json()["readiness_score"] == 12
        assert evidence.json()[0]["file_path"] == "fixture.py"
        flows.assert_not_called()
        readiness.assert_not_called()


@pytest.mark.parametrize("input_files, status, kind", [
    ({}, "NOT_VERIFIED", "MISSING_MANIFEST"),
    ({"pnpm-lock.yaml": "fixture"}, "NOT_VERIFIED", "UNSUPPORTED_FORMAT"),
    ({"package.json": '{"dependencies":{"a":"1.0.0"}}'}, "NOT_VERIFIED", "MISSING_LOCKFILE"),
    ({"package.json": "{}"}, "COMPLETED", "EMPTY_MANIFEST_VALID"),
    ({"package-lock.json": '{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"}}}'}, "COMPLETED", "LOCKFILE_VALID"),
    ({"package-lock.json": '{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1"}}}}'}, "NOT_VERIFIED", "LOCKFILE_INCOMPLETE"),
    ({"package-lock.json": "{"}, "FAILED", "MALFORMED_INPUT"),
])
def test_dependency_inventory_distinguishes_input_evidence(tmp_path, input_files, status, kind, allow_inert_source_fixture):
    from app.services.sbom import inspect_dependency_inventory
    for name, content in input_files.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    result = inspect_dependency_inventory(tmp_path)
    assert result.status == status
    assert kind in [item["kind"] for item in result.inputs]


def test_dependency_parser_io_failure(tmp_path, monkeypatch, allow_inert_source_fixture):
    from pathlib import Path
    from app.services.sbom import inspect_dependency_inventory
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(Path, "open", Mock(side_effect=OSError("fixture unreadable")))
    result = inspect_dependency_inventory(tmp_path)
    assert result.status == "FAILED"
    assert result.inputs == [{"path": "package.json", "kind": "PARSER_FAILURE"}]


@pytest.mark.parametrize("evidence_kind, expected", [("policy", "NOT_APPLICABLE"), ("arbitrary", "NOT_VERIFIED"),
                                                     ("missing", "NOT_VERIFIED"), ("no_execution", "NOT_VERIFIED")])
def test_reconciliation_requires_component_policy_and_evidence(seeded, evidence_kind, expected):
    from app.services.assessment_outcome import applicability_for, assess_coverage
    db, audit = seeded
    audit.commit_sha = "a" * 40
    audit.coverage_json = {"source_language_inventory": {"source_revision": audit.commit_sha, "languages": ["Go"]}}
    metrics = {"assessment_plan": ASSESSMENT_PLAN, "component": "bandit"}
    if evidence_kind == "policy":
        metrics["applicability"] = applicability_for("bandit", audit, ["Go"])
    elif evidence_kind == "arbitrary":
        metrics["applicability"] = {"reason": "submitted by caller", "validation": "VERIFIED"}
    db.add(ToolRunModel(
        audit_id=audit.id, tool="bandit", version="fixture", exit_status=(
            "COMPLETED" if evidence_kind == "no_execution" else "NOT_APPLICABLE"
        ), coverage_metrics=metrics,
    ))
    db.commit()
    coverage = assess_coverage(db, audit)
    assert coverage["components"]["bandit"] == expected
    assert not coverage["complete"]


def test_current_and_unknown_scanner_run_classification(seeded):
    db, audit = seeded
    audit.coverage_json = {"evidence_revision": EVIDENCE_REVISION}
    for name, version, state, provenance in (
        ("semgrep", "fixture", "COMPLETED", {"engine": "semgrep", "validation": "RECORDED_EXECUTION"}),
        ("builtin_dependency_advisories", "unknown", "NOT_VERIFIED",
         {"engine": "builtin_dependency_advisories", "validation": "NOT_VERIFIED", "fallback": True}),
        ("unknown-old-name", "unknown", "COMPLETED", None),
    ):
        run = ScannerRunModel(audit_id=audit.id, scanner=name, version=version, status=state, provenance=provenance)
        db.add(run)
        if name == "semgrep":
            db.flush()
            db.add(ToolRunModel(
                audit_id=audit.id, tool=name, version=version, exit_status="COMPLETED",
                coverage_metrics={"assessment_plan": ASSESSMENT_PLAN, "component": name, "execution_ref": run.id},
            ))
    db.commit()
    response = TestClient(app).get(f"/api/v1/audits/{audit.id}/scanner-runs", headers={"X-Session-ID": audit.session_id})
    runs = {row["scanner"]: row["evidence_classification"] for row in response.json()}
    assert runs["semgrep"]["eligible_for_current_assurance"]
    assert runs["builtin_dependency_advisories"]["engine"] == "builtin_dependency_advisories"
    assert not runs["builtin_dependency_advisories"]["eligible_for_current_assurance"]
    assert runs["unknown-old-name"]["engine"] is None
    assert runs["unknown-old-name"]["version"] is None
    assert not runs["unknown-old-name"]["eligible_for_current_assurance"]
