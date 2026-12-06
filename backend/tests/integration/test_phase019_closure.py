from hashlib import sha256
import json
from uuid import uuid4
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from fastapi.testclient import TestClient

from app.core.db import SessionLocal
from app.core.evidence import NPM_INPUT_VALIDATION
from app.main import app
from app.cli.ci_gate import CiGateEvaluator
from app.models.models import (
    AuditModel, EVIDENCE_REVISION, RepositoryModel, ScannerRunModel, SbomComponentModel, ToolRunModel,
)
from app.services.assessment_outcome import REQUIRED_STATIC_COMPONENTS
from app.services.sbom import inspect_dependency_inventory, persist_sbom_components


def seed(db, current=True):
    repo = RepositoryModel(
        github_owner="fixture", github_repo="signoff", canonical_url="https://github.com/fixture/signoff",
    )
    db.add(repo)
    db.flush()
    audit = AuditModel(
        repository_id=repo.id, session_id=str(uuid4()), scopes=["SECURITY"], status="COMPLETED",
        coverage_json={"evidence_revision": EVIDENCE_REVISION} if current else {},
    )
    db.add(audit)
    db.commit()
    return audit


def test_conflicting_lockfile_cannot_satisfy_ci(tmp_path, monkeypatch, complete_component_evidence):
    monkeypatch.setattr("app.core.assessment_execution.execution_capabilities", lambda: {"static": "AVAILABLE"})
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"alpha": "1.0.0"}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "2.0.0"}},
    }), encoding="utf-8")
    inventory = inspect_dependency_inventory(tmp_path)

    with SessionLocal() as db:
        audit = seed(db)
        persisted = persist_sbom_components(db, audit.id, inventory.components)
        for component in REQUIRED_STATIC_COMPONENTS:
            evidence = complete_component_evidence(db, audit, component)
            status = "COMPLETED"
            if component == "sbom":
                evidence.update(inputs=inventory.inputs, components_count=persisted)
                status = inventory.status
            db.add(ToolRunModel(audit_id=audit.id, tool=component, version="fixture",
                                exit_status=status, coverage_metrics=evidence))
        db.commit()
        outcome = CiGateEvaluator.evaluate(audit.id, db=db)
        assert outcome["passed"] is False, (
            f"Parser recorded {inventory.status} and CI accepted a lock resolving a different exact version"
        )


def test_unlinked_scanner_cannot_claim_current_assurance():
    with SessionLocal() as db:
        audit = seed(db)
        db.add(ScannerRunModel(
            audit_id=audit.id, scanner="osv-scanner", version="fixture", status="COMPLETED",
            provenance={"engine": "osv-scanner", "validation": "RECORDED_EXECUTION"},
        ))
        db.commit()
        assert not CiGateEvaluator.evaluate(audit.id, db=db)["passed"]
        response = TestClient(app).get(
            f"/api/v1/audits/{audit.id}/scanner-runs", headers={"X-Session-ID": audit.session_id},
        )
        assert response.status_code == 200
        run, = response.json()
        assert not run["evidence_classification"]["eligible_for_current_assurance"], (
            "Scanner API promoted an orphan execution row that the authoritative CI evidence rejected"
        )


def test_historical_sbom_export_expresses_provenance_and_coverage():
    with SessionLocal() as db:
        audit = seed(db, current=False)
        response = TestClient(app).get(
            f"/api/v1/audits/{audit.id}/sbom/cyclonedx", headers={"X-Session-ID": audit.session_id},
        )
        assert response.status_code == 200
        data = response.json()
        metadata = data["metadata"]
        assert response.headers.get("X-SecureScan-Evidence-Status") == "REASSESSMENT_REQUIRED" or (
            "REASSESSMENT_REQUIRED" in json.dumps(metadata)
        ), f"Historical export has no evidence marker and reports version {metadata['component']['version']}"


def test_valid_nonempty_sbom_can_be_persisted(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.assessment_execution.execution_capabilities", lambda: {"static": "AVAILABLE"})
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}},
    }), encoding="utf-8")
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == "COMPLETED"
    assert len(inventory.components) == 1
    with SessionLocal() as db:
        audit = seed(db)
        assert persist_sbom_components(db, audit.id, inventory.components) == 1

def child(*args):
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2]), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, *args], env=env, capture_output=True, text=True, check=False)


@pytest.mark.parametrize("module", [
    "app.services.evidence_provenance", "app.services.assessment_outcome",
    "app.cli.ci_gate", "app.main",
])
def test_cold_imports(module):
    result = child("-c", f"import {module}")
    assert result.returncode == 0, result.stderr


def test_cold_cli_help():
    result = child("-m", "app.cli.ci_gate", "--help")
    assert result.returncode == 0, result.stderr
    assert "--audit-id" in result.stdout


def populate(db, audit, create, inventory=None):
    for component in REQUIRED_STATIC_COMPONENTS:
        proof = create(db, audit, component)
        state = "COMPLETED"
        if component == "sbom" and inventory is not None:
            proof.update(inputs=inventory.inputs, components_count=len(inventory.components))
            state = inventory.status
        db.add(ToolRunModel(audit_id=audit.id, tool=component, version="fixture",
                            exit_status=state, coverage_metrics=proof))
    db.commit()


def npm_fixture(tmp_path, manifest, locked):
    (tmp_path / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    if locked is not None:
        (tmp_path / "package-lock.json").write_text(json.dumps(locked), encoding="utf-8")


def lock_fixture(requirement, version):
    return {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"alpha": requirement}},
        **({"node_modules/alpha": {"version": version}} if version is not None else {}),
    }}


@pytest.mark.parametrize("requirement, version, state, kind", [
    ("1.0.0", "1.0.0", "COMPLETED", "LOCKFILE_VALID"),
    ("1.0.0", "2.0.0", "NOT_VERIFIED", "LOCKFILE_CONTRADICTORY"),
    ("^1.0.0", "1.2.3", "COMPLETED", "LOCKFILE_VALID"),
    ("^1.0.0", "2.0.0", "NOT_VERIFIED", "LOCKFILE_CONTRADICTORY"),
    ("1.0.0", None, "NOT_VERIFIED", "LOCKFILE_INCOMPLETE"),
    ("1.0.0", "invalid", "FAILED", "MALFORMED_INPUT"),
    ("workspace:*", "1.0.0", "NOT_VERIFIED", "UNSUPPORTED_REQUIREMENT"),
    ("^not-a-version", "1.0.0", "FAILED", "MALFORMED_REQUIREMENT"),
])
def test_npm_inventory_writer_and_ci(tmp_path, complete_component_evidence, allow_inert_source_fixture,
                                     requirement, version, state, kind):
    npm_fixture(tmp_path, {"dependencies": {"alpha": requirement}}, lock_fixture(requirement, version))
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == state
    assert kind in {item["kind"] for item in inventory.inputs}
    with SessionLocal() as db:
        audit = seed(db)
        assert persist_sbom_components(db, audit.id, inventory.components) == len(inventory.components)
        populate(db, audit, complete_component_evidence, inventory)
        assert CiGateEvaluator.evaluate(audit.id, db=db)["passed"] is (state == "COMPLETED")


@pytest.mark.parametrize("mode, state, kind", [
    ("matching", "COMPLETED", "LOCKFILE_VALID"),
    ("omitted", "COMPLETED", "LOCKFILE_VALID"),
    ("contradictory", "NOT_VERIFIED", "LOCKFILE_CONTRADICTORY"),
    ("malformed", "FAILED", "MALFORMED_INPUT"),
    ("alias", "NOT_VERIFIED", "UNSUPPORTED_REQUIREMENT"),
    ("previous_evidence", "COMPLETED", "LOCKFILE_VALID"),
])
def test_npm_lock_identity_controls_cli_and_exports(tmp_path, complete_component_evidence,
                                                   allow_inert_source_fixture, mode, state, kind):
    requirement = "npm:beta@1.0.0" if mode == "alias" else "1.0.0"
    lock = lock_fixture(requirement, "1.0.0")
    if mode in {"matching", "contradictory", "malformed"}:
        lock["packages"]["node_modules/alpha"]["name"] = {
            "matching": "alpha", "contradictory": "beta", "malformed": None,
        }[mode]
    npm_fixture(tmp_path, {"dependencies": {"alpha": requirement}}, lock)
    inventory = inspect_dependency_inventory(tmp_path)
    lock_input = next(item for item in inventory.inputs if item["path"] == "package-lock.json")
    assert inventory.status == state
    assert lock_input["kind"] == kind
    if mode == "previous_evidence":
        del lock_input["input_validation"]
    names = [] if mode in {"contradictory", "malformed"} else ["alpha"]
    assert [item["name"] for item in inventory.components] == names

    eligible = mode in {"matching", "omitted"}
    with SessionLocal() as db, TestClient(app) as client:
        audit = seed(db)
        assert persist_sbom_components(db, audit.id, inventory.components) == len(names)
        populate(db, audit, complete_component_evidence, inventory)
        assert [row.name for row in db.query(SbomComponentModel).filter_by(audit_id=audit.id)] == names
        result = child("-m", "app.cli.ci_gate", "--audit-id", audit.id)
        assert result.returncode == (0 if eligible else 1), result.stdout + result.stderr
        assert ("CI GATE PASSED" if eligible else "CI GATE FAILED") in result.stdout
        for format_name in ("cyclonedx", "spdx"):
            response = client.get(f"/api/v1/audits/{audit.id}/sbom/{format_name}",
                                  headers={"X-Session-ID": audit.session_id})
            assert response.status_code == 200
            data = response.json()
            if format_name == "cyclonedx":
                meta = {p["name"].rsplit(":", 1)[-1]: p["value"] for p in data["metadata"]["properties"]}
            else:
                meta = json.loads(data["annotations"][0]["comment"])
            assert meta["eligible_for_current_assurance"] == str(eligible).lower()
            assert meta["sbom_coverage"] == ("NOT_VERIFIED" if mode == "previous_evidence" else state)
            validate_official_schema(format_name, data)


@pytest.mark.parametrize("nested_name, expected", [("@scope/lib", "COMPLETED"), ("lib", "NOT_VERIFIED")])
def test_nested_npm_slot_identity(tmp_path, allow_inert_source_fixture, nested_name, expected):
    declarations = {"dependencies": {"alpha": "1.0.0"}}
    npm_fixture(tmp_path, declarations, {"lockfileVersion": 2, "packages": {
        "": declarations,
        "node_modules/alpha": {"version": "1.0.0", "dependencies": {"@scope/lib": "^2.0.0"}},
        "node_modules/alpha/node_modules/@scope/lib": {"name": nested_name, "version": "2.1.0"},
        "node_modules/@scope/lib": {"version": "2.0.0"},
    }})
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == expected
    if expected == "COMPLETED":
        assert [(component["name"], component["version"], component["depth"])
                for component in inventory.components] == [
            ("alpha", "1.0.0", 1), ("@scope/lib", "2.1.0", 2), ("@scope/lib", "2.0.0", 1),
        ]
    else:
        assert not inventory.components


STRICT_MANIFEST = '{"dependencies":{"alpha":"1.0.0"},"metadata":{"label":"fixture"}}'
STRICT_LOCK = ('{"lockfileVersion":3,"packages":{"":{"dependencies":{"alpha":"1.0.0"}},'
               '"node_modules/alpha":{"name":"alpha","version":"1.0.0","meta":{"ok":true}}}}')


@pytest.mark.parametrize("file_name, member, replacement, expected", [
    pytest.param("package-lock.json", "", "", "COMPLETED", id="ordinary-lock"),
    pytest.param("package.json", STRICT_MANIFEST, "{}", "NOT_VERIFIED", id="empty-manifest-with-lock"),
    pytest.param("package-lock.json", '"name":"alpha"', '"name":"beta","name":"alpha"', "FAILED",
                 id="conflicting-name-members"),
    pytest.param("package-lock.json", '"name":"alpha"', '"name":"alpha","name":"alpha"', "FAILED",
                 id="identical-name-members"),
    pytest.param("package-lock.json", '"version":"1.0.0"', '"version":"2.0.0","version":"1.0.0"', "FAILED",
                 id="duplicate-version"),
    pytest.param("package-lock.json", '"node_modules/alpha":', '"node_modules/alpha":{},"node_modules/alpha":',
                 "FAILED", id="duplicate-lock-slot"),
    pytest.param("package.json", '"alpha":"1.0.0"', '"alpha":"2.0.0","alpha":"1.0.0"', "FAILED",
                 id="duplicate-declaration"),
    pytest.param("package.json", '"dependencies":', '"dependencies":{},"dependencies":', "FAILED",
                 id="duplicate-root-member"),
    pytest.param("package-lock.json", '"ok":true', '"ok":true,"ok":true', "FAILED", id="duplicate-nested-member"),
    pytest.param("package-lock.json", '"meta":{"ok":true}',
                 '"dependencies":{"beta":"1.0.0","beta":"2.0.0"}', "FAILED",
                 id="duplicate-nested-requirement"),
    pytest.param("package-lock.json", '"name":"alpha"', r'"n\u0061me":"beta","name":"alpha"', "FAILED",
                 id="duplicate-escaped-key"),
    pytest.param("package-lock.json", STRICT_LOCK, "{", "FAILED", id="malformed-json"),
    pytest.param("package-lock.json", STRICT_LOCK, "[]", "FAILED", id="non-object-root"),
    pytest.param("package-lock.json", '"ok":true', '"ok":NaN', "FAILED", id="nonstandard-number"),
    pytest.param("package.json", '"label":"fixture"', '"label":-Infinity', "FAILED", id="nonstandard-manifest-number"),
    pytest.param("package-lock.json", '"version":"1.0.0"', '"version":1', "FAILED", id="invalid-version-type"),
    pytest.param("package-lock.json", ',"version":"1.0.0"', "", "FAILED", id="missing-version"),
    pytest.param("package-lock.json", '"lockfileVersion":3', '"lockfileVersion":3.0', "NOT_VERIFIED",
                 id="invalid-format-version-type"),
    pytest.param("package-lock.json", '"lockfileVersion":3', '"lockfileVersion":1', "NOT_VERIFIED",
                 id="unsupported-lock-version"),
    pytest.param("package-lock.json", '{"name":"alpha","version":"1.0.0","meta":{"ok":true}}', "[]", "FAILED",
                 id="invalid-package-record"),
    pytest.param("package-lock.json", '"name":"alpha"', '"name":"beta"', "NOT_VERIFIED", id="wrong-identity"),
    pytest.param("package-lock.json", '"version":"1.0.0"', '"version":"2.0.0"', "NOT_VERIFIED", id="wrong-version"),
    pytest.param("package.json", '"alpha":"1.0.0"', '"alpha":"workspace:*"', "NOT_VERIFIED",
                 id="unsupported-requirement"),
])
def test_generated_strict_dependency_inputs(tmp_path, allow_inert_source_fixture, complete_component_evidence,
                                            file_name, member, replacement, expected):
    files = {"package.json": STRICT_MANIFEST, "package-lock.json": STRICT_LOCK}
    files[file_name] = files[file_name].replace(member, replacement, 1)
    for name, raw in files.items():
        (tmp_path / name).write_bytes(raw.encode())

    inventory = inspect_dependency_inventory(tmp_path)
    relevant = next(item for item in inventory.inputs if item["path"] == file_name)
    assert inventory.status == expected
    if expected == "FAILED":
        assert relevant["kind"] == "MALFORMED_INPUT"
    if expected == "COMPLETED":
        assert all(item["input_validation"] == NPM_INPUT_VALIDATION
                   and item["sha256"] == sha256(files[item["path"]].encode()).hexdigest()
                   for item in inventory.inputs)
    else:
        assert all("input_validation" not in item for item in inventory.inputs)

    with SessionLocal() as db, TestClient(app) as client:
        audit = seed(db)
        assert persist_sbom_components(db, audit.id, inventory.components) == len(inventory.components)
        populate(db, audit, complete_component_evidence, inventory)
        eligible = expected == "COMPLETED"
        result = child("-m", "app.cli.ci_gate", "--audit-id", audit.id)
        assert result.returncode == (0 if eligible else 1), result.stdout + result.stderr
        assert ("CI GATE PASSED" if eligible else "CI GATE FAILED") in result.stdout
        for format_name in ("cyclonedx", "spdx"):
            response = client.get(f"/api/v1/audits/{audit.id}/sbom/{format_name}",
                                  headers={"X-Session-ID": audit.session_id})
            assert response.status_code == 200
            data = response.json()
            if format_name == "cyclonedx":
                meta = {p["name"].rsplit(":", 1)[-1]: p["value"] for p in data["metadata"]["properties"]}
            else:
                meta = json.loads(data["annotations"][0]["comment"])
            assert meta["eligible_for_current_assurance"] == str(eligible).lower()
            assert meta["sbom_coverage"] == expected


@pytest.mark.parametrize("revision, eligible", [(None, False), ("unknown", False), (NPM_INPUT_VALIDATION, True)])
def test_empty_manifest_evidence_revision(tmp_path, allow_inert_source_fixture, complete_component_evidence,
                                          revision, eligible):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == "COMPLETED"
    [proof] = inventory.inputs
    assert proof["kind"] == "EMPTY_MANIFEST_VALID" and proof["input_validation"] == NPM_INPUT_VALIDATION
    if revision is None:
        del proof["input_validation"]
    else:
        proof["input_validation"] = revision
    with SessionLocal() as db:
        audit = seed(db)
        assert persist_sbom_components(db, audit.id, inventory.components) == 0
        populate(db, audit, complete_component_evidence, inventory)
        assert CiGateEvaluator.evaluate(audit.id, db=db)["passed"] is eligible


def test_dependency_parser_resource_bounds(tmp_path, allow_inert_source_fixture, monkeypatch):
    path = tmp_path / "package.json"
    path.write_text('{"metadata":' + "[" * 2000 + "0" + "]" * 2000 + "}", encoding="utf-8")
    assert inspect_dependency_inventory(tmp_path).status == "FAILED"
    monkeypatch.setattr("app.services.sbom.MAX_DEPENDENCY_INPUT_BYTES", 4)
    path.write_text("{}   ", encoding="utf-8")
    assert inspect_dependency_inventory(tmp_path).status == "FAILED"


@pytest.mark.parametrize("case, coverage", [("empty", "COMPLETED"), ("partial", "NOT_VERIFIED"),
                                            ("unsupported", "NOT_VERIFIED"), ("invalid", "FAILED")])
def test_inventory_absence_and_partial_inputs(tmp_path, allow_inert_source_fixture, case, coverage):
    files = {
        "empty": ("package.json", "{}"),
        "partial": ("requirements.txt", "alpha==1.0.0"),
        "unsupported": ("poetry.lock", "synthetic"),
        "invalid": ("package-lock.json", "{"),
    }
    name, contents = files[case]
    (tmp_path / name).write_text(contents, encoding="utf-8")
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == coverage
    if case == "partial":
        assert inventory.components[0]["version"] == "1.0.0"


@pytest.mark.parametrize("mode, expected", [("complete", 0), ("incomplete", 1), ("historical", 1)])
def test_standalone_cli_evaluates_persisted_evidence(tmp_path, complete_component_evidence,
                                                    allow_inert_source_fixture, mode, expected):
    npm_fixture(tmp_path, {"dependencies": {"alpha": "1.0.0"}}, lock_fixture("1.0.0", "1.0.0"))
    inventory = inspect_dependency_inventory(tmp_path)
    with SessionLocal() as db:
        audit = seed(db, current=mode != "historical")
        assert persist_sbom_components(db, audit.id, inventory.components) == 1
        if mode != "incomplete":
            populate(db, audit, complete_component_evidence, inventory)
        result = child("-m", "app.cli.ci_gate", "--audit-id", audit.id)
    assert result.returncode == expected, result.stderr
    assert ("CI GATE PASSED" if expected == 0 else "CI GATE FAILED") in result.stdout


@pytest.mark.parametrize("format_name", ["cyclonedx", "spdx"])
@pytest.mark.parametrize("mode", ["historical", "incomplete", "complete"])
def test_sbom_export_provenance_contract(tmp_path, complete_component_evidence, allow_inert_source_fixture, format_name, mode):
    npm_fixture(tmp_path, {"dependencies": {"alpha": "1.0.0"}}, lock_fixture("1.0.0", "1.0.0"))
    inventory = inspect_dependency_inventory(tmp_path)
    with SessionLocal() as db:
        audit = seed(db, current=mode != "historical")
        revision = None if mode == "historical" else "a" * 40
        audit.commit_sha = revision
        db.commit()
        assert persist_sbom_components(db, audit.id, inventory.components) == 1
        if mode == "complete":
            populate(db, audit, complete_component_evidence, inventory)
        response = TestClient(app).get(f"/api/v1/audits/{audit.id}/sbom/{format_name}",
                                       headers={"X-Session-ID": audit.session_id})
    assert response.status_code == 200
    data = response.json()
    if format_name == "cyclonedx":
        assert data["bomFormat"] == "CycloneDX" and data["specVersion"] == "1.6"
        assert data["metadata"]["component"].get("version") == revision
        assert data["components"][0]["name"] == "alpha"
        meta = {p["name"].rsplit(":", 1)[-1]: p["value"] for p in data["metadata"]["properties"]}
    else:
        assert data["spdxVersion"] == "SPDX-2.3" and data["SPDXID"] == "SPDXRef-DOCUMENT"
        assert data["packages"][0].get("versionInfo") == revision
        assert data["packages"][1]["name"] == "alpha"
        meta = json.loads(data["annotations"][0]["comment"])
    assert meta["audited_revision"] == (revision or "UNKNOWN")
    assert meta["historical"] == str(mode == "historical").lower()
    assert meta["eligible_for_current_assurance"] == str(mode == "complete").lower()
    assert meta["evidence_status"] == response.headers["X-SecureScan-Evidence-Status"]
    assert meta["sbom_coverage"] == ("COMPLETED" if mode == "complete" else "NOT_VERIFIED")
    validate_official_schema(format_name, data)


def validate_official_schema(format_name, data):
    schema_dir = os.environ.get("SECURESCAN_PHASE019_SCHEMA_DIR")
    if not schema_dir:
        return
    from jsonschema.validators import validator_for
    from referencing import Registry, Resource
    directory = Path(schema_dir)
    registry = Registry()
    for name in ("phase019-cdx.json", "phase019-spdx.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((directory / name).read_text(encoding="utf-8"))
        if "$id" in doc:
            registry = registry.with_resource(doc["$id"], Resource.from_contents(doc))
    path = directory / ("phase019-cdx.json" if format_name == "cyclonedx" else "phase019-spdx.json")
    schema = json.loads(path.read_text(encoding="utf-8"))
    validator_for(schema)(schema, registry=registry).validate(data)


def check_writer(db, inventory):
    owner = seed(db)
    other = seed(db)
    assert persist_sbom_components(db, owner.id, inventory.components) == 1
    row = db.query(SbomComponentModel).filter_by(audit_id=owner.id).one()
    assert (row.name, row.version, row.vulnerabilities_count) == ("alpha", "1.0.0", 3)
    invalid = {"name": "invalid", "version": None, "ecosystem": "npm"}
    with pytest.raises(IntegrityError):
        persist_sbom_components(db, other.id, [*inventory.components, invalid])
    assert db.query(SbomComponentModel).filter_by(audit_id=other.id).count() == 0


def test_nonempty_writer_transaction_and_ownership(tmp_path, allow_inert_source_fixture):
    npm_fixture(tmp_path, {"dependencies": {"alpha": "1.0.0"}}, lock_fixture("1.0.0", "1.0.0"))
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == "COMPLETED"
    inventory.components[0]["vulnerabilities_count"] = 3
    with SessionLocal() as db:
        check_writer(db, inventory)
    postgres = os.environ.get("SECURESCAN_PHASE019_SBOM_POSTGRES")
    if postgres:
        engine = create_engine(postgres)
        try:
            with Session(engine) as pg:
                check_writer(pg, inventory)
        finally:
            engine.dispose()

@pytest.mark.parametrize("mode", [
    "valid", "unlinked", "cross_audit", "wrong_component", "wrong_engine", "unknown_version",
    "failed", "conflict", "historical", "unknown_engine", "internal_fallback", "failed_external_fallback",
])
def test_scanner_assurance_agrees_across_api_report_and_gate(complete_component_evidence, mode):
    from app.reporting.collector import collect_audit_report_data
    from app.services.assessment_outcome import ASSESSMENT_PLAN

    with SessionLocal() as db:
        audit = seed(db, current=mode != "historical")
        populate(db, audit, complete_component_evidence)
        rows = db.query(ToolRunModel).filter_by(audit_id=audit.id, tool="osv-scanner")
        link = rows.one()
        run = db.get(ScannerRunModel, link.coverage_metrics["execution_ref"])
        if mode == "unlinked":
            db.delete(link)
        elif mode == "cross_audit":
            db.add(ToolRunModel(
                audit_id=seed(db).id, tool=link.tool, version=link.version, exit_status=link.exit_status,
                coverage_metrics=link.coverage_metrics,
            ))
            db.delete(link)
        elif mode == "wrong_component":
            link.coverage_metrics = {**link.coverage_metrics, "component": "bandit"}
        elif mode == "wrong_engine":
            link.tool = "bandit"
        elif mode == "unknown_version":
            link.version = run.version = "unknown"
        elif mode == "failed":
            run.status = "FAILED"
        elif mode == "conflict":
            db.add(ToolRunModel(
                audit_id=audit.id, tool=link.tool, version=link.version, exit_status="FAILED",
                coverage_metrics={"assessment_plan": ASSESSMENT_PLAN, "component": link.tool},
            ))
        elif mode == "unknown_engine":
            run.scanner = "unrecognized"
        elif mode in {"internal_fallback", "failed_external_fallback"}:
            run.scanner = "builtin_dependency_advisories"
            run.provenance = {
                "engine": run.scanner, "fallback": True, "validation": "NOT_VERIFIED",
                "external_status": "FAILED" if mode == "failed_external_fallback" else "UNAVAILABLE",
            }
        db.commit()
        client = TestClient(app)
        response = client.get(f"/api/v1/audits/{audit.id}/scanner-runs", headers={"X-Session-ID": audit.session_id})
        assert response.status_code == 200
        record = next(x for x in response.json() if x["id"] == run.id)
        from_report = next(x for x in collect_audit_report_data(audit.id, db)["tool_versions"] if x["id"] == run.id)
        classification = record["evidence_classification"]
        assert classification == from_report["evidence_classification"]
        assert classification["eligible_for_current_assurance"] is (mode == "valid")
        assert CiGateEvaluator.evaluate(audit.id, db=db)["passed"] is (mode == "valid")
        assert record["status"] == run.status
        if mode.endswith("fallback"):
            assert classification["engine"] == "builtin_dependency_advisories"

def test_finding_reads_share_accepted_scanner_link(complete_component_evidence):
    from app.models.models import EvidenceModel, FindingModel
    from app.reporting.collector import collect_audit_report_data

    with SessionLocal() as db:
        audit = seed(db)
        populate(db, audit, complete_component_evidence)
        link = db.query(ToolRunModel).filter_by(audit_id=audit.id, tool="semgrep").one()
        finding = FindingModel(
            audit_id=audit.id, fingerprint="linked-fixture", scanner_name="semgrep",
            scanner_version="fixture", rule_id="linked-fixture", title="Fixture observation",
            description="Synthetic finding", category="config", severity="INFO", confidence="LOW",
            file_path="fixture.py", start_line=1, end_line=1,
        )
        db.add(finding)
        db.flush()
        db.add(EvidenceModel(
            audit_id=audit.id, finding_id=finding.id, tier="E1_SOURCE_CODE", path="fixture.py",
            start_line=1, end_line=1, provenance="synthetic", redacted_excerpt="fixture observation",
            raw_data={"scanner_execution_ref": link.coverage_metrics["execution_ref"]},
        ))
        db.commit()
        client = TestClient(app)
        headers = {"X-Session-ID": audit.session_id}
        for valid in (True, False):
            detail = client.get(f"/api/v1/findings/{finding.id}", headers=headers).json()
            listed = client.get(f"/api/v1/audits/{audit.id}/security/findings", headers=headers).json()["items"][0]
            report = collect_audit_report_data(audit.id, db)["findings"][0]
            sarif = client.get(f"/api/v1/audits/{audit.id}/sarif", headers=headers).json()
            assert sarif["runs"][0]["results"][0]["properties"]["evidenceClassification"]["eligible_for_current_assurance"] is valid
            for response in (detail, listed, report):
                assert response["evidence_classification"]["eligible_for_current_assurance"] is valid
            if valid:
                db.delete(link)
                db.commit()
