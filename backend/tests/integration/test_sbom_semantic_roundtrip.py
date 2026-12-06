import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import IntegrityError

from app.core.db import SessionLocal
from app.core.sbom_evidence import component_inventory_digest, serialize_component
from app.main import app
from app.models.models import SbomComponentModel
from app.services.assessment_outcome import assess_coverage
from app.services.sbom import inspect_dependency_inventory, persist_sbom_components
from .test_phase019_closure import child, npm_fixture, populate, seed, validate_official_schema


def _scope_fixture(tmp_path: Path):
    manifest = {
        "dependencies": {"alpha": "1.0.0", "shared": "1.0.0"},
        "devDependencies": {"shared": "1.0.0", "tool": "1.0.0"},
        "optionalDependencies": {"bonus": "1.0.0"},
    }
    npm_fixture(tmp_path, manifest, {"lockfileVersion": 3, "packages": {
        "": manifest,
        "node_modules/alpha": {"version": "1.0.0", "license": "MIT", "dependencies": {"@sample/util": "2.0.0"}},
        "node_modules/alpha/node_modules/@sample/util": {"version": "2.0.0", "dev": True},
        "node_modules/@sample/util": {"version": "1.0.0", "optional": True},
        "node_modules/shared": {"version": "1.0.0", "dev": True},
        "node_modules/tool": {"version": "1.0.0", "dev": True},
        "node_modules/bonus": {"version": "1.0.0"},
    }})
    return {
        ("alpha", "1.0.0"): ("prod", True, 1),
        ("@sample/util", "2.0.0"): ("prod", False, 2),
        ("@sample/util", "1.0.0"): ("optional", False, 1),
        ("shared", "1.0.0"): ("prod", True, 1),
        ("tool", "1.0.0"): ("dev", True, 1),
        ("bonus", "1.0.0"): ("optional", True, 1),
    }


@pytest.mark.parametrize("mode", ["complete", "legacy_scope", "legacy_proof", "changed_scope", "historical", "empty"])
def test_persisted_sbom_semantic_roundtrip(tmp_path, allow_inert_source_fixture, complete_component_evidence, mode):
    expected = {}
    if mode == "empty":
        (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    else:
        expected = _scope_fixture(tmp_path)
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == "COMPLETED"
    digest = component_inventory_digest(inventory.components)
    assert all(item["component_inventory_sha256"] == digest for item in inventory.inputs)
    for item in inventory.components:
        assert (item["scope"], item["is_direct"], item["depth"]) == expected[item["name"], item["version"]]
        if item["name"].startswith("@"):
            assert item["purl"].startswith("pkg:npm/%40sample/util@")
        item["vulnerabilities_count"] = 2
    if mode == "legacy_proof":
        for item in inventory.inputs:
            del item["component_inventory_sha256"]
    with SessionLocal() as db, TestClient(app) as client:
        audit = seed(db, current=mode != "historical")
        assert persist_sbom_components(db, audit.id, inventory.components) == len(expected)
        db.expire_all()
        rows = db.query(SbomComponentModel).filter_by(audit_id=audit.id).all()
        assert {row.audit_id for row in rows} <= {audit.id}
        assert component_inventory_digest(serialize_component(row) for row in rows) == digest
        assert all(row.vulnerabilities_count == 2 for row in rows)
        if mode in {"legacy_scope", "changed_scope"}:
            db.query(SbomComponentModel).filter_by(audit_id=audit.id, name="alpha").one().scope = (
                None if mode == "legacy_scope" else "optional")
        populate(db, audit, complete_component_evidence, inventory)
        eligible = mode in {"complete", "empty"}
        expected_coverage = "COMPLETED" if mode in {"complete", "empty", "historical"} else "NOT_VERIFIED"
        assert assess_coverage(db, audit)["components"]["sbom"] == expected_coverage
        result = child("-m", "app.cli.ci_gate", "--audit-id", audit.id)
        assert result.returncode == (0 if eligible else 1), result.stdout + result.stderr

        reports = {}
        for format_name in ("cyclonedx", "spdx"):
            response = client.get(f"/api/v1/audits/{audit.id}/sbom/{format_name}",
                                  headers={"X-Session-ID": audit.session_id})
            assert response.status_code == 200
            reports[format_name] = response.json()
            validate_official_schema(format_name, reports[format_name])

        cdx, spdx = reports["cyclonedx"], reports["spdx"]
        properties = {p["name"].rsplit(":", 1)[-1]: p["value"] for p in cdx["metadata"]["properties"]}
        assert properties["eligible_for_current_assurance"] == str(eligible).lower()
        assert json.loads(spdx["annotations"][0]["comment"])["eligible_for_current_assurance"] == str(eligible).lower()
        assert "dependencies" not in cdx
        assert all(edge["relationshipType"] == "DESCRIBES" for edge in spdx["relationships"])
        assert len(cdx["components"]) == len(expected)
        assert len(spdx["packages"]) == len(expected) + 1
        cdx_scopes = {"prod": "required", "dev": "optional", "optional": "optional"}
        for component in cdx["components"]:
            name_version = (component["name"], component["version"])
            scope, direct, depth = expected[name_version]
            if component["name"] == "alpha":
                scope = {"legacy_scope": "unknown", "changed_scope": "optional"}.get(mode, scope)
            assert component.get("scope") == cdx_scopes.get(scope)
            metadata = {p["name"].rsplit(":", 1)[-1]: p["value"] for p in component["properties"]}
            assert metadata["scope"] == scope
            assert metadata["depth"] == str(depth)
            assert metadata["vulnerabilities_count"] == "2"
            package, = [p for p in spdx["packages"] if (p["name"], p.get("versionInfo")) == name_version]
            assert json.loads(package["comment"]) == {
                "scope": scope, "depth": depth, "is_direct": direct, "ecosystem": "npm", "vulnerabilities_count": 2,
            }
            assert package["externalRefs"][0]["referenceLocator"] == component["purl"]
        if mode == "legacy_scope":
            assert properties["component_scope"] == "UNKNOWN_OR_UNVERIFIED"
            assert "format defaults are unverified" in properties["limitations"]


def test_sbom_scope_rejected_atomically():
    component = {"name": "alpha", "version": "1.0.0", "scope": "prod", "depth": 1}
    with SessionLocal() as db:
        audit = seed(db)
        with pytest.raises(IntegrityError):
            persist_sbom_components(db, audit.id, [component, {**component, "scope": "unsupported"}])
        assert db.query(SbomComponentModel).filter_by(audit_id=audit.id).count() == 0
        assert persist_sbom_components(db, audit.id, [{**component, "scope": None, "depth": None}]) == 1
        row = db.query(SbomComponentModel).filter_by(audit_id=audit.id).one()
        assert (row.scope, row.depth) == (None, None)


@pytest.mark.parametrize("case, manifest, lock_packages, expected_status, expected_kind, expected_scopes", [
    (
        "matching_prod",
        {"dependencies": {"alpha": "1.0.0"}},
        {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}},
        "COMPLETED", "LOCKFILE_VALID", {("alpha", "1.0.0"): "prod"},
    ),
    (
        "matching_dev",
        {"devDependencies": {"alpha": "1.0.0"}},
        {"": {"devDependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0", "dev": True}},
        "COMPLETED", "LOCKFILE_VALID", {("alpha", "1.0.0"): "dev"},
    ),
    (
        "matching_optional",
        {"optionalDependencies": {"alpha": "1.0.0"}},
        {"": {"optionalDependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0", "optional": True}},
        "COMPLETED", "LOCKFILE_VALID", {("alpha", "1.0.0"): "optional"},
    ),
    (
        "prod_vs_optional_root_conflict",
        {"dependencies": {"alpha": "1.0.0"}},
        {"": {"optionalDependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}},
        "NOT_VERIFIED", "LOCKFILE_CONTRADICTORY", {("alpha", "1.0.0"): None},
    ),
    (
        "prod_vs_dev_root_conflict",
        {"dependencies": {"alpha": "1.0.0"}},
        {"": {"devDependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0", "dev": True}},
        "NOT_VERIFIED", "LOCKFILE_CONTRADICTORY", {("alpha", "1.0.0"): None},
    ),
    (
        "missing_lock_root_declaration",
        {"dependencies": {"alpha": "1.0.0"}},
        {"": {}, "node_modules/alpha": {"version": "1.0.0"}},
        "NOT_VERIFIED", "LOCKFILE_INCOMPLETE", {("alpha", "1.0.0"): None},
    ),
    (
        "unexpected_lock_root_declaration",
        {"dependencies": {"beta": "1.0.0"}},
        {"": {"dependencies": {"beta": "1.0.0", "alpha": "1.0.0"}},
         "node_modules/beta": {"version": "1.0.0"},
         "node_modules/alpha": {"version": "1.0.0"}},
        "NOT_VERIFIED", "LOCKFILE_CONTRADICTORY", {("beta", "1.0.0"): None, ("alpha", "1.0.0"): None},
    ),
    (
        "npm_optional_precedence_overlap",
        {"dependencies": {"alpha": "1.0.0"}, "optionalDependencies": {"alpha": "1.0.0"}},
        {"": {"dependencies": {"alpha": "1.0.0"}, "optionalDependencies": {"alpha": "1.0.0"}},
         "node_modules/alpha": {"version": "1.0.0", "optional": True}},
        "COMPLETED", "LOCKFILE_VALID", {("alpha", "1.0.0"): "optional"},
    ),
    (
        "prod_and_dev_shared",
        {"dependencies": {"alpha": "1.0.0"}, "devDependencies": {"alpha": "1.0.0"}},
        {"": {"dependencies": {"alpha": "1.0.0"}, "devDependencies": {"alpha": "1.0.0"}},
         "node_modules/alpha": {"version": "1.0.0", "dev": True}},
        "COMPLETED", "LOCKFILE_VALID", {("alpha", "1.0.0"): "prod"},
    ),
    (
        "prod_with_contradictory_opt_flag",
        {"dependencies": {"alpha": "1.0.0"}},
        {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0", "optional": True}},
        "NOT_VERIFIED", "LOCKFILE_CONTRADICTORY", {("alpha", "1.0.0"): None},
    ),
    (
        "prod_with_contradictory_dev_flag",
        {"dependencies": {"alpha": "1.0.0"}},
        {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0", "dev": True}},
        "NOT_VERIFIED", "LOCKFILE_CONTRADICTORY", {("alpha", "1.0.0"): None},
    ),
    (
        "dev_with_missing_dev_flag",
        {"devDependencies": {"alpha": "1.0.0"}},
        {"": {"devDependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}},
        "NOT_VERIFIED", "LOCKFILE_CONTRADICTORY", {("alpha", "1.0.0"): None},
    ),
    (
        "malformed_scope_flag",
        {"devDependencies": {"alpha": "1.0.0"}},
        {"": {"devDependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0", "dev": "yes"}},
        "FAILED", "MALFORMED_INPUT", {},
    ),
    (
        "unsupported_peer_deps",
        {"peerDependencies": {"alpha": "1.0.0"}},
        {"": {"peerDependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}},
        "NOT_VERIFIED", "UNSUPPORTED_REQUIREMENT", {("alpha", "1.0.0"): None},
    ),
    (
        "hoisted_resolution",
        {"dependencies": {"alpha": "1.0.0"}},
        {"": {"dependencies": {"alpha": "1.0.0"}},
         "node_modules/alpha": {"version": "1.0.0", "dependencies": {"beta": "2.0.0"}},
         "node_modules/beta": {"version": "2.0.0", "dev": True}},
        "COMPLETED", "LOCKFILE_VALID", {("alpha", "1.0.0"): "prod", ("beta", "2.0.0"): "prod"},
    ),
])
def test_dependency_scope_reconciliation_matrix(
    tmp_path, allow_inert_source_fixture, complete_component_evidence,
    case, manifest, lock_packages, expected_status, expected_kind, expected_scopes
):
    npm_fixture(tmp_path, manifest, {"lockfileVersion": 3, "packages": lock_packages})
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == expected_status, f"{case}: {inventory}"
    lock_input = next(item for item in inventory.inputs if item["path"] == "package-lock.json")
    assert lock_input["kind"] == expected_kind, f"{case}: {lock_input}"
    observed_scopes = {(c["name"], c["version"]): c["scope"] for c in inventory.components}
    assert observed_scopes == expected_scopes, f"{case}: {observed_scopes}"

    with SessionLocal() as db, TestClient(app) as client:
        audit = seed(db)
        persisted = persist_sbom_components(db, audit.id, inventory.components)
        assert persisted == len(expected_scopes)
        populate(db, audit, complete_component_evidence, inventory)
        eligible = expected_status == "COMPLETED"
        assert assess_coverage(db, audit)["components"]["sbom"] == expected_status
        gate = child("-m", "app.cli.ci_gate", "--audit-id", audit.id)
        assert gate.returncode == (0 if eligible else 1), gate.stdout + gate.stderr

        cdx_scopes = {"prod": "required", "dev": "optional", "optional": "optional"}
        for format_name in ("cyclonedx", "spdx"):
            response = client.get(f"/api/v1/audits/{audit.id}/sbom/{format_name}",
                                  headers={"X-Session-ID": audit.session_id})
            assert response.status_code == 200
            doc = response.json()
            validate_official_schema(format_name, doc)
            if format_name == "cyclonedx":
                props = {p["name"].rsplit(":", 1)[-1]: p["value"] for p in doc["metadata"]["properties"]}
                assert props["eligible_for_current_assurance"] == str(eligible).lower()
                for comp in doc["components"]:
                    exp = expected_scopes[(comp["name"], comp["version"])]
                    assert comp.get("scope") == cdx_scopes.get(exp)
            else:
                props = json.loads(doc["annotations"][0]["comment"])
                assert props["eligible_for_current_assurance"] == str(eligible).lower()
                for pkg in doc["packages"]:
                    if pkg["SPDXID"] == "SPDXRef-RootPackage":
                        continue
                    exp = expected_scopes[(pkg["name"], pkg["versionInfo"])]
                    assert json.loads(pkg["comment"])["scope"] == (exp or "unknown")


def test_legacy_v2_validation_marker_cannot_satisfy_current_coverage(
    tmp_path, allow_inert_source_fixture, complete_component_evidence
):
    from app.core.evidence import NPM_SCOPE_RECONCILIATION
    npm_fixture(tmp_path, {"dependencies": {"alpha": "1.0.0"}}, {
        "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}},
    })
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == "COMPLETED"
    for item in inventory.inputs:
        if item["path"] in ("package.json", "package-lock.json"):
            assert item.get("scope_validation") == NPM_SCOPE_RECONCILIATION
            item.pop("scope_validation", None)

    with SessionLocal() as db, TestClient(app) as client:
        audit = seed(db)
        assert persist_sbom_components(db, audit.id, inventory.components) == 1
        populate(db, audit, complete_component_evidence, inventory)
        assert assess_coverage(db, audit)["components"]["sbom"] == "NOT_VERIFIED"
        gate = child("-m", "app.cli.ci_gate", "--audit-id", audit.id)
        assert gate.returncode == 1, gate.stdout + gate.stderr
        for format_name in ("cyclonedx", "spdx"):
            res = client.get(f"/api/v1/audits/{audit.id}/sbom/{format_name}",
                             headers={"X-Session-ID": audit.session_id})
            assert res.status_code == 200
            doc = res.json()
            if format_name == "cyclonedx":
                props = {p["name"].rsplit(":", 1)[-1]: p["value"] for p in doc["metadata"]["properties"]}
            else:
                props = json.loads(doc["annotations"][0]["comment"])
            assert props["eligible_for_current_assurance"] == "false"


@pytest.mark.parametrize("scope_rev", ["npm-scope-reconciliation-v1", None])
def test_prior_scope_reconciliation_revision_is_ineligible(
    tmp_path, allow_inert_source_fixture, complete_component_evidence, scope_rev
):
    npm_fixture(tmp_path, {"dependencies": {"alpha": "1.0.0"}}, {
        "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}},
    })
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == "COMPLETED"
    for item in inventory.inputs:
        if item["path"] in ("package.json", "package-lock.json"):
            if scope_rev is None:
                item.pop("scope_validation", None)
            else:
                item["scope_validation"] = scope_rev

    with SessionLocal() as db, TestClient(app) as client:
        audit = seed(db)
        assert persist_sbom_components(db, audit.id, inventory.components) == 1
        populate(db, audit, complete_component_evidence, inventory)
        assert assess_coverage(db, audit)["components"]["sbom"] == "NOT_VERIFIED"
        gate = child("-m", "app.cli.ci_gate", "--audit-id", audit.id)
        assert gate.returncode == 1, gate.stdout + gate.stderr
        for format_name in ("cyclonedx", "spdx"):
            res = client.get(f"/api/v1/audits/{audit.id}/sbom/{format_name}",
                             headers={"X-Session-ID": audit.session_id})
            assert res.status_code == 200
            doc = res.json()
            validate_official_schema(format_name, doc)
            props = ({p["name"].rsplit(":", 1)[-1]: p["value"] for p in doc["metadata"]["properties"]}
                     if format_name == "cyclonedx" else json.loads(doc["annotations"][0]["comment"]))
            assert props["eligible_for_current_assurance"] == "false"


@pytest.mark.parametrize("case, raw_manifest, lock_packages, expected_inv_status, expected_cov_status, expected_scopes", [
    ("empty_manifest_with_empty_lock", "{}", {"": {}}, "COMPLETED", "COMPLETED", {}),
    ("empty_maps_with_empty_lock", '{"dependencies":{},"devDependencies":{},"optionalDependencies":{}}', {"": {}}, "COMPLETED", "COMPLETED", {}),
    ("empty_manifest_with_nonempty_lock", "{}", {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}}, "NOT_VERIFIED", "NOT_VERIFIED", {("alpha", "1.0.0"): None}),
    ("empty_maps_with_nonempty_lock", '{"dependencies":{},"devDependencies":{},"optionalDependencies":{}}', {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}}, "NOT_VERIFIED", "NOT_VERIFIED", {("alpha", "1.0.0"): None}),
    ("empty_manifest_empty_lock_orphan_slot", "{}", {"": {}, "node_modules/alpha": {"version": "1.0.0"}}, "NOT_VERIFIED", "NOT_VERIFIED", {("alpha", "1.0.0"): None}),
    ("absent_manifest_nonempty_lock", None, {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}}, "COMPLETED", "NOT_VERIFIED", {("alpha", "1.0.0"): "prod"}),
    ("absent_manifest_empty_lock", None, {"": {}}, "COMPLETED", "NOT_VERIFIED", {}),
    ("malformed_manifest_with_valid_lock", "{", {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}}, "FAILED", "FAILED", {("alpha", "1.0.0"): None}),
    ("invalid_section_type_manifest", '{"dependencies":["alpha"]}', {"": {"dependencies": {"alpha": "1.0.0"}}, "node_modules/alpha": {"version": "1.0.0"}}, "FAILED", "FAILED", {("alpha", "1.0.0"): None}),
    ("scoped_and_nested_packages", '{"dependencies":{"@acme/core":"1.0.0"}}', {
        "": {"dependencies": {"@acme/core": "1.0.0"}},
        "node_modules/@acme/core": {"version": "1.0.0", "dependencies": {"sub": "2.0.0"}},
        "node_modules/@acme/core/node_modules/sub": {"version": "2.0.0"},
    }, "COMPLETED", "COMPLETED", {("@acme/core", "1.0.0"): "prod", ("sub", "2.0.0"): "prod"}),
])
def test_manifest_presence_decision_matrix(
    tmp_path, allow_inert_source_fixture, complete_component_evidence,
    case, raw_manifest, lock_packages, expected_inv_status, expected_cov_status, expected_scopes
):
    if raw_manifest is not None:
        (tmp_path / "package.json").write_text(raw_manifest, encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": lock_packages}), encoding="utf-8"
    )
    inventory = inspect_dependency_inventory(tmp_path)
    assert inventory.status == expected_inv_status, f"{case}: {inventory}"
    assert {(c["name"], c["version"]): c["scope"] for c in inventory.components} == expected_scopes, f"{case}: {inventory.components}"
    lock_input = next(item for item in inventory.inputs if item["path"] == "package-lock.json")
    if raw_manifest is None:
        assert "scope_validation" not in lock_input, f"{case}: {lock_input}"

    with SessionLocal() as db, TestClient(app) as client:
        audit = seed(db)
        assert persist_sbom_components(db, audit.id, inventory.components) == len(expected_scopes)
        populate(db, audit, complete_component_evidence, inventory)
        eligible = expected_cov_status == "COMPLETED"
        assert assess_coverage(db, audit)["components"]["sbom"] == expected_cov_status, f"{case}"
        gate = child("-m", "app.cli.ci_gate", "--audit-id", audit.id)
        assert gate.returncode == (0 if eligible else 1), gate.stdout + gate.stderr
        for format_name in ("cyclonedx", "spdx"):
            res = client.get(f"/api/v1/audits/{audit.id}/sbom/{format_name}",
                             headers={"X-Session-ID": audit.session_id})
            assert res.status_code == 200
            doc = res.json()
            validate_official_schema(format_name, doc)
            props = ({p["name"].rsplit(":", 1)[-1]: p["value"] for p in doc["metadata"]["properties"]}
                     if format_name == "cyclonedx" else json.loads(doc["annotations"][0]["comment"]))
            assert props["eligible_for_current_assurance"] == str(eligible).lower()
