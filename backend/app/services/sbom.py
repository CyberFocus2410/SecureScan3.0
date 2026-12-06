"""Software Bill of Materials (SBOM) generator: CycloneDX 1.6 and SPDX 2.3 JSON (Step 4, ADR-002)."""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from semantic_version import NpmSpec, Version
from packaging.requirements import Requirement
from app.core.assessment_execution import require_static_execution
from app.core.evidence import NPM_INPUT_VALIDATION, NPM_SCOPE_RECONCILIATION
from app.core.sbom_evidence import COMPONENT_SCOPES, component_inventory_digest
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from pathlib import Path
from urllib.parse import quote
from sqlalchemy.orm import Session

from app.models.models import SbomComponentModel, AuditModel

MAX_DEPENDENCY_INPUT_BYTES = 16 * 1024 * 1024


@dataclass
class DependencyInventory:
    status: str
    inputs: list[dict[str, str]]
    components: list[dict[str, Any]]


def _component(name, version, ecosystem, *, license="UNKNOWN", scope=None, depth=None, is_direct=True):
    package_name = re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name
    purl = f"pkg:{ecosystem}/{quote(package_name, safe='/')}@{quote(version, safe='')}"
    return {"name": name, "version": version, "ecosystem": ecosystem,
            "purl": purl, "license": license,
            "is_direct": is_direct, "scope": scope, "depth": depth}


def _unique_json_members(pairs):
    members = {}
    for name, value in pairs:
        if name in members:
            raise ValueError("Duplicate JSON object member")
        members[name] = value
    return members


def _reject_json_constant(_value):
    raise ValueError("Nonstandard JSON numeric constant")


def _json_object(content):
    data = json.loads(content, object_pairs_hook=_unique_json_members, parse_constant=_reject_json_constant)
    if not isinstance(data, dict):
        raise ValueError("Expected an object")
    return data


def _valid_npm_name(name):
    return (isinstance(name, str)
            and re.fullmatch(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+", name)
            and all(part not in {".", ".."} for part in name.removeprefix("@").split("/")))


def _dependency_requirements(data):
    requirements = []
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        entries = data.get(key, {})
        if not isinstance(entries, dict):
            raise ValueError("Invalid dependency declaration")
        for name, spec in entries.items():
            if not _valid_npm_name(name) or not isinstance(spec, str) or not spec.strip():
                raise ValueError("Malformed dependency requirement")
            requirements.append((name, spec.strip()))
    return requirements


def _resolve_lock_slot(locked, location, name):
    # Resolve a dependency at its package first and then its ancestors.
    while location:
        candidate = f"{location}/node_modules/{name}"
        if candidate in locked:
            return candidate
        location = location.rsplit("/node_modules/", 1)[0] if "/node_modules/" in location else ""
    candidate = f"node_modules/{name}"
    return candidate if candidate in locked else None


def _verify_npm_requirements(locked, location, declarations):
    for name, requirement in declarations:
        # Tags and non-registry sources require resolution this inventory cannot verify.
        if ":" in requirement or "/" in requirement or requirement.startswith((".", "~.")) or re.fullmatch(r"(?![vVxX]$)[A-Za-z][\w.-]*", requirement) and not re.match(r"v[0-9]", requirement):
            return "UNSUPPORTED_REQUIREMENT"
        try:
            spec = NpmSpec(requirement)
        except ValueError:
            return "MALFORMED_REQUIREMENT"
        slot = _resolve_lock_slot(locked, location, name)
        if slot is None:
            return "LOCKFILE_INCOMPLETE"
        locked_version = locked[slot]
        try:
            exact = Version(requirement.lstrip("= ").removeprefix("v"))
        except ValueError:
            exact = None
        matches = locked_version == exact if exact is not None else spec.match(locked_version)
        if not matches:
            return "LOCKFILE_CONTRADICTORY"
    return "LOCKFILE_VALID"


def _required_names(data):
    required = set(data.get("dependencies", {}))
    optional = set(data.get("optionalDependencies", {}))
    return required - optional


def _required_slots(packages, locked, root_required_names):
    pending = [("", name) for name in root_required_names]
    required = set()
    while pending:
        location, name = pending.pop()
        slot = _resolve_lock_slot(locked, location, name)
        if slot is not None and slot not in required:
            required.add(slot)
            pending.extend((slot, child) for child in _required_names(packages[slot]))
    return required


def _reconcile_root_declarations(manifest, lock_root, *, has_manifest=True):
    """Reconcile package.json root declarations against package-lock.json packages['']."""
    sections = ("dependencies", "devDependencies", "optionalDependencies")
    for doc in ([manifest, lock_root] if has_manifest else [lock_root]):
        if doc.get("peerDependencies") or doc.get("peerDependenciesMeta"):
            return "UNSUPPORTED_REQUIREMENT", None
    if has_manifest:
        lock_all = set()
        for sec in sections:
            lock_all.update(lock_root.get(sec, {}))
        for sec in sections:
            m_sec = manifest.get(sec, {})
            l_sec = lock_root.get(sec, {})
            if m_sec != l_sec:
                missing_from_lock = [name for name in m_sec if name not in lock_all]
                if missing_from_lock:
                    return "LOCKFILE_INCOMPLETE", None
                return "LOCKFILE_CONTRADICTORY", None
        source = manifest
    else:
        source = lock_root
    return "LOCKFILE_VALID", {sec: set(source.get(sec, {})) for sec in sections}


def _reconcile_root_slots(packages, components, root_sections):
    """Verify lock-slot flags agree with reconciled root manifest declarations."""
    root_deps = root_sections["dependencies"]
    root_dev = root_sections["devDependencies"]
    root_opt = root_sections["optionalDependencies"]
    for name in root_deps | root_dev | root_opt:
        slot = f"node_modules/{name}"
        pkg = packages.get(slot)
        if pkg is None:
            return "LOCKFILE_INCOMPLETE"
        is_opt_flag = bool(pkg.get("optional") or pkg.get("devOptional"))
        is_dev_flag = bool(pkg.get("dev"))
        if name in root_opt:
            # npm precedence: optionalDependencies overrides dependencies/devDependencies in the same manifest
            if is_dev_flag and name not in root_dev:
                return "LOCKFILE_CONTRADICTORY"
            components[slot]["scope"] = "optional"
        elif name in root_deps:
            if is_opt_flag or (is_dev_flag and name not in root_dev):
                return "LOCKFILE_CONTRADICTORY"
            components[slot]["scope"] = "prod"
        else:
            if is_opt_flag or not is_dev_flag:
                return "LOCKFILE_CONTRADICTORY"
            components[slot]["scope"] = "dev"
    return "LOCKFILE_VALID"


def _clear_scopes(components):
    for comp in components.values():
        comp["scope"] = None
    return list(components.values())


def _npm_lock_inventory(packages, manifest, manifest_requirements, *, has_manifest=True):
    if not isinstance(packages, dict) or not isinstance(packages.get(""), dict):
        raise ValueError("Missing lock package map")
    locked = {}
    declared_by_location = {"": [*manifest_requirements, *_dependency_requirements(packages[""])]}
    components = {}
    for location, package in packages.items():
        if not location:
            continue
        if not isinstance(package, dict):
            raise ValueError("Malformed package record")
        if package.get("link") or not location.startswith("node_modules/"):
            return "UNSUPPORTED_LOCK_ENTRY", []
        slots = location.removeprefix("node_modules/").split("/node_modules/")
        name = slots[-1]
        explicit_name = package.get("name", name)
        if not all(_valid_npm_name(slot) for slot in slots) or not _valid_npm_name(explicit_name):
            raise ValueError("Malformed locked package identity")
        if explicit_name != name:
            # An npm alias needs different resolution semantics from ordinary registry requirements.
            return "LOCKFILE_CONTRADICTORY", []
        version = package.get("version")
        if not isinstance(version, str):
            raise ValueError("Missing locked version")
        for flag in ("dev", "optional", "devOptional"):
            if flag in package and not isinstance(package[flag], bool):
                raise ValueError("Malformed npm scope flag")
        if package.get("peerDependenciesMeta"):
            return "UNSUPPORTED_REQUIREMENT", []
        locked[location] = Version(version)
        declared_by_location[location] = _dependency_requirements(package)
        scope = ("optional" if package.get("optional") or package.get("devOptional")
                 else "dev" if package.get("dev") else "prod")
        license = package.get("license")
        if license is not None and not isinstance(license, str):
            raise ValueError("Malformed npm license")
        components[location] = _component(name, version, "npm", license=license or "UNKNOWN",
                                          scope=scope, depth=len(slots), is_direct=False)
    for location, requirements in declared_by_location.items():
        kind = _verify_npm_requirements(locked, location, requirements)
        if kind != "LOCKFILE_VALID":
            return kind, _clear_scopes(components)
    for name, _ in declared_by_location[""]:
        if f"node_modules/{name}" in components:
            components[f"node_modules/{name}"]["is_direct"] = True
    root_kind, root_sections = _reconcile_root_declarations(manifest, packages[""], has_manifest=has_manifest)
    if root_kind != "LOCKFILE_VALID":
        return root_kind, _clear_scopes(components)
    if has_manifest and components and not any(root_sections.values()):
        return "LOCKFILE_CONTRADICTORY", _clear_scopes(components)
    slot_kind = _reconcile_root_slots(packages, components, root_sections)
    if slot_kind != "LOCKFILE_VALID":
        return slot_kind, _clear_scopes(components)
    root_required = root_sections["dependencies"] - root_sections["optionalDependencies"]
    for slot in _required_slots(packages, locked, root_required):
        components[slot]["scope"] = "prod"
    return "LOCKFILE_VALID", list(components.values())


def inspect_dependency_inventory(worktree_dir: Path) -> DependencyInventory:
    """Validate root dependency inputs before assigning coverage to their inventory."""
    require_static_execution()
    names = ("package.json", "package-lock.json", "npm-shrinkwrap.json", "requirements.txt",
             "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "pyproject.toml",
             "go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "Gemfile.lock", "composer.lock", "pom.xml")
    inputs = []
    components = []
    manifest = {}
    declared = []
    has_npm_manifest = False
    has_npm_lock = False
    incomplete = False
    failed = False
    for name in names:
        path = worktree_dir / name
        try:
            if path.is_symlink():
                raise ValueError("Unapproved dependency input")
            if not path.exists():
                continue
            if name not in {"package.json", "package-lock.json", "requirements.txt"}:
                inputs.append({"path": name, "kind": "UNSUPPORTED_FORMAT"})
                incomplete = True
                continue
            with path.open("rb") as stream:
                content = stream.read(MAX_DEPENDENCY_INPUT_BYTES + 1)
            if len(content) > MAX_DEPENDENCY_INPUT_BYTES:
                raise ValueError("Dependency input exceeds parser limit")
            evidence = {"path": name, "sha256": sha256(content).hexdigest()}
            if name == "package.json":
                manifest = _json_object(content)
                declared = _dependency_requirements(manifest)
                has_npm_manifest = True
                if manifest.get("workspaces"):
                    evidence["kind"] = "UNSUPPORTED_WORKSPACE"
                    incomplete = True
                elif manifest.get("peerDependencies") or manifest.get("peerDependenciesMeta"):
                    evidence["kind"] = "UNSUPPORTED_REQUIREMENT"
                    incomplete = True
                else:
                    evidence["kind"] = "MANIFEST_VALID" if declared else "EMPTY_MANIFEST_VALID"
            elif name == "package-lock.json":
                lock = _json_object(content)
                packages = lock.get("packages")
                lock_version = lock.get("lockfileVersion")
                if type(lock_version) is not int or lock_version not in (2, 3):
                    evidence["kind"] = "UNSUPPORTED_FORMAT"
                    inputs.append(evidence)
                    incomplete = True
                    continue
                kind, locked_components = _npm_lock_inventory(packages, manifest, declared, has_manifest=has_npm_manifest)
                components.extend(locked_components)
                has_npm_lock = True
                evidence["kind"] = kind
                incomplete |= kind != "LOCKFILE_VALID"
                failed |= kind == "MALFORMED_REQUIREMENT"
            else:
                requirements = [line.strip() for line in content.decode("utf-8").splitlines()
                                if line.strip() and not line.lstrip().startswith("#")]
                for line in requirements:
                    requirement = Requirement(line)
                    pins = list(requirement.specifier)
                    if len(pins) == 1 and pins[0].operator == "==" and "*" not in pins[0].version and not requirement.url:
                        components.append(_component(requirement.name, pins[0].version, "pypi"))
                # requirements.txt does not establish resolved transitive coverage.
                evidence["kind"] = "MANIFEST_VALID" if requirements else "EMPTY_MANIFEST_VALID"
                incomplete |= bool(requirements)
            inputs.append(evidence)
        except (ValueError, TypeError, RecursionError):
            inputs.append({"path": name, "kind": "MALFORMED_INPUT"})
            failed = True
        except OSError:
            inputs.append({"path": name, "kind": "PARSER_FAILURE"})
            failed = True
    if declared and not has_npm_lock:
        inputs.append({"path": "package-lock.json", "kind": "MISSING_LOCKFILE"})
        incomplete = True
    if not inputs:
        inputs.append({"path": ".", "kind": "MISSING_MANIFEST"})
        incomplete = True
    status = "FAILED" if failed else "NOT_VERIFIED" if incomplete else "COMPLETED"
    if status == "FAILED":
        for comp in components:
            comp["scope"] = None
    if status == "COMPLETED":
        digest = component_inventory_digest(components)
        for evidence in inputs:
            evidence["component_inventory_sha256"] = digest
            if evidence["path"] in ("package.json", "package-lock.json"):
                evidence["input_validation"] = NPM_INPUT_VALIDATION
                if has_npm_manifest:
                    evidence["scope_validation"] = NPM_SCOPE_RECONCILIATION
            if evidence["path"] == "package-lock.json":
                evidence["identity_validation"] = "npm-lock-identity-v1"
    return DependencyInventory(status, inputs, components)


def parse_lockfile_components(worktree_dir: Path) -> List[Dict[str, Any]]:
    """Return the supported inventory items without claiming complete coverage."""
    return inspect_dependency_inventory(worktree_dir).components


def generate_cyclonedx_1_6_json(
    project_name: str,
    project_version: str | None,
    components: List[Dict[str, Any]],
    vulnerabilities: Optional[List[Dict[str, Any]]] = None,
    *, provenance: dict | None = None,
) -> Dict[str, Any]:
    """
    Generate standard-compliant CycloneDX 1.6 JSON SBOM.
    Conforms to https://cyclonedx.org/schema/bom-1.6.schema.json
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    serial_number = f"urn:uuid:{uuid.uuid4()}"

    cdx_components = []
    scope_mapping = {"prod": "required", "dev": "optional", "optional": "optional"}

    for index, c in enumerate(components, start=1):
        comp_id = f"component-{index}"
        metadata = _component_metadata(c)
        scope = scope_mapping.get(metadata["scope"])
        cdx_comp = {
            "type": "library",
            "name": c["name"],
            "version": c["version"],
            **({"purl": c["purl"]} if c.get("purl") else {}),
            **({"scope": scope} if scope else {}),
            "properties": [{"name": f"securescan:component:{key}", "value": str(value)}
                           for key, value in metadata.items()],
            "bom-ref": comp_id
        }
        if c.get("license") and c["license"] != "UNKNOWN":
            cdx_comp["licenses"] = [{"license": {"name": c["license"]}}]
        cdx_components.append(cdx_comp)

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "author": "SecureScan AI",
                        "name": "SecureScan",
                        "version": "2.0.0"
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": project_name,
                **({"version": project_version} if project_version else {}),
            }
        },
        "components": cdx_components,
    }

    if provenance:
        bom["metadata"]["properties"] = [
            {"name": f"securescan:evidence:{key}", "value": str(value)}
            for key, value in provenance.items()
        ]
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities

    return bom


def _component_metadata(component):
    scope = component.get("scope")
    metadata = {"scope": scope if scope in COMPONENT_SCOPES else "unknown"}
    for key in ("ecosystem", "depth", "is_direct", "vulnerabilities_count"):
        if component.get(key) is not None:
            metadata[key] = component[key]
    return metadata


def generate_spdx_2_3_json(
    project_name: str,
    project_version: str | None,
    components: List[Dict[str, Any]],
    *, provenance: dict | None = None,
) -> Dict[str, Any]:
    """
    Generate standard-compliant SPDX 2.3 JSON document.
    Conforms to https://spdx.github.io/spdx-spec/v2.3/
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc_namespace = f"https://securescanbox.xyz/spdx/{quote(project_name, safe='')}-{uuid.uuid4()}"

    packages = [
        {
            "SPDXID": "SPDXRef-RootPackage",
            "name": project_name,
            **({"versionInfo": project_version} if project_version else {}),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION"
        }
    ]

    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-RootPackage"
        }
    ]

    for idx, c in enumerate(components, start=1):
        spdx_id = f"SPDXRef-Package-{idx}"
        packages.append({
            "SPDXID": spdx_id,
            "name": c["name"],
            "versionInfo": c["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": c["license"] if c.get("license") not in (None, "", "UNKNOWN") else "NOASSERTION",
            "comment": json.dumps(_component_metadata(c), sort_keys=True),
            **({"externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": c["purl"]
                }
            ]} if c.get("purl") else {}),
        })
        relationships.append({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": spdx_id
        })

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{project_name}-SBOM",
        "documentNamespace": doc_namespace,
        "creationInfo": {
            "created": timestamp,
            "creators": ["Tool: SecureScan-2.0.0"]
        },
        "packages": packages,
        "relationships": relationships,
        **({"annotations": [{
            "annotationDate": timestamp,
            "annotationType": "OTHER",
            "annotator": "Tool: SecureScan-2.0.0",
            "comment": json.dumps(provenance, sort_keys=True),
        }]} if provenance else {}),
    }


def persist_sbom_components(
    db: Session,
    audit_id: str,
    components: List[Dict[str, Any]]
) -> int:
    """Persist parsed SBOM components to the sbom_components table."""
    audit = db.query(AuditModel).filter(AuditModel.id == audit_id).first()
    if not audit:
        return 0

    try:
        records = [
            SbomComponentModel(
                audit_id=audit_id,
                name=item["name"],
                version=item["version"],
                ecosystem=item.get("ecosystem", "generic"),
                purl=item.get("purl"),
                license=item.get("license", "UNKNOWN"),
                is_direct=item.get("is_direct", True),
                scope=item.get("scope"),
                depth=item.get("depth"),
                vulnerabilities_count=item.get("vulnerabilities_count", item.get("cve_count", 0)),
            )
            for item in components
        ]
        db.add_all(records)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return len(records)
