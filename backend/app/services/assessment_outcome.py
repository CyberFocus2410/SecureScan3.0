"""Reconcile required components with server policy and persisted execution evidence."""
from collections import defaultdict
from dataclasses import dataclass
import re

from app.models.models import ControlResultModel, SbomComponentModel, ScannerRunModel, ToolRunModel
from app.core.evidence import NPM_INPUT_VALIDATION, NPM_SCOPE_RECONCILIATION, classify_evidence
from app.core.sbom_evidence import COMPONENT_SCOPES, component_inventory_digest, serialize_component

REQUIRED_STATIC_COMPONENTS = (
    "gitleaks", "trufflehog", "semgrep", "osv-scanner", "bandit",
    "custom", "iac_config", "db_static", "api_security", "ai_security",
    "sbom", "security_controls",
)
SCANNERS = frozenset(REQUIRED_STATIC_COMPONENTS[:10])
ASSESSMENT_PLAN = "baseline-static-v3"
APPLICABILITY_POLICY = "language-inventory-v1"
TERMINAL_STATES = frozenset({
    "COMPLETED", "FAILED", "TIMEOUT", "UNAVAILABLE", "SKIPPED",
    "NOT_APPLICABLE", "NOT_VERIFIED", "CANCELLED",
})
LANGUAGE_RULES = {"bandit": {"Python"}, "semgrep": {"Python", "JavaScript", "TypeScript"}}


def applicability_for(component, audit, languages):
    """Only a known, pinned source inventory can exclude a language-specific engine."""
    rule = LANGUAGE_RULES.get(component)
    languages = set(languages)
    if not rule or not re.fullmatch(r"[0-9a-f]{40}", audit.commit_sha or "") or not languages or rule & languages:
        return None
    return {
        "component": component, "policy": APPLICABILITY_POLICY, "decision": "NOT_APPLICABLE",
        "source_revision": audit.commit_sha, "languages": sorted(languages),
        "reason": "SUPPORTED_LANGUAGES_ABSENT", "validation": "VERIFIED",
    }


def dependency_evidence_complete(inputs):
    if not isinstance(inputs, list) or not inputs:
        return False
    allowed = {
        "package.json": ("MANIFEST_VALID", "EMPTY_MANIFEST_VALID"),
        "package-lock.json": ("LOCKFILE_VALID",),
        "requirements.txt": ("EMPTY_MANIFEST_VALID",),
    }
    seen = {}
    for item in inputs:
        if not isinstance(item, dict):
            return False
        path, kind, digest = item.get("path"), item.get("kind"), item.get("sha256")
        if (not isinstance(path, str) or path in seen or kind not in allowed.get(path, ())
                or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)):
            return False
        if path != "requirements.txt" and (
            item.get("input_validation") != NPM_INPUT_VALIDATION
            or item.get("scope_validation") != NPM_SCOPE_RECONCILIATION
        ):
            return False
        seen[path] = kind
    # Require reconciled package.json + package-lock.json, or a standalone empty package.json.
    return ("package-lock.json" in seen and "package.json" in seen) or seen.get("package.json") == "EMPTY_MANIFEST_VALID"


@dataclass(frozen=True)
class AssessmentReconciliation:
    coverage: dict
    accepted_scanners: dict[str, ScannerRunModel]


def assess_coverage(db, audit, *, sbom_components=None):
    return reconcile_assessment(db, audit, sbom_components=sbom_components).coverage


def reconcile_assessment(db, audit, *, sbom_components=None):
    required = list(REQUIRED_STATIC_COMPONENTS)
    scopes = {str(scope).upper() for scope in (audit.scopes or [])}
    if scopes & {"DPDP", "BOTH"}:
        required.append("dpdp_controls")
    if "DAST" in scopes or audit.target_id:
        required.append("dynamic")

    rows = defaultdict(list)
    scanner_by_component = {}
    scanner_runs = {run.id: run for run in db.query(ScannerRunModel).filter_by(audit_id=audit.id)}
    control_ids = defaultdict(set)
    control_refs = db.query(ControlResultModel.domain, ControlResultModel.id).filter_by(audit_id=audit.id)
    for domain, control_id in control_refs.yield_per(500):
        control_ids[domain].add(control_id)
    inventory = (audit.coverage_json or {}).get("source_language_inventory") or {}

    if sbom_components is None:
        sbom_components = [serialize_component(row) for row in db.query(SbomComponentModel).filter_by(audit_id=audit.id)]
    sbom_digest = component_inventory_digest(sbom_components)
    for run in db.query(ToolRunModel).filter_by(audit_id=audit.id):
        metrics = run.coverage_metrics
        if not isinstance(metrics, dict):
            continue
        if metrics.get("assessment_plan") != ASSESSMENT_PLAN:
            continue
        component = metrics.get("component")
        if not isinstance(component, str):
            continue
        state = run.exit_status
        if state == "NOT_APPLICABLE":
            expected = applicability_for(component, audit, inventory.get("languages") or [])
            if not expected or inventory.get("source_revision") != audit.commit_sha or metrics.get("applicability") != expected:
                state = "NOT_VERIFIED"
        elif state == "COMPLETED":
            valid = False
            if component in SCANNERS:
                ref = metrics.get("execution_ref")
                scanner = scanner_runs.get(ref) if isinstance(ref, str) else None
                if scanner and scanner.scanner == component == run.tool and scanner.version == run.version:
                    valid = classify_evidence(
                        "CURRENT_PIPELINE", status=scanner.status, engine=scanner.scanner,
                        version=scanner.version, execution=scanner.provenance, accepted_execution=True,
                    )["eligible_for_current_assurance"]
                    if valid:
                        scanner_by_component[component] = scanner
            elif component == "sbom":
                inputs = metrics.get("inputs")
                valid = (metrics.get("components_count") == len(sbom_components)
                         and metrics.get("scope") == "root-dependency-inventory"
                         and dependency_evidence_complete(inputs)
                         and all(item["scope"] in COMPONENT_SCOPES and type(item["depth"]) is int
                                 and item["depth"] > 0 for item in sbom_components)
                         and all(item.get("component_inventory_sha256") == sbom_digest
                                 for item in inputs))
            elif component in {"security_controls", "dpdp_controls"}:
                domain = "SECURITY" if component == "security_controls" else "DPDP"
                refs = metrics.get("control_refs")
                valid = bool(isinstance(refs, list) and refs and all(isinstance(ref, str) for ref in refs)
                             and len(refs) == len(control_ids[domain]) and set(refs) == control_ids[domain])
            elif component == "dynamic":
                valid = bool(metrics.get("target_url"))
            if not valid:
                state = "NOT_VERIFIED"
        rows[component].append(state)

    components = {}
    for component in required:
        states = rows.get(component, [])
        components[component] = states[0] if len(states) == 1 and states[0] in TERMINAL_STATES else "NOT_VERIFIED"
    coverage = {
        "complete": all(state in {"COMPLETED", "NOT_APPLICABLE"} for state in components.values()),
        "components": components,
    }
    accepted = {
        scanner.id: scanner for component, scanner in scanner_by_component.items()
        if components.get(component) == "COMPLETED" and audit.evidence_status == "CURRENT_PIPELINE"
    }
    return AssessmentReconciliation(coverage, accepted)
