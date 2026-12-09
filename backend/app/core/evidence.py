"""Shared classification of recorded evidence without rewriting its original claims."""
from app.core.domain_enums import ScannerName, Confidence

UNKNOWN = frozenset({"", "unknown", "unverified", "unversioned", "none"})
NPM_INPUT_VALIDATION = "npm-input-validation-v2"
NPM_SCOPE_RECONCILIATION = "npm-scope-reconciliation-v2"
INTERNAL_ENGINES = frozenset({
    "custom", "iac_config", "db_static", "api_security", "ai_security",
    "builtin_git_history", "builtin_secret_patterns", "builtin_trufflehog_fallback",
    "trivy", "syft", "grype", "hadolint", "zizmor", "actionlint",
    "checkov", "kubescape", "kube-linter", "gosec", "pip-audit", "sqlfluff",
    "katana", "testssl", "httpx_probe", "nuclei", "dast_zap",
})


def known_version(version):
    return version if isinstance(version, str) and version.strip().lower() not in UNKNOWN else None


def known_engine(engine):
    return engine if isinstance(engine, str) and (engine in ScannerName._value2member_map_ or engine in INTERNAL_ENGINES) else None


def classify_evidence(evidence_status, *, status=None, engine=None, version=None, execution=None, accepted_execution=False):
    historical = evidence_status != "CURRENT_PIPELINE"
    engine = known_engine(engine)
    version = known_version(version)
    supported = bool(
        accepted_execution and not historical and isinstance(execution, dict) and execution.get("validation") == "RECORDED_EXECUTION"
        and execution.get("engine") == engine and engine and not execution.get("fallback")
        and execution.get("external_status") in (None, "COMPLETED")
    )
    return {
        "recorded_status": status,
        "historical": historical,
        "execution_supported": supported,
        "engine": engine,
        "version": version,
        "eligible_for_current_assurance": bool(supported and version and status == "COMPLETED"),
    }


def known_confidence(confidence):
    return confidence if isinstance(confidence, str) and confidence in Confidence._value2member_map_ else None
