"""E03: Build & Dependency-Resolution Diagnostics (pip/npm/lockfile & build output classifier)."""
from __future__ import annotations

import json
import re
import tomllib
from enum import StrEnum
from pathlib import Path
from typing import Any

from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.scanners.engineering.base import BaseEngineeringAdapter

_REQ_LINE_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?P<spec>(?:==|!=|>=|<=|~=|===|>|<)[^\s;#]+)?(?:\s*;.*)?$"
)
_SEMVER_PREFIX_RE = re.compile(r"^[~^>=<\s]*v?(?P<major>\d+)(?:\.(?P<minor>\d+))?(?:\.(?P<patch>\d+))?")


class BuildFailureClass(StrEnum):
    """Canonical E03 build and dependency-resolution diagnostic categories."""

    CLEAN_BUILD = "clean_build"
    DEPENDENCY_CONFLICT = "dependency_conflict"
    MISSING_DEPENDENCY = "missing_dependency"
    LOCKFILE_DRIFT = "lockfile_drift"
    MISSING_LOCKFILE = "missing_lockfile"
    SYNTAX_OR_COMPILE_ERROR = "syntax_or_compile_error"
    NATIVE_BUILD_FAILURE = "native_build_failure"
    REGISTRY_OR_NETWORK_ERROR = "registry_or_network_error"
    MALFORMED_MANIFEST = "malformed_manifest"
    UNPINNED_DEPENDENCY = "unpinned_dependency"


_BUILD_CLASS_RULES: tuple[tuple[BuildFailureClass, tuple[re.Pattern[str], ...]], ...] = (
    (
        BuildFailureClass.LOCKFILE_DRIFT,
        (
            re.compile(r"package\.json and package-lock\.json.*out of sync", re.I),
            re.compile(r"Missing:\s+\S+.*from lock file", re.I),
            re.compile(r"Invalid:\s+lock file's\s+\S+.*does not satisfy", re.I),
            re.compile(r"(?:lockfile|poetry\.lock|uv\.lock|yarn\.lock|pnpm-lock).*(?:out of date|out of sync|mismatch|frozen-lockfile|was last generated)", re.I),
            re.compile(r"ERR_PNPM_OUTDATED_LOCKFILE|YARN_LOCKFILE|lockfile needs to be updated|Run [`'\"]?(?:poetry|uv) lock", re.I),
        ),
    ),
    (
        BuildFailureClass.DEPENDENCY_CONFLICT,
        (
            re.compile(r"ResolutionImpossible", re.I),
            re.compile(r"ERESOLVE\s+(?:unable to resolve dependency tree|could not resolve)", re.I),
            re.compile(r"conflicting dependencies|incompatible dependencies|ContextualVersionConflict|VersionConflict", re.I),
            re.compile(r"peer(?:Optional)?\s+dep(?:endency)?.*conflict|Could not resolve dependency:\s*peer", re.I),
            re.compile(r"because\s+\S+\s+depends on\s+\S+.*and\s+\S+\s+depends on", re.I),
        ),
    ),
    (
        BuildFailureClass.NATIVE_BUILD_FAILURE,
        (
            re.compile(r"gyp ERR!|node-gyp", re.I),
            re.compile(r"pg_config executable not found|Microsoft Visual C\+\+.*required", re.I),
            re.compile(r"Failed building wheel for|Failed to build installable wheels", re.I),
            re.compile(r"command ['\"]?(?:gcc|clang|cl\.exe|cc)['\"]? failed", re.I),
        ),
    ),
    (
        BuildFailureClass.MISSING_DEPENDENCY,
        (
            re.compile(r"No matching distribution found for", re.I),
            re.compile(r"Could not find a version that satisfies the requirement", re.I),
            re.compile(r"ModuleNotFoundError:\s*No module named", re.I),
            re.compile(r"Cannot find module\s+['\"]|ERR_MODULE_NOT_FOUND", re.I),
            re.compile(r"(?:Rollup|Vite)\s+failed to resolve import|Module not found:\s*Error:\s*Can't resolve", re.I),
            re.compile(r"npm ERR!\s*(?:404|code E404).*is not in this registry", re.I),
            re.compile(r"has requirement .* which is not installed|is not installed", re.I),
        ),
    ),
    (
        BuildFailureClass.REGISTRY_OR_NETWORK_ERROR,
        (
            re.compile(r"\b(?:ETIMEDOUT|ECONNREFUSED|ENOTFOUND|EAI_AGAIN|ECONNRESET)\b", re.I),
            re.compile(r"NewConnectionError|ConnectTimeoutError|ReadTimeoutError|Temporary failure in name resolution", re.I),
            re.compile(r"CERTIFICATE_VERIFY_FAILED|SSLError", re.I),
            re.compile(r"npm ERR!\s*code\s*E(?:401|403)|HTTP\s+(?:401|403|502|503)\b.*registry", re.I),
        ),
    ),
    (
        BuildFailureClass.SYNTAX_OR_COMPILE_ERROR,
        (
            re.compile(r"\b(?:SyntaxError|IndentationError)\b"),
            re.compile(r"error TS\d+:", re.I),
            re.compile(r"Build failed with \d+ error|Transform failed with \d+ error", re.I),
            re.compile(r"Module parse failed:|Unexpected token|error during build:", re.I),
        ),
    ),
    (
        BuildFailureClass.CLEAN_BUILD,
        (
            re.compile(r"No broken requirements found", re.I),
            re.compile(r"Successfully (?:built|installed)\b", re.I),
            re.compile(r"\badded \d+ packages?\b|\bup to date\b", re.I),
            re.compile(r"\bbuilt in \d+(?:\.\d+)?\s*(?:ms|s)\b", re.I),
            re.compile(r"\bFound 0 errors\b|\b0 errors?\b", re.I),
        ),
    ),
)


def classify_build_diagnostic(text: str) -> BuildFailureClass:
    """Classify a build or dependency-resolution output snippet into a canonical category."""
    cleaned = redact_evidence_text(text or "")
    for failure_class, patterns in _BUILD_CLASS_RULES:
        for pat in patterns:
            if pat.search(cleaned):
                return failure_class
    lowered = cleaned.lower()
    if any(tok in lowered for tok in ("error", "err!", "failed", "fatal", "exception")):
        return BuildFailureClass.SYNTAX_OR_COMPILE_ERROR
    return BuildFailureClass.CLEAN_BUILD


def _parse_major(spec: str | None) -> int | None:
    if not spec:
        return None
    m = _SEMVER_PREFIX_RE.match(spec.strip())
    return int(m.group("major")) if m else None


def _diagnose_node_manifests(root: Path) -> list[dict[str, Any]]:
    pkg_json_path = root / "package.json"
    if not pkg_json_path.is_file() or pkg_json_path.is_symlink():
        return []

    findings: list[dict[str, Any]] = []
    try:
        pkg_data = json.loads(pkg_json_path.read_text(encoding="utf-8"))
        if not isinstance(pkg_data, dict):
            raise ValueError("package.json root must be a JSON object")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        findings.append(
            {
                "rule_id": "build.malformed_manifest",
                "title": "Malformed package.json manifest",
                "description": f"Failed to parse package.json: {exc}",
                "category": "build_diagnostics",
                "severity": Severity.HIGH,
                "confidence": Confidence.CONFIRMED,
                "file_path": "package.json",
                "start_line": 1,
                "end_line": 1,
                "snippet": str(exc),
                "evidence_state": EvidenceState.FAIL,
                "metadata": {"failure_class": BuildFailureClass.MALFORMED_MANIFEST.value},
            }
        )
        return findings

    deps: dict[str, str] = {}
    for section in ("dependencies", "devDependencies"):
        sec_val = pkg_data.get(section)
        if sec_val is not None:
            if not isinstance(sec_val, dict):
                findings.append(
                    {
                        "rule_id": "build.malformed_manifest",
                        "title": f"Invalid {section} in package.json",
                        "description": f"Expected object for '{section}' in package.json.",
                        "category": "build_diagnostics",
                        "severity": Severity.HIGH,
                        "confidence": Confidence.CONFIRMED,
                        "file_path": "package.json",
                        "start_line": 1,
                        "end_line": 1,
                        "snippet": section,
                        "evidence_state": EvidenceState.FAIL,
                        "metadata": {"failure_class": BuildFailureClass.MALFORMED_MANIFEST.value},
                    }
                )
            else:
                for k, v in sec_val.items():
                    deps[str(k)] = str(v)

    if not deps:
        return findings

    for pkg_name, ver_spec in sorted(deps.items()):
        spec_clean = ver_spec.strip()
        if spec_clean in ("*", "latest", "") or spec_clean.startswith("http://"):
            is_http = spec_clean.startswith("http://")
            findings.append(
                {
                    "rule_id": "build.insecure_dependency_source" if is_http else "build.unpinned_dependency",
                    "title": f"{'Insecure http://' if is_http else 'Unpinned'} npm dependency '{pkg_name}'",
                    "description": f"Dependency '{pkg_name}' uses '{spec_clean}' in package.json.",
                    "category": "build_diagnostics",
                    "severity": Severity.MEDIUM if is_http else Severity.LOW,
                    "confidence": Confidence.HIGH,
                    "file_path": "package.json",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": f'"{pkg_name}": "{spec_clean}"',
                    "evidence_state": EvidenceState.FAIL if is_http else EvidenceState.POTENTIAL_GAP,
                    "metadata": {"failure_class": BuildFailureClass.UNPINNED_DEPENDENCY.value, "package": pkg_name},
                }
            )

    lock_json_path = root / "package-lock.json"
    yarn_lock = root / "yarn.lock"
    pnpm_lock = root / "pnpm-lock.yaml"
    if not (lock_json_path.is_file() or yarn_lock.is_file() or pnpm_lock.is_file()):
        findings.append(
            {
                "rule_id": "build.missing_lockfile",
                "title": "Missing Node.js lockfile for package.json dependencies",
                "description": f"package.json declares {len(deps)} dependencies without package-lock.json, yarn.lock, or pnpm-lock.yaml.",
                "category": "build_diagnostics",
                "severity": Severity.MEDIUM,
                "confidence": Confidence.CONFIRMED,
                "file_path": "package.json",
                "start_line": 1,
                "end_line": 1,
                "snippet": f"dependencies={len(deps)}, lockfile=missing",
                "evidence_state": EvidenceState.POTENTIAL_GAP,
                "metadata": {"failure_class": BuildFailureClass.MISSING_LOCKFILE.value},
            }
        )
        return findings

    if lock_json_path.is_file() and not lock_json_path.is_symlink():
        try:
            lock_data = json.loads(lock_json_path.read_text(encoding="utf-8"))
            if not isinstance(lock_data, dict):
                raise ValueError("package-lock.json root must be a JSON object")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            findings.append(
                {
                    "rule_id": "build.malformed_manifest",
                    "title": "Malformed package-lock.json",
                    "description": f"Failed to parse package-lock.json: {exc}",
                    "category": "build_diagnostics",
                    "severity": Severity.HIGH,
                    "confidence": Confidence.CONFIRMED,
                    "file_path": "package-lock.json",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": str(exc),
                    "evidence_state": EvidenceState.FAIL,
                    "metadata": {"failure_class": BuildFailureClass.MALFORMED_MANIFEST.value},
                }
            )
            return findings

        locked_versions: dict[str, str] = {}
        packages_map = lock_data.get("packages") or {}
        if isinstance(packages_map, dict):
            for key, meta in packages_map.items():
                if isinstance(meta, dict) and key.startswith("node_modules/") and "version" in meta:
                    pkg_key = key[len("node_modules/") :]
                    if "node_modules/" not in pkg_key:
                        locked_versions[pkg_key] = str(meta["version"])
        deps_map = lock_data.get("dependencies") or {}
        if isinstance(deps_map, dict):
            for key, meta in deps_map.items():
                if isinstance(meta, dict) and "version" in meta and key not in locked_versions:
                    locked_versions[str(key)] = str(meta["version"])

        for pkg_name, req_spec in sorted(deps.items()):
            if pkg_name not in locked_versions:
                findings.append(
                    {
                        "rule_id": "build.lockfile_drift",
                        "title": f"Lockfile drift: '{pkg_name}' missing from package-lock.json",
                        "description": f"package.json requires '{pkg_name}@{req_spec}' which is missing in package-lock.json.",
                        "category": "build_diagnostics",
                        "severity": Severity.HIGH,
                        "confidence": Confidence.CONFIRMED,
                        "file_path": "package-lock.json",
                        "start_line": 1,
                        "end_line": 1,
                        "snippet": f"missing {pkg_name}@{req_spec}",
                        "evidence_state": EvidenceState.FAIL,
                        "metadata": {
                            "failure_class": BuildFailureClass.LOCKFILE_DRIFT.value,
                            "package": pkg_name,
                            "requested": req_spec,
                        },
                    }
                )
            else:
                req_major = _parse_major(req_spec)
                lock_major = _parse_major(locked_versions[pkg_name])
                if req_major is not None and lock_major is not None and req_major != lock_major:
                    findings.append(
                        {
                            "rule_id": "build.lockfile_drift",
                            "title": f"Lockfile version mismatch for '{pkg_name}'",
                            "description": (
                                f"package.json requests '{pkg_name}@{req_spec}' (major {req_major}) "
                                f"but package-lock.json pins {locked_versions[pkg_name]} (major {lock_major})."
                            ),
                            "category": "build_diagnostics",
                            "severity": Severity.HIGH,
                            "confidence": Confidence.HIGH,
                            "file_path": "package-lock.json",
                            "start_line": 1,
                            "end_line": 1,
                            "snippet": f"{pkg_name}: requested={req_spec}, locked={locked_versions[pkg_name]}",
                            "evidence_state": EvidenceState.FAIL,
                            "metadata": {
                                "failure_class": BuildFailureClass.LOCKFILE_DRIFT.value,
                                "package": pkg_name,
                                "requested": req_spec,
                                "locked": locked_versions[pkg_name],
                            },
                        }
                    )

    return findings


def _diagnose_python_manifests(root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    req_files = sorted(
        p for p in root.glob("requirements*.txt") if p.is_file() and not p.is_symlink()
    )
    for req_file in req_files:
        rel_name = req_file.name
        seen_specs: dict[str, list[tuple[int, str]]] = {}
        for lineno, raw_line in enumerate(req_file.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "-r", "--requirement", "-c", "--constraint", "-f", "--extra-index-url", "--index-url")):
                if stripped.startswith("--extra-index-url") and "http://" in stripped:
                    findings.append(
                        {
                            "rule_id": "build.insecure_dependency_source",
                            "title": f"Insecure HTTP package index in {rel_name}",
                            "description": "Cleartext http:// package index allows dependency tampering.",
                            "category": "build_diagnostics",
                            "severity": Severity.MEDIUM,
                            "confidence": Confidence.CONFIRMED,
                            "file_path": rel_name,
                            "start_line": lineno,
                            "end_line": lineno,
                            "snippet": stripped,
                            "evidence_state": EvidenceState.FAIL,
                            "metadata": {"failure_class": BuildFailureClass.REGISTRY_OR_NETWORK_ERROR.value},
                        }
                    )
                continue
            if "http://" in stripped and not stripped.startswith("#"):
                findings.append(
                    {
                        "rule_id": "build.insecure_dependency_source",
                        "title": f"Insecure HTTP dependency URL in {rel_name}",
                        "description": "Cleartext http:// dependency URL in requirements file.",
                        "category": "build_diagnostics",
                        "severity": Severity.MEDIUM,
                        "confidence": Confidence.CONFIRMED,
                        "file_path": rel_name,
                        "start_line": lineno,
                        "end_line": lineno,
                        "snippet": stripped,
                        "evidence_state": EvidenceState.FAIL,
                        "metadata": {"failure_class": BuildFailureClass.UNPINNED_DEPENDENCY.value},
                    }
                )
                continue
            m = _REQ_LINE_RE.match(stripped)
            if not m:
                findings.append(
                    {
                        "rule_id": "build.malformed_manifest",
                        "title": f"Malformed requirement entry in {rel_name}:{lineno}",
                        "description": f"Could not parse requirement specification: {stripped}",
                        "category": "build_diagnostics",
                        "severity": Severity.HIGH,
                        "confidence": Confidence.HIGH,
                        "file_path": rel_name,
                        "start_line": lineno,
                        "end_line": lineno,
                        "snippet": stripped,
                        "evidence_state": EvidenceState.FAIL,
                        "metadata": {"failure_class": BuildFailureClass.MALFORMED_MANIFEST.value},
                    }
                )
                continue
            pkg_norm = re.sub(r"[-_.]+", "-", m.group("name").lower())
            spec = (m.group("spec") or "").strip()
            seen_specs.setdefault(pkg_norm, []).append((lineno, spec))
            if not spec or not spec.startswith("=="):
                findings.append(
                    {
                        "rule_id": "build.unpinned_dependency",
                        "title": f"Unpinned Python dependency '{m.group('name')}' in {rel_name}",
                        "description": f"Requirement '{stripped}' is not strictly pinned with '=='.",
                        "category": "build_diagnostics",
                        "severity": Severity.LOW,
                        "confidence": Confidence.HIGH,
                        "file_path": rel_name,
                        "start_line": lineno,
                        "end_line": lineno,
                        "snippet": stripped,
                        "evidence_state": EvidenceState.POTENTIAL_GAP,
                        "metadata": {"failure_class": BuildFailureClass.UNPINNED_DEPENDENCY.value, "package": pkg_norm},
                    }
                )

        for pkg_norm, entries in seen_specs.items():
            distinct = {sp for _, sp in entries if sp}
            if len(entries) > 1 and len(distinct) > 1:
                lines = [ln for ln, _ in entries]
                findings.append(
                    {
                        "rule_id": "build.dependency_conflict",
                        "title": f"Conflicting pins for '{pkg_norm}' in {rel_name}",
                        "description": f"Package '{pkg_norm}' has conflicting constraints: {sorted(distinct)}.",
                        "category": "build_diagnostics",
                        "severity": Severity.HIGH,
                        "confidence": Confidence.CONFIRMED,
                        "file_path": rel_name,
                        "start_line": lines[0],
                        "end_line": lines[-1],
                        "snippet": f"{pkg_norm}: {', '.join(sorted(distinct))}",
                        "evidence_state": EvidenceState.FAIL,
                        "metadata": {"failure_class": BuildFailureClass.DEPENDENCY_CONFLICT.value, "package": pkg_norm},
                    }
                )

    pyproject = root / "pyproject.toml"
    if pyproject.is_file() and not pyproject.is_symlink():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            findings.append(
                {
                    "rule_id": "build.malformed_manifest",
                    "title": "Malformed pyproject.toml",
                    "description": f"Failed to parse pyproject.toml: {exc}",
                    "category": "build_diagnostics",
                    "severity": Severity.HIGH,
                    "confidence": Confidence.CONFIRMED,
                    "file_path": "pyproject.toml",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": str(exc),
                    "evidence_state": EvidenceState.FAIL,
                    "metadata": {"failure_class": BuildFailureClass.MALFORMED_MANIFEST.value},
                }
            )
            return findings

        proj_deps = (data.get("project") or {}).get("dependencies") or []
        poetry_deps = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
        has_py_lock = any(
            (root / name).is_file()
            for name in ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "requirements.lock")
        ) or bool(list(root.glob("requirements*.lock")))
        if (proj_deps or (isinstance(poetry_deps, dict) and len(poetry_deps) > 1)) and not has_py_lock and not req_files:
            findings.append(
                {
                    "rule_id": "build.missing_lockfile",
                    "title": "Missing Python lockfile for pyproject.toml dependencies",
                    "description": "pyproject.toml declares dependencies without a lockfile or requirements file.",
                    "category": "build_diagnostics",
                    "severity": Severity.LOW,
                    "confidence": Confidence.HIGH,
                    "file_path": "pyproject.toml",
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": "pyproject.toml dependencies without lockfile",
                    "evidence_state": EvidenceState.POTENTIAL_GAP,
                    "metadata": {"failure_class": BuildFailureClass.MISSING_LOCKFILE.value},
                }
            )

    return findings


def diagnose_worktree_dependencies(worktree_dir: Path) -> list[dict[str, Any]]:
    """Run safe static manifest and lockfile diagnostics on a repository tree."""
    root = worktree_dir.resolve()
    findings: list[dict[str, Any]] = []
    findings.extend(_diagnose_node_manifests(root))
    findings.extend(_diagnose_python_manifests(root))
    return findings


class BuildDiagnosticsAdapter(BaseEngineeringAdapter):
    """E03 adapter for build and dependency-resolution diagnostics."""

    engine_id = "E03"
    tool_name = "build_diagnostics"
    tools_lock_key = "build-dependency-diagnostics"
    version = "3.0.0"
    declared_inputs = (
        "requirements.txt",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "build_logs",
    )
    capabilities = (
        "build_diagnostics",
        "lockfile_validation",
        "dependency_resolution",
        "build_failure_classification",
    )
    timeout_seconds = 120
    valid_exit_codes = frozenset({0, 1})
    default_tier = EvidenceTier.E2_CONFIG_MANIFEST
    validation_method = "e03_build_dependency_diagnostics"
    requires_external_cli = False
    allows_empty_stdout_on_zero_exit = False

    def supports(self, worktree_dir: Path) -> bool:
        markers = (
            "package.json",
            "package-lock.json",
            "pyproject.toml",
            "poetry.lock",
            "uv.lock",
            "yarn.lock",
            "pnpm-lock.yaml",
        )
        if any((worktree_dir / m).is_file() for m in markers):
            return True
        return bool(list(worktree_dir.glob("requirements*.txt")))

    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        if (worktree_dir / "package.json").is_file():
            return ["npm", "ls", "--json", "--depth=0"]
        return ["python", "-m", "pip", "check"]

    def analyze_worktree(
        self,
        worktree_dir: Path,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Execute safe static manifest/lockfile diagnostics and normalize into CanonicalFindings."""
        if not self.supports(worktree_dir):
            return self.normalize(
                {"diagnostics": []},
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                applicable=False,
            )
        diags = diagnose_worktree_dependencies(worktree_dir)
        return self.normalize(
            {"diagnostics": diags},
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
        )

    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        if isinstance(payload, dict):
            # Format 1: Pre-structured diagnostics dict
            if "diagnostics" in payload:
                diags = payload["diagnostics"]
                if not isinstance(diags, list):
                    raise ValueError("Expected 'diagnostics' to be a list")
                for d in diags:
                    if not isinstance(d, dict) or not d.get("rule_id"):
                        raise ValueError("Each diagnostic item must be an object with 'rule_id'")
                return list(diags)

            # Format 2: `npm ls --json` / `npm ci --json` error object
            if "error" in payload:
                err_obj = payload["error"]
                if not isinstance(err_obj, dict):
                    raise ValueError("Malformed npm JSON error object")
                summary = f"{err_obj.get('code', '')} {err_obj.get('summary', '')} {err_obj.get('detail', '')}".strip()
                fclass = classify_build_diagnostic(summary)
                return [
                    {
                        "rule_id": f"build.{fclass.value}",
                        "title": f"npm diagnostic ({fclass.value}): {err_obj.get('code') or 'ERR'}",
                        "description": summary,
                        "category": "build_diagnostics",
                        "severity": Severity.HIGH,
                        "confidence": Confidence.HIGH,
                        "file_path": "package.json",
                        "start_line": 1,
                        "end_line": 1,
                        "snippet": summary,
                        "evidence_state": EvidenceState.FAIL,
                        "metadata": {"failure_class": fclass.value, "npm_code": err_obj.get("code")},
                    }
                ]

            if "problems" in payload or "dependencies" in payload:
                problems = payload.get("problems") or []
                if not isinstance(problems, list):
                    raise ValueError("Expected 'problems' list in npm ls JSON")
                records: list[dict[str, Any]] = []
                for prob in problems:
                    prob_str = str(prob)
                    fclass = classify_build_diagnostic(prob_str)
                    records.append(
                        {
                            "rule_id": f"build.{fclass.value}",
                            "title": f"npm dependency problem ({fclass.value})",
                            "description": prob_str,
                            "category": "build_diagnostics",
                            "severity": Severity.HIGH,
                            "confidence": Confidence.HIGH,
                            "file_path": "package-lock.json",
                            "start_line": 1,
                            "end_line": 1,
                            "snippet": prob_str,
                            "evidence_state": EvidenceState.FAIL,
                            "metadata": {"failure_class": fclass.value},
                        }
                    )
                return records

            raise ValueError("Unrecognized build_diagnostics JSON object schema")

        if isinstance(payload, str):
            stripped = payload.strip()
            if not stripped:
                raise ValueError("Empty build diagnostic text output")
            if stripped.startswith(("{", "[")):
                raise ValueError("Malformed JSON in build diagnostics")
            fclass = classify_build_diagnostic(stripped)
            if fclass == BuildFailureClass.CLEAN_BUILD and exit_code == 0:
                return []
            if fclass == BuildFailureClass.CLEAN_BUILD and exit_code not in (0, None):
                raise ValueError("Non-zero build exit with no diagnostic markers")
            first_line = stripped.splitlines()[0][:200]
            return [
                {
                    "rule_id": f"build.{fclass.value}",
                    "title": f"Build diagnostic ({fclass.value})",
                    "description": first_line,
                    "category": "build_diagnostics",
                    "severity": Severity.MEDIUM if fclass in (BuildFailureClass.UNPINNED_DEPENDENCY, BuildFailureClass.MISSING_LOCKFILE) else Severity.HIGH,
                    "confidence": Confidence.HIGH,
                    "file_path": "build.log",
                    "start_line": 1,
                    "end_line": max(1, len(stripped.splitlines())),
                    "snippet": stripped[:500],
                    "evidence_state": EvidenceState.FAIL,
                    "metadata": {"failure_class": fclass.value},
                }
            ]

        raise ValueError("Unsupported build_diagnostics payload type")
