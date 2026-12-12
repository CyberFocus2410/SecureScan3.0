"""Static Application & Build System Discovery + 10-Language Support Matrix (WP-04 Tasks 04 & 13).

Pure static inspection only: NEVER executes repository-controlled scripts to determine stack.
Observed facts (manifest files, lockfiles, declared deps, test files) are stored strictly
separately from inferred attributes (probable frameworks, build systems, test runners).
"""
from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_IGNORED_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "target", ".tox", ".mypy_cache",
})

_MANIFEST_LANGUAGE_MAP: dict[str, str] = {
    "pyproject.toml": "Python",
    "requirements.txt": "Python",
    "setup.py": "Python",
    "package.json": "JavaScript",
    "tsconfig.json": "TypeScript",
    "pom.xml": "Java",
    "build.gradle": "Java",
    "build.gradle.kts": "Java",
    "go.mod": "Go",
    "Cargo.toml": "Rust",
    "CMakeLists.txt": "C/C++",
    "composer.json": "PHP",
    "Gemfile": "Ruby",
}

_EXT_LANGUAGE_MAP: dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".go": "Go",
    ".rs": "Rust",
    ".c": "C/C++",
    ".cc": "C/C++",
    ".cpp": "C/C++",
    ".h": "C/C++",
    ".php": "PHP",
    ".rb": "Ruby",
    ".cs": "C#",
}

_LOCKFILES = frozenset({
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "Cargo.lock",
    "go.sum",
    "composer.lock",
    "Gemfile.lock",
})


class ObservedStack(BaseModel):
    model_config = ConfigDict(extra="forbid")

    languages: list[str] = Field(default_factory=list)
    manifest_files: list[str] = Field(default_factory=list)
    lockfiles: list[str] = Field(default_factory=list)
    test_files: list[str] = Field(default_factory=list)
    candidate_entrypoints: list[str] = Field(default_factory=list)
    workspace_packages: list[str] = Field(default_factory=list)
    declared_runtime_versions: dict[str, str] = Field(default_factory=dict)
    declared_scripts: dict[str, str] = Field(default_factory=dict)


class InferredStack(BaseModel):
    model_config = ConfigDict(extra="forbid")

    frameworks: list[str] = Field(default_factory=list)
    build_systems: list[str] = Field(default_factory=list)
    dependency_managers: list[str] = Field(default_factory=list)
    test_frameworks: list[str] = Field(default_factory=list)
    is_monorepo: bool = False


class RepositoryDiscoveryResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observed: ObservedStack
    inferred: InferredStack
    static_only: bool = True
    notice: str = "Static manifest and file discovery only; zero repository scripts executed."


def discover_repository_stack(repo_root: Path) -> RepositoryDiscoveryResult:
    """Statically inspect a repository tree and separate observed vs inferred stack data."""
    root = repo_root.resolve()
    languages: set[str] = set()
    manifests: list[str] = []
    lockfiles: list[str] = []
    test_files: list[str] = []
    entrypoints: list[str] = []
    workspaces: list[str] = []
    runtime_versions: dict[str, str] = {}
    declared_scripts: dict[str, str] = {}

    frameworks: set[str] = set()
    build_systems: set[str] = set()
    dep_managers: set[str] = set()
    test_frameworks: set[str] = set()

    if not root.is_dir():
        return RepositoryDiscoveryResult(observed=ObservedStack(), inferred=InferredStack())

    for path in sorted(root.rglob("*")):
        if any(part in _IGNORED_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        name = path.name
        ext = path.suffix.lower()

        if ext in _EXT_LANGUAGE_MAP:
            languages.add(_EXT_LANGUAGE_MAP[ext])
        if ext in (".csproj", ".sln"):
            languages.add("C#")
            manifests.append(rel)
            build_systems.add("dotnet")
            dep_managers.add("nuget")
        if name in _MANIFEST_LANGUAGE_MAP or name.startswith("requirements") and ext == ".txt":
            manifests.append(rel)
            if name in _MANIFEST_LANGUAGE_MAP:
                languages.add(_MANIFEST_LANGUAGE_MAP[name])
            else:
                languages.add("Python")
        if name in _LOCKFILES:
            lockfiles.append(rel)

        # Test file discovery
        if (
            (ext == ".py" and (name.startswith("test_") or name.endswith("_test.py")))
            or (ext in (".js", ".jsx", ".ts", ".tsx") and (".test." in name or ".spec." in name))
            or (ext == ".go" and name.endswith("_test.go"))
        ):
            test_files.append(rel)

        # Candidate entrypoints
        if name in ("main.py", "app.py", "manage.py", "server.js", "index.js", "server.ts", "index.ts", "main.go", "main.rs"):
            entrypoints.append(rel)

    # Parse pyproject.toml statically
    pyproject = root / "pyproject.toml"
    if pyproject.is_file() and not pyproject.is_symlink():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            proj = data.get("project") or {}
            if isinstance(proj, dict):
                if isinstance(proj.get("requires-python"), str):
                    runtime_versions["python"] = proj["requires-python"]
                deps = " ".join(str(d).lower() for d in (proj.get("dependencies") or []))
                if "fastapi" in deps:
                    frameworks.add("FastAPI")
                if "django" in deps:
                    frameworks.add("Django")
                if "flask" in deps:
                    frameworks.add("Flask")
                if "pytest" in deps or "pytest" in (data.get("tool") or {}):
                    test_frameworks.add("pytest")
            bs = (data.get("build-system") or {}).get("build-backend")
            if isinstance(bs, str):
                build_systems.add(bs.split(":")[0])
            dep_managers.add("pip")
            if "poetry" in (data.get("tool") or {}):
                dep_managers.add("poetry")
        except Exception:
            pass

    if any(m.endswith("requirements.txt") for m in manifests):
        dep_managers.add("pip")
        try:
            req_txt = (root / "requirements.txt").read_text(encoding="utf-8", errors="replace").lower()
            for fw_key, fw_name in [("fastapi", "FastAPI"), ("django", "Django"), ("flask", "Flask")]:
                if fw_key in req_txt:
                    frameworks.add(fw_name)
            if "pytest" in req_txt:
                test_frameworks.add("pytest")
        except Exception:
            pass

    # Parse package.json statically
    pkg_json = root / "package.json"
    if pkg_json.is_file() and not pkg_json.is_symlink():
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
            if isinstance(pkg, dict):
                engines = pkg.get("engines") or {}
                if isinstance(engines, dict) and isinstance(engines.get("node"), str):
                    runtime_versions["node"] = engines["node"]
                scripts = pkg.get("scripts") or {}
                if isinstance(scripts, dict):
                    declared_scripts = {str(k): str(v) for k, v in scripts.items()}
                ws = pkg.get("workspaces")
                if isinstance(ws, list):
                    workspaces.extend(str(w) for w in ws)
                elif isinstance(ws, dict) and isinstance(ws.get("packages"), list):
                    workspaces.extend(str(w) for w in ws["packages"])
                all_deps = {
                    *(pkg.get("dependencies") or {}).keys(),
                    *(pkg.get("devDependencies") or {}).keys(),
                }
                for dep_key, fw_name in [
                    ("react", "React"),
                    ("next", "Next.js"),
                    ("express", "Express"),
                    ("vite", "Vite"),
                    ("vue", "Vue"),
                ]:
                    if dep_key in all_deps:
                        frameworks.add(fw_name)
                for tf_key, tf_name in [("vitest", "Vitest"), ("jest", "Jest"), ("@playwright/test", "Playwright")]:
                    if tf_key in all_deps:
                        test_frameworks.add(tf_name)
                if "vite" in all_deps:
                    build_systems.add("vite")
                if "typescript" in all_deps or (root / "tsconfig.json").is_file():
                    build_systems.add("tsc")
                    languages.add("TypeScript")
                dep_managers.add("npm")
                if "yarn.lock" in lockfiles:
                    dep_managers.add("yarn")
                if "pnpm-lock.yaml" in lockfiles:
                    dep_managers.add("pnpm")
        except Exception:
            pass

    # Infer build systems for other languages from manifests
    if any(m.endswith("pom.xml") for m in manifests):
        build_systems.add("maven")
        dep_managers.add("maven")
    if any(m.endswith(("build.gradle", "build.gradle.kts")) for m in manifests):
        build_systems.add("gradle")
        dep_managers.add("gradle")
    if any(m.endswith("go.mod") for m in manifests):
        build_systems.add("go")
        dep_managers.add("go-modules")
    if any(m.endswith("Cargo.toml") for m in manifests):
        build_systems.add("cargo")
        dep_managers.add("cargo")
    if any(m.endswith("CMakeLists.txt") for m in manifests):
        build_systems.add("cmake")
    if any(m.endswith("composer.json") for m in manifests):
        dep_managers.add("composer")
    if any(m.endswith("Gemfile") for m in manifests):
        dep_managers.add("bundler")

    if any(tf.endswith(".py") for tf in test_files):
        test_frameworks.add("pytest")

    is_monorepo = bool(workspaces) or len([m for m in manifests if m.endswith("package.json")]) > 1

    return RepositoryDiscoveryResult(
        observed=ObservedStack(
            languages=sorted(languages),
            manifest_files=sorted(set(manifests))[:100],
            lockfiles=sorted(set(lockfiles))[:50],
            test_files=sorted(set(test_files))[:100],
            candidate_entrypoints=sorted(set(entrypoints))[:50],
            workspace_packages=sorted(set(workspaces))[:50],
            declared_runtime_versions=runtime_versions,
            declared_scripts=declared_scripts,
        ),
        inferred=InferredStack(
            frameworks=sorted(frameworks),
            build_systems=sorted(build_systems),
            dependency_managers=sorted(dep_managers),
            test_frameworks=sorted(test_frameworks),
            is_monorepo=is_monorepo,
        ),
    )


LANGUAGE_SUPPORT_MATRIX: list[dict[str, Any]] = [
    {
        "language": "Python",
        "discovery": "OPERATIONAL_VERIFIED",
        "code_quality_e02": "OPERATIONAL_VERIFIED",
        "build_e03": "IMPLEMENTED_RESTRICTED",
        "runtime_e04": "IMPLEMENTED_RESTRICTED",
        "functional_e05": "IMPLEMENTED_RESTRICTED",
        "tools": ["ruff (--isolated --no-cache)", "python ast (syntax/complexity/unreachable/duplication)", "build_diagnostics (static)", "runtime_log_analyzer (contract)", "pytest JUnit XML parser (defusedxml)"],
        "runtime_versions": "Python 3.11+ (no mypy typecheck in offline E02)",
        "verification_evidence": "WP-04/WP-04A live offline E02 Docker benchmark + deterministic E03-E05 fixture contracts",
        "restrictions": "Python linting (Ruff) & AST quality verified offline; mypy type checking not executed; E03-E05 require verified microVM runtime (H-015).",
    },
    {
        "language": "JavaScript",
        "discovery": "OPERATIONAL_VERIFIED",
        "code_quality_e02": "OPERATIONAL_VERIFIED",
        "build_e03": "IMPLEMENTED_RESTRICTED",
        "runtime_e04": "IMPLEMENTED_RESTRICTED",
        "functional_e05": "IMPLEMENTED_RESTRICTED",
        "tools": ["node --check (syntax check only; no eslint)", "build_diagnostics (static)", "runtime_log_analyzer (contract)", "JUnit XML parser (defusedxml)"],
        "runtime_versions": "Node.js 20+",
        "verification_evidence": "WP-04/WP-04A live offline E02 Docker benchmark (node --check) + deterministic E03-E05 fixture contracts",
        "restrictions": "JavaScript syntax checking only (ESLint linting not executed in offline E02); E03-E05 require verified microVM runtime and offline npm cache.",
    },
    {
        "language": "TypeScript",
        "discovery": "OPERATIONAL_VERIFIED",
        "code_quality_e02": "OPERATIONAL_VERIFIED",
        "build_e03": "IMPLEMENTED_RESTRICTED",
        "runtime_e04": "IMPLEMENTED_RESTRICTED",
        "functional_e05": "IMPLEMENTED_RESTRICTED",
        "tools": ["tsconfig.json static config inspection (no tsc/eslint)", "build_diagnostics (static)", "JUnit XML parser (defusedxml)"],
        "runtime_versions": "Node.js 20+ / TS config only",
        "verification_evidence": "WP-04/WP-04A static tsconfig.json inspection + deterministic TS build/test fixture contracts",
        "restrictions": "TypeScript configuration inspection only (tsc compiler & ESLint not executed in offline E02); E03-E05 microVM gated.",
    },
    {
        "language": "Java",
        "discovery": "OPERATIONAL_VERIFIED",
        "code_quality_e02": "UNSUPPORTED",
        "build_e03": "UNSUPPORTED",
        "runtime_e04": "UNSUPPORTED",
        "functional_e05": "UNSUPPORTED",
        "tools": ["pom.xml / build.gradle static discovery"],
        "runtime_versions": "JDK 17+ (not provisioned)",
        "verification_evidence": "Static discovery unit test only",
        "restrictions": "Build/runtime/test execution not implemented.",
    },
    {
        "language": "Go",
        "discovery": "OPERATIONAL_VERIFIED",
        "code_quality_e02": "UNSUPPORTED",
        "build_e03": "UNSUPPORTED",
        "runtime_e04": "UNSUPPORTED",
        "functional_e05": "UNSUPPORTED",
        "tools": ["go.mod static discovery"],
        "runtime_versions": "Go 1.22+ (not provisioned in app runtime)",
        "verification_evidence": "Static discovery unit test only",
        "restrictions": "Build/runtime/test execution not implemented.",
    },
    {
        "language": "Rust",
        "discovery": "OPERATIONAL_VERIFIED",
        "code_quality_e02": "UNSUPPORTED",
        "build_e03": "UNSUPPORTED",
        "runtime_e04": "UNSUPPORTED",
        "functional_e05": "UNSUPPORTED",
        "tools": ["Cargo.toml static discovery"],
        "runtime_versions": "Rust toolchain (not provisioned in app runtime)",
        "verification_evidence": "Static discovery unit test only",
        "restrictions": "Build/runtime/test execution not implemented.",
    },
    {
        "language": "C/C++",
        "discovery": "OPERATIONAL_VERIFIED",
        "code_quality_e02": "UNSUPPORTED",
        "build_e03": "UNSUPPORTED",
        "runtime_e04": "UNSUPPORTED",
        "functional_e05": "UNSUPPORTED",
        "tools": ["CMakeLists.txt static discovery"],
        "runtime_versions": "GCC/Clang (not provisioned in app runtime)",
        "verification_evidence": "Static discovery unit test only",
        "restrictions": "Build/runtime/test execution not implemented.",
    },
    {
        "language": "PHP",
        "discovery": "OPERATIONAL_VERIFIED",
        "code_quality_e02": "UNSUPPORTED",
        "build_e03": "UNSUPPORTED",
        "runtime_e04": "UNSUPPORTED",
        "functional_e05": "UNSUPPORTED",
        "tools": ["composer.json static discovery"],
        "runtime_versions": "PHP 8.2+ (not provisioned in app runtime)",
        "verification_evidence": "Static discovery unit test only",
        "restrictions": "Build/runtime/test execution not implemented.",
    },
    {
        "language": "Ruby",
        "discovery": "OPERATIONAL_VERIFIED",
        "code_quality_e02": "UNSUPPORTED",
        "build_e03": "UNSUPPORTED",
        "runtime_e04": "UNSUPPORTED",
        "functional_e05": "UNSUPPORTED",
        "tools": ["Gemfile static discovery"],
        "runtime_versions": "Ruby 3.2+ (not provisioned in app runtime)",
        "verification_evidence": "Static discovery unit test only",
        "restrictions": "Build/runtime/test execution not implemented.",
    },
    {
        "language": "C#",
        "discovery": "OPERATIONAL_VERIFIED",
        "code_quality_e02": "UNSUPPORTED",
        "build_e03": "UNSUPPORTED",
        "runtime_e04": "UNSUPPORTED",
        "functional_e05": "UNSUPPORTED",
        "tools": ["*.csproj / *.sln static discovery"],
        "runtime_versions": ".NET 8+ (not provisioned)",
        "verification_evidence": "Static discovery unit test only",
        "restrictions": "Build/runtime/test execution not implemented.",
    },
]
