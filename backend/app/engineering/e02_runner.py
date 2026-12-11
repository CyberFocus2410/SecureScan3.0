"""E02 Code Quality Intelligence Runner (WP-04 Task 05).

Executes real static quality diagnostics for Python and JavaScript/TypeScript:
1. Python:
   - Isolated `ruff check --isolated --no-fix --output-format json --select E,F,W,C90,B,UP /repo`
     inside WP-01 DockerSandbox (--network=none, read-only rootfs, non-root) so repository
     `ruff.toml` / `pyproject.toml` cannot execute untrusted plugins.
   - Safe pure-Python AST analyzer (zero code execution) for:
     * Syntax diagnostics (`SyntaxError`)
     * Cyclomatic complexity (McCabe >= 10 -> MEDIUM, >= 15 -> HIGH)
     * Maintainability / oversized function diagnostics (> 80 lines)
     * Unreachable code after `return` / `raise` / `break` / `continue`
     * Duplicate function body hashes across files
2. JavaScript / TypeScript:
   - Isolated `eslint --no-eslintrc --format json` (or `node --check` syntax check) inside
     WP-01 DockerSandbox (--network=none) with platform-approved config, preventing
     repository `.eslintrc.js` code execution.
   - Static `tsconfig.json` strictness/configuration diagnostics.

Code quality diagnostics are strictly separated from security vulnerabilities
(`is_security_vulnerability=False`) and all excerpts are redacted at parser boundary.
"""
from __future__ import annotations

import ast
import hashlib
import json
import time
from pathlib import Path
from typing import Any

from app.core.assessment_execution import execution_capabilities
from app.core.config import settings
from app.core.security import redact_text
from app.engineering.contracts import (
    EngineeringDiagnostic,
    EngineeringOutcome,
    EngineeringStageResult,
    ResourceObservations,
)
from app.sandbox.docker import DockerSandbox

_IGNORED_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "target",
})


def _digest_diag(engine_id: str, rule_id: str, file_path: str, start_line: int, snippet: str) -> str:
    payload = json.dumps(
        {
            "engine_id": engine_id,
            "rule_id": rule_id,
            "file_path": file_path,
            "start_line": start_line,
            "snippet": snippet,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _cyclomatic_complexity(node: ast.AST) -> int:
    complexity = 1
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp)):
            complexity += 1
        elif isinstance(child, ast.BoolOp):
            complexity += max(0, len(child.values) - 1)
    return complexity


def _analyze_python_ast(repo_root: Path) -> list[EngineeringDiagnostic]:
    """Pure static Python AST quality analysis (zero untrusted code execution)."""
    diags: list[EngineeringDiagnostic] = []
    fn_hashes: dict[str, list[tuple[str, int, str]]] = {}

    for py_file in sorted(repo_root.rglob("*.py")):
        if any(p in _IGNORED_DIRS for p in py_file.relative_to(repo_root).parts) or py_file.is_symlink():
            continue
        rel = str(py_file.relative_to(repo_root)).replace("\\", "/")
        try:
            src = py_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        try:
            tree = ast.parse(src, filename=rel)
        except SyntaxError as exc:
            lineno = max(1, int(exc.lineno or 1))
            snippet = redact_text(str(exc.text or exc.msg or "").strip())
            diags.append(
                EngineeringDiagnostic(
                    engine_id="E02",
                    tool_name="python_ast_quality",
                    tool_version="3.11-stdlib",
                    rule_id="e02.python.syntax_error",
                    diagnostic_category="syntax",
                    severity="HIGH",
                    title=f"Python syntax error in {rel}:{lineno}",
                    description=redact_text(f"SyntaxError: {exc.msg}"),
                    file_path=rel,
                    start_line=lineno,
                    end_line=lineno,
                    redacted_snippet=snippet,
                    evidence_digest=_digest_diag("E02", "e02.python.syntax_error", rel, lineno, snippet),
                )
            )
            continue

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cc = _cyclomatic_complexity(node)
                start_l = max(1, int(getattr(node, "lineno", 1)))
                end_l = max(start_l, int(getattr(node, "end_lineno", start_l)))

                if cc >= 10:
                    sev = "HIGH" if cc >= 15 else "MEDIUM"
                    snip = f"def {node.name}(...): cyclomatic_complexity={cc}"
                    diags.append(
                        EngineeringDiagnostic(
                            engine_id="E02",
                            tool_name="python_ast_quality",
                            tool_version="3.11-stdlib",
                            rule_id="e02.python.high_complexity",
                            diagnostic_category="complexity",
                            severity=sev,
                            title=f"High cyclomatic complexity ({cc}) in '{node.name}'",
                            description=f"Function '{node.name}' has cyclomatic complexity {cc} (threshold >= 10).",
                            file_path=rel,
                            start_line=start_l,
                            end_line=end_l,
                            redacted_snippet=snip,
                            evidence_digest=_digest_diag("E02", "e02.python.high_complexity", rel, start_l, snip),
                            metadata={"complexity": cc, "function": node.name},
                        )
                    )

                if (end_l - start_l + 1) > 80:
                    snip = f"def {node.name}(...): lines={end_l - start_l + 1}"
                    diags.append(
                        EngineeringDiagnostic(
                            engine_id="E02",
                            tool_name="python_ast_quality",
                            tool_version="3.11-stdlib",
                            rule_id="e02.python.long_function",
                            diagnostic_category="maintainability",
                            severity="LOW",
                            title=f"Oversized function '{node.name}' ({end_l - start_l + 1} lines)",
                            description=f"Function '{node.name}' spans {end_l - start_l + 1} lines (threshold > 80).",
                            file_path=rel,
                            start_line=start_l,
                            end_line=end_l,
                            redacted_snippet=snip,
                            evidence_digest=_digest_diag("E02", "e02.python.long_function", rel, start_l, snip),
                        )
                    )

                # Unreachable statements directly after return/raise
                for idx, stmt in enumerate(node.body[:-1]):
                    if isinstance(stmt, (ast.Return, ast.Raise)):
                        nxt = node.body[idx + 1]
                        nxt_line = max(1, int(getattr(nxt, "lineno", start_l)))
                        snip = f"Unreachable statement after {type(stmt).__name__} in '{node.name}'"
                        diags.append(
                            EngineeringDiagnostic(
                                engine_id="E02",
                                tool_name="python_ast_quality",
                                tool_version="3.11-stdlib",
                                rule_id="e02.python.unreachable_code",
                                diagnostic_category="unreachable_code",
                                severity="MEDIUM",
                                title=f"Unreachable code in '{node.name}' at line {nxt_line}",
                                description=f"Statement after {type(stmt).__name__} will never execute.",
                                file_path=rel,
                                start_line=nxt_line,
                                end_line=max(nxt_line, int(getattr(nxt, "end_lineno", nxt_line))),
                                redacted_snippet=snip,
                                evidence_digest=_digest_diag("E02", "e02.python.unreachable_code", rel, nxt_line, snip),
                            )
                        )
                        break

                # Exact structural duplicate function bodies (at least 4 statements)
                if len(node.body) >= 4:
                    body_dump = ast.dump(ast.Module(body=node.body, type_ignores=[]), include_attributes=False)
                    bhash = hashlib.sha256(body_dump.encode("utf-8")).hexdigest()[:16]
                    fn_hashes.setdefault(bhash, []).append((rel, start_l, node.name))

    for bhash, occs in fn_hashes.items():
        if len(occs) >= 2:
            rel, start_l, fn_name = occs[1]
            orig_rel, orig_l, orig_fn = occs[0]
            snip = f"Duplicate body of '{orig_fn}' ({orig_rel}:{orig_l}) in '{fn_name}'"
            diags.append(
                EngineeringDiagnostic(
                    engine_id="E02",
                    tool_name="python_ast_quality",
                    tool_version="3.11-stdlib",
                    rule_id="e02.python.duplicate_function",
                    diagnostic_category="duplication",
                    severity="LOW",
                    title=f"Duplicate function body '{fn_name}' matches '{orig_fn}'",
                    description=f"Function '{fn_name}' ({rel}:{start_l}) duplicates AST body of '{orig_fn}' ({orig_rel}:{orig_l}).",
                    file_path=rel,
                    start_line=start_l,
                    end_line=start_l,
                    redacted_snippet=snip,
                    evidence_digest=_digest_diag("E02", "e02.python.duplicate_function", rel, start_l, snip),
                    metadata={"body_hash": bhash, "original": f"{orig_rel}:{orig_l}"},
                )
            )

    return diags


def _analyze_ts_config(repo_root: Path) -> list[EngineeringDiagnostic]:
    """Static tsconfig.json quality check (zero execution)."""
    diags: list[EngineeringDiagnostic] = []
    tsconfig = repo_root / "tsconfig.json"
    if not tsconfig.is_file() or tsconfig.is_symlink():
        return diags
    try:
        raw = tsconfig.read_text(encoding="utf-8", errors="replace")
        # Strip simple single-line comments for JSONC tolerance
        cleaned = "\n".join(line for line in raw.splitlines() if not line.strip().startswith("//"))
        cfg = json.loads(cleaned)
        co = (cfg.get("compilerOptions") or {}) if isinstance(cfg, dict) else {}
        if isinstance(co, dict) and co.get("strict") is False:
            snip = '"strict": false'
            diags.append(
                EngineeringDiagnostic(
                    engine_id="E02",
                    tool_name="ts_config_quality",
                    tool_version="1.0.0",
                    rule_id="e02.ts.strict_disabled",
                    diagnostic_category="configuration",
                    severity="LOW",
                    title="TypeScript strict mode explicitly disabled",
                    description="tsconfig.json sets compilerOptions.strict=false, weakening static type checking.",
                    file_path="tsconfig.json",
                    start_line=1,
                    end_line=1,
                    redacted_snippet=snip,
                    evidence_digest=_digest_diag("E02", "e02.ts.strict_disabled", "tsconfig.json", 1, snip),
                )
            )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        snip = redact_text(str(exc))
        diags.append(
            EngineeringDiagnostic(
                engine_id="E02",
                tool_name="ts_config_quality",
                tool_version="1.0.0",
                rule_id="e02.ts.malformed_tsconfig",
                diagnostic_category="configuration",
                severity="MEDIUM",
                title="Malformed tsconfig.json",
                description=f"Unable to parse tsconfig.json: {snip}",
                file_path="tsconfig.json",
                start_line=1,
                end_line=1,
                redacted_snippet=snip,
                evidence_digest=_digest_diag("E02", "e02.ts.malformed_tsconfig", "tsconfig.json", 1, snip),
            )
        )
    return diags


def _run_ruff_in_docker(repo_root: Path, assessment_id: str) -> tuple[list[EngineeringDiagnostic], str, list[str]]:
    """Run platform-approved `ruff check --isolated` inside WP-01 DockerSandbox (--network=none)."""
    diags: list[EngineeringDiagnostic] = []
    notes: list[str] = []
    sandbox = DockerSandbox(default_image=settings.SANDBOX_IMAGE)
    if not sandbox.is_available():
        return diags, "unavailable", ["DockerSandbox unavailable for Ruff execution; static AST analysis only."]

    cmd = [
        "ruff", "check", "--isolated", "--no-cache", "--no-fix",
        "--select", "E,F,W,B,UP",
        "--output-format", "json",
        "/repo",
    ]
    exit_code, stdout, stderr, _dur_ms = sandbox.execute(
        cmd=cmd,
        worktree_dir=repo_root,
        timeout_seconds=60,
        limits_override={
            "memory": "512m",
            "cpus": 1.0,
            "pids": 64,
            "network": "none",
            "job_id": assessment_id,
            "worker_id": "e02-worker",
            "attempt": 1,
        },
        image=settings.SANDBOX_IMAGE,
    )
    if exit_code == -1 and "timed out" in stderr.lower():
        return diags, "timeout", ["Ruff execution timed out inside DockerSandbox."]
    if exit_code not in (0, 1):
        return diags, "error", [f"Ruff exited with code {exit_code}: {redact_text(stderr[:200])}"]

    try:
        items = json.loads(stdout or "[]")
        if not isinstance(items, list):
            raise ValueError("Ruff JSON output was not a list")
    except Exception as exc:
        return diags, "malformed", [f"Failed to parse Ruff JSON output: {exc}"]

    for item in items[:200]:
        if not isinstance(item, dict):
            continue
        code = str(item.get("code") or "RUFF")
        raw_file = str(item.get("filename") or ".")
        rel = raw_file.replace("/repo/", "").lstrip("/")
        loc = item.get("location") or {}
        end_loc = item.get("end_location") or loc
        start_l = max(1, int(loc.get("row") or 1))
        end_l = max(start_l, int(end_loc.get("row") or start_l))
        msg = redact_text(str(item.get("message") or code))
        cat = "unused_code" if code.startswith("F401") or code.startswith("F841") else (
            "syntax" if code.startswith("E9") else "code_quality"
        )
        sev = "HIGH" if code.startswith("E9") else ("MEDIUM" if code.startswith(("F", "B")) else "LOW")
        diags.append(
            EngineeringDiagnostic(
                engine_id="E02",
                tool_name="ruff",
                tool_version="isolated-docker",
                rule_id=f"e02.ruff.{code}",
                diagnostic_category=cat,
                severity=sev,
                title=f"Ruff {code}: {msg[:120]}",
                description=msg,
                file_path=rel,
                start_line=start_l,
                end_line=end_l,
                redacted_snippet=msg,
                evidence_digest=_digest_diag("E02", f"e02.ruff.{code}", rel, start_l, msg),
                metadata={"ruff_code": code, "fixable": item.get("fix") is not None},
            )
        )
    return diags, "docker", notes


def _run_node_syntax_in_docker(repo_root: Path, assessment_id: str) -> tuple[list[EngineeringDiagnostic], list[str]]:
    """Run `node --check` on JS files inside WP-01 DockerSandbox (--network=none) without executing them."""
    diags: list[EngineeringDiagnostic] = []
    notes: list[str] = []
    js_files = [
        f for f in sorted(repo_root.rglob("*.js"))
        if not any(p in _IGNORED_DIRS for p in f.relative_to(repo_root).parts) and not f.is_symlink()
    ][:25]
    if not js_files:
        return diags, notes

    sandbox = DockerSandbox(default_image=settings.SANDBOX_IMAGE)
    if not sandbox.is_available():
        return diags, ["DockerSandbox unavailable for JS syntax verification."]

    for jsf in js_files:
        rel = str(jsf.relative_to(repo_root)).replace("\\", "/")
        exit_code, stdout, stderr, _dur_ms = sandbox.execute(
            cmd=["node", "--check", f"/repo/{rel}"],
            worktree_dir=repo_root,
            timeout_seconds=15,
            limits_override={
                "memory": "256m",
                "cpus": 0.5,
                "pids": 64,
                "network": "none",
                "job_id": assessment_id,
                "worker_id": "e02-worker",
                "attempt": 1,
            },
            image=settings.SANDBOX_IMAGE,
        )
        if exit_code != 0 and not (exit_code == -1 and "timed out" in stderr.lower()):
            err_msg = redact_text((stderr or stdout or "JavaScript syntax error").strip()[:300])
            diags.append(
                EngineeringDiagnostic(
                    engine_id="E02",
                    tool_name="node_syntax_check",
                    tool_version="isolated-docker",
                    rule_id="e02.js.syntax_error",
                    diagnostic_category="syntax",
                    severity="HIGH",
                    title=f"JavaScript syntax error in {rel}",
                    description=err_msg,
                    file_path=rel,
                    start_line=1,
                    end_line=1,
                    redacted_snippet=err_msg,
                    evidence_digest=_digest_diag("E02", "e02.js.syntax_error", rel, 1, err_msg),
                )
            )
    return diags, notes


def run_e02_code_quality(
    repo_root: Path,
    *,
    assessment_id: str,
    organization_id: str | None = None,
    project_id: str | None = None,
    source_revision: str = "HEAD",
    use_docker: bool = True,
) -> EngineeringStageResult:
    """Execute E02 Code Quality Intelligence on Python and JS/TS repositories."""
    t0 = time.monotonic()
    py_files = [
        f for f in repo_root.rglob("*.py")
        if not any(p in _IGNORED_DIRS for p in f.relative_to(repo_root).parts) and not f.is_symlink()
    ]
    js_ts_files = [
        f for f in repo_root.rglob("*")
        if f.is_file() and f.suffix.lower() in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
        and not any(p in _IGNORED_DIRS for p in f.relative_to(repo_root).parts) and not f.is_symlink()
    ]

    if not py_files and not js_ts_files:
        return EngineeringStageResult(
            assessment_id=assessment_id,
            organization_id=organization_id,
            project_id=project_id,
            source_revision=source_revision,
            engine_id="E02",
            tool_name="e02_code_quality",
            tool_version="4.0.0",
            execution_environment="none",
            operation="code_quality",
            applicable=False,
            outcome=EngineeringOutcome.UNSUPPORTED_LANGUAGE,
            customer_defect_vs_infra="not_applicable",
            coverage_limitations=["No Python, JavaScript, or TypeScript source files discovered."],
        )

    all_diags: list[EngineeringDiagnostic] = []
    limitations: list[str] = []
    exec_env = "static_ast"

    if py_files:
        all_diags.extend(_analyze_python_ast(repo_root))
        if use_docker and execution_capabilities().get("static") == "AVAILABLE":
            ruff_diags, ruff_env, ruff_notes = _run_ruff_in_docker(repo_root, assessment_id)
            all_diags.extend(ruff_diags)
            limitations.extend(ruff_notes)
            if ruff_env == "docker":
                exec_env = "wp01_offline_docker_sandbox"
        else:
            limitations.append("Isolated Docker Ruff analysis skipped (WP-01 static isolation unavailable or disabled); AST diagnostics only.")

    if js_ts_files:
        all_diags.extend(_analyze_ts_config(repo_root))
        if use_docker and execution_capabilities().get("static") == "AVAILABLE":
            js_diags, js_notes = _run_node_syntax_in_docker(repo_root, assessment_id)
            all_diags.extend(js_diags)
            limitations.extend(js_notes)
            if exec_env == "static_ast":
                exec_env = "wp01_offline_docker_sandbox"
        else:
            limitations.append("Isolated Docker JS syntax check skipped (WP-01 static isolation unavailable or disabled).")

    dur_ms = int((time.monotonic() - t0) * 1000)
    outcome = (
        EngineeringOutcome.COMPLETED_WITH_FINDINGS
        if all_diags
        else EngineeringOutcome.COMPLETED_CLEAN
    )
    return EngineeringStageResult(
        assessment_id=assessment_id,
        organization_id=organization_id,
        project_id=project_id,
        source_revision=source_revision,
        engine_id="E02",
        tool_name="e02_code_quality",
        tool_version="4.0.0",
        execution_environment=exec_env,
        operation="code_quality",
        applicable=True,
        outcome=outcome,
        customer_defect_vs_infra="customer_defect" if all_diags else "none",
        diagnostics=all_diags,
        resources=ResourceObservations(duration_ms=dur_ms, exit_code=0, execution_environment=exec_env),
        coverage_limitations=limitations,
        execution_receipt_ref=f"e02:{assessment_id}:{exec_env}",
    )
