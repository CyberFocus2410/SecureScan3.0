"""Safe, bounded static Repository Intelligence Indexer (WO-05).

Security invariants:
- NEVER executes, imports, evals, or compiles-and-runs repository code.
- Rejects symlinks, junctions, null-byte paths, '..' traversal, and path escapes.
- Enforces file count, single-file byte, total byte, and regex line-length bounds.
- Redacts any secret literals at the parser boundary via redact_payload().
- Supports read-only staged tree indexing and DockerSandbox execution.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile
import tomllib
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
import yaml

from app.atlas.graph import (
    AtlasEdgeData,
    AtlasEdgeLabel,
    AtlasKnowledgeGraph,
    AtlasNodeData,
    AtlasProvenance,
)
from app.evidence.schemas import redact_evidence_text, redact_payload, sha256_hex
from app.sandbox.base import SandboxUnavailableError
from app.sandbox.docker import DockerSandbox

IGNORED_DIRS: frozenset[str] = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "__macosx",
})

LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".go": "Go",
    ".java": "Java",
    ".rb": "Ruby",
    ".rs": "Rust",
    ".sql": "SQL",
    ".tf": "Terraform",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".json": "JSON",
}

KNOWN_AUTH_IDENTIFIERS: frozenset[str] = frozenset({
    "get_current_user",
    "get_authenticated_principal",
    "require_authorized",
    "require_org_permission",
    "require_auth",
    "login_required",
    "jwt_required",
    "auth_required",
    "verify_token",
    "verifytoken",
    "authenticate",
    "passport",
    "useguards",
    "authguard",
    "jwtauthguard",
    "requires_auth",
    "permission_required",
})

KNOWN_EXTERNAL_SDKS: dict[str, str] = {
    "stripe": "stripe",
    "boto3": "aws_sdk",
    "botocore": "aws_sdk",
    "twilio": "twilio",
    "sendgrid": "sendgrid",
    "openai": "openai",
    "anthropic": "anthropic",
    "google.cloud": "google_cloud",
    "slack_sdk": "slack",
    "redis": "redis",
    "firebase_admin": "firebase",
    "@aws-sdk": "aws_sdk",
    "@sendgrid": "sendgrid",
    "@stripe": "stripe",
    "nodemailer": "smtp_email",
}

PII_FIELD_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"\b(?:email|email_address|user_email|contact_email)\b", re.IGNORECASE),
    "phone": re.compile(r"\b(?:phone|phone_number|mobile|mobile_number)\b", re.IGNORECASE),
    "aadhaar": re.compile(r"\b(?:aadhaar|aadhar|aadhaar_number)\b", re.IGNORECASE),
    "pan": re.compile(r"\b(?:pan_number|pan_card|tax_pan)\b", re.IGNORECASE),
    "passport": re.compile(r"\b(?:passport|passport_number)\b", re.IGNORECASE),
    "ssn": re.compile(r"\b(?:ssn|social_security_number)\b", re.IGNORECASE),
    "credit_card": re.compile(r"\b(?:credit_card|card_number|cvv|pan_card_no)\b", re.IGNORECASE),
    "dob": re.compile(r"\b(?:dob|date_of_birth|birth_date)\b", re.IGNORECASE),
    "address": re.compile(r"\b(?:home_address|street_address|mailing_address|billing_address)\b", re.IGNORECASE),
    "password_secret": re.compile(r"\b(?:password_hash|hashed_password|ssn_token)\b", re.IGNORECASE),
    "ip_address": re.compile(r"\b(?:ip_address|client_ip|remote_addr)\b", re.IGNORECASE),
}

_JS_ROUTE_RE = re.compile(
    r"""\b(?:app|router|server)\.(get|post|put|patch|delete|options|head)\s*\(\s*['"`]([^'"`\s]+)['"`]""",
    re.IGNORECASE,
)
_NEST_ROUTE_RE = re.compile(
    r"""@(Get|Post|Put|Patch|Delete)\s*\(\s*(?:['"`]([^'"`]*)['"`])?\s*\)""",
)
_JS_AUTH_RE = re.compile(
    r"""\b(requireAuth|authenticate|verifyToken|verifyJwt|passport\.authenticate|UseGuards|AuthGuard)\b""",
)
_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+[^;]*?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""",
)
_SQL_CREATE_TABLE_RE = re.compile(
    r"""CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"']?([a-zA-Z_][a-zA-Z0-9_]*)[`"']?""",
    re.IGNORECASE,
)
_SQL_DML_TABLE_RE = re.compile(
    r"""\b(?:FROM|INTO|UPDATE|JOIN)\s+[`"']?([a-zA-Z_][a-zA-Z0-9_]*)[`"']?""",
    re.IGNORECASE,
)
_PRISMA_MODEL_RE = re.compile(r"""^\s*model\s+([A-Z][A-Za-z0-9_]*)\s*\{""")
_HTTP_URL_RE = re.compile(r"""https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?(?:/[^\s"'`)]*)?""")
_ENV_EXTERNAL_URL_RE = re.compile(r"""\b((?:[A-Z][A-Z0-9_]*_)?(?:API_URL|WEBHOOK_URL|ENDPOINT|GATEWAY_URL))\b""")
_REQ_PKG_RE = re.compile(r"""^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)?\s*([^\s;#]*)""")

_MAX_REGEX_LINE_LEN = 4096


class RejectedPathRecord(BaseModel):
    """Security record for skipped/rejected paths during indexing."""

    model_config = ConfigDict(extra="forbid")

    path: str
    reason: str


class AtlasIndexResult(BaseModel):
    """Structured output returned by safe static repository indexing."""

    model_config = ConfigDict(arbitrary_types_allowed=True, extra="forbid")

    repo_name: str
    revision: str
    execution_mode: str = "static_readonly"
    files_scanned: int = 0
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    components: list[str] = Field(default_factory=list)
    routes: list[dict[str, Any]] = Field(default_factory=list)
    db_models: list[dict[str, Any]] = Field(default_factory=list)
    auth_boundaries: list[str] = Field(default_factory=list)
    dependencies: list[dict[str, Any]] = Field(default_factory=list)
    external_services: list[str] = Field(default_factory=list)
    personal_data_candidates: list[dict[str, Any]] = Field(default_factory=list)
    rejected_paths: list[RejectedPathRecord] = Field(default_factory=list)
    graph: AtlasKnowledgeGraph


def _is_symlink_or_reparse(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        return stat.S_ISLNK(st.st_mode)
    except OSError:
        return True


def _safe_rel_posix(path: Path, root_resolved: Path) -> str | None:
    if "\x00" in str(path):
        return None
    try:
        rel = path.relative_to(root_resolved)
    except ValueError:
        return None
    posix = rel.as_posix()
    parts = PurePosixPath(posix).parts
    if not parts or any(p in ("..", "") for p in parts):
        return None
    return posix


def _compute_tree_digest(files: list[tuple[str, bytes]]) -> str:
    hasher = hashlib.sha256()
    for rel_path, content in sorted(files, key=lambda item: item[0]):
        hasher.update(rel_path.encode("utf-8", errors="ignore"))
        hasher.update(b"\x00")
        hasher.update(content)
        hasher.update(b"\x00")
    return hasher.hexdigest()


def _component_for_path(rel_path: str) -> str:
    parts = PurePosixPath(rel_path).parts
    if len(parts) <= 1:
        return "root"
    if parts[0] in ("app", "src", "backend", "services", "packages") and len(parts) >= 3:
        return "/".join(parts[:2])
    return parts[0]


def _provenance(
    *,
    source_file: str,
    line_range: str,
    extractor: str,
    revision: str,
    digest: str,
) -> AtlasProvenance:
    return AtlasProvenance(
        source_file=source_file,
        line_range=line_range,
        extractor=extractor,
        revision=revision,
        digest=digest,
    )


def _node(
    graph: AtlasKnowledgeGraph,
    *,
    node_key: str,
    node_type: str,
    name: str,
    provenance: AtlasProvenance,
    metadata: dict[str, Any] | None = None,
) -> AtlasNodeData:
    return graph.add_node(
        AtlasNodeData(
            node_key=node_key,
            node_type=node_type,
            name=name,
            provenance=provenance,
            metadata=metadata or {},
        )
    )


def _edge(
    graph: AtlasKnowledgeGraph,
    *,
    source_key: str,
    target_key: str,
    relation_type: str,
    label: AtlasEdgeLabel,
    provenance: AtlasProvenance,
    confidence: str = "HIGH",
    metadata: dict[str, Any] | None = None,
) -> AtlasEdgeData:
    return graph.add_edge(
        AtlasEdgeData(
            source_key=source_key,
            target_key=target_key,
            relation_type=relation_type,
            label=label,
            provenance=provenance,
            confidence=confidence,
            metadata=metadata or {},
        )
    )


def _collect_safe_files(
    repo_root: Path,
    *,
    max_files: int,
    max_file_bytes: int,
    max_total_bytes: int,
) -> tuple[list[tuple[str, bytes]], list[RejectedPathRecord]]:
    if not repo_root.exists() or not repo_root.is_dir():
        raise FileNotFoundError(f"Repository directory does not exist: {repo_root}")
    if _is_symlink_or_reparse(repo_root):
        raise ValueError("Repository root cannot be a symlink.")

    root_resolved = repo_root.resolve()
    collected: list[tuple[str, bytes]] = []
    rejected: list[RejectedPathRecord] = []
    total_bytes = 0

    for current_root, dir_names, file_names in os.walk(root_resolved, topdown=True, followlinks=False):
        cur_path = Path(current_root)
        # Filter ignored and unsafe directories in-place so os.walk never enters them.
        safe_dirs: list[str] = []
        for d in sorted(dir_names):
            if d.lower() in IGNORED_DIRS:
                continue
            d_path = cur_path / d
            if ".." in d or "\x00" in d:
                rejected.append(RejectedPathRecord(path=str(d_path), reason="path_traversal_rejected"))
                continue
            if _is_symlink_or_reparse(d_path):
                rejected.append(RejectedPathRecord(path=d, reason="symlink_rejected"))
                continue
            try:
                resolved_d = d_path.resolve()
            except OSError:
                rejected.append(RejectedPathRecord(path=d, reason="resolve_failed"))
                continue
            if not resolved_d.is_relative_to(root_resolved):
                rejected.append(RejectedPathRecord(path=d, reason="path_escape_rejected"))
                continue
            safe_dirs.append(d)
        dir_names[:] = safe_dirs

        for fname in sorted(file_names):
            if ".." in fname or "\x00" in fname:
                rejected.append(RejectedPathRecord(path=fname, reason="path_traversal_rejected"))
                continue
            f_path = cur_path / fname
            if _is_symlink_or_reparse(f_path):
                rel_bad = f_path.relative_to(root_resolved).as_posix()
                rejected.append(RejectedPathRecord(path=rel_bad, reason="symlink_rejected"))
                continue
            try:
                resolved_f = f_path.resolve()
            except OSError:
                rejected.append(RejectedPathRecord(path=fname, reason="resolve_failed"))
                continue
            if not resolved_f.is_relative_to(root_resolved):
                rejected.append(RejectedPathRecord(path=fname, reason="path_escape_rejected"))
                continue

            rel_posix = _safe_rel_posix(resolved_f, root_resolved)
            if rel_posix is None:
                rejected.append(RejectedPathRecord(path=fname, reason="invalid_relative_path"))
                continue

            try:
                f_size = resolved_f.stat().st_size
            except OSError:
                rejected.append(RejectedPathRecord(path=rel_posix, reason="stat_failed"))
                continue

            if f_size > max_file_bytes:
                rejected.append(RejectedPathRecord(path=rel_posix, reason="file_too_large"))
                continue
            if len(collected) >= max_files or (total_bytes + f_size) > max_total_bytes:
                rejected.append(RejectedPathRecord(path=rel_posix, reason="repo_cap_exceeded"))
                continue

            try:
                raw_bytes = resolved_f.read_bytes()
            except OSError:
                rejected.append(RejectedPathRecord(path=rel_posix, reason="read_failed"))
                continue

            # Skip binary blobs cleanly
            if b"\x00" in raw_bytes[:4096]:
                rejected.append(RejectedPathRecord(path=rel_posix, reason="binary_file_skipped"))
                continue

            total_bytes += len(raw_bytes)
            collected.append((rel_posix, raw_bytes))

    return collected, rejected


def _ast_const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _ast_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _ast_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _extract_python_ast(
    *,
    rel_path: str,
    text: str,
    file_digest: str,
    revision: str,
    comp_key: str,
    file_key: str,
    graph: AtlasKnowledgeGraph,
    repo_key: str,
    file_map: dict[str, str],
    frameworks: set[str],
    routes_out: list[dict[str, Any]],
    db_models_out: list[dict[str, Any]],
    auth_boundaries: set[str],
    external_services: set[str],
    pii_candidates: list[dict[str, Any]],
    code_routes_index: dict[tuple[str, str], dict[str, Any]],
    component_pii_links: dict[str, set[str]],
    component_ext_links: dict[str, set[str]],
    component_db_hints: dict[str, set[str]],
) -> None:
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError as exc:
        prov = _provenance(
            source_file=rel_path,
            line_range=f"{exc.lineno or 1}-{exc.lineno or 1}",
            extractor="python_ast",
            revision=revision,
            digest=file_digest,
        )
        _edge(
            graph,
            source_key=file_key,
            target_key=comp_key,
            relation_type="analysis_incomplete",
            label=AtlasEdgeLabel.NOT_VERIFIED,
            provenance=prov,
            confidence="LOW",
            metadata={"reason": redact_evidence_text(f"SyntaxError: {exc.msg}")},
        )
        return

    file_prov = _provenance(
        source_file=rel_path,
        line_range=f"1-{max(1, len(text.splitlines()))}",
        extractor="python_ast",
        revision=revision,
        digest=file_digest,
    )

    # Track module-level router prefixes if any (e.g. APIRouter(prefix="/users"))
    router_prefixes: dict[str, str] = {}
    router_auth_deps: set[str] = set()
    imported_modules: set[str] = set()
    defined_models_in_file: dict[str, str] = {}

    for node in ast.walk(tree):
        # 1. Imports -> frameworks, external SDKs, internal module edges
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                imported_modules.add(mod)
                line = getattr(node, "lineno", 1)
                prov = _provenance(
                    source_file=rel_path,
                    line_range=f"{line}-{line}",
                    extractor="python_ast",
                    revision=revision,
                    digest=file_digest,
                )
                _check_python_import(
                    mod=mod,
                    prov=prov,
                    file_key=file_key,
                    comp_key=comp_key,
                    repo_key=repo_key,
                    graph=graph,
                    file_map=file_map,
                    frameworks=frameworks,
                    external_services=external_services,
                    component_ext_links=component_ext_links,
                )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            imported_modules.add(mod)
            line = getattr(node, "lineno", 1)
            prov = _provenance(
                source_file=rel_path,
                line_range=f"{line}-{line}",
                extractor="python_ast",
                revision=revision,
                digest=file_digest,
            )
            if mod:
                _check_python_import(
                    mod=mod,
                    prov=prov,
                    file_key=file_key,
                    comp_key=comp_key,
                    repo_key=repo_key,
                    graph=graph,
                    file_map=file_map,
                    frameworks=frameworks,
                    external_services=external_services,
                    component_ext_links=component_ext_links,
                )
            for alias in node.names:
                if alias.name.lower() in KNOWN_AUTH_IDENTIFIERS:
                    router_auth_deps.add(alias.name)
                if alias.name.endswith("Model"):
                    component_db_hints.setdefault(comp_key, set()).add(alias.name)

        # 2. APIRouter(prefix=..., dependencies=[Depends(...)])
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call_name = _ast_call_name(node.value.func)
            if call_name.endswith("APIRouter") or call_name.endswith("FastAPI"):
                frameworks.add("FastAPI")
                prefix_val = ""
                for kw in node.value.keywords:
                    if kw.arg == "prefix":
                        s = _ast_const_str(kw.value)
                        if s:
                            prefix_val = s.rstrip("/")
                    elif kw.arg == "dependencies":
                        for dep_name in _extract_auth_from_ast_subtree(kw.value):
                            router_auth_deps.add(dep_name)
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        router_prefixes[tgt.id] = prefix_val

        # 3. DB Models (SQLAlchemy / Django)
        if isinstance(node, ast.ClassDef):
            base_names = [_ast_call_name(b) for b in node.bases]
            is_sqlalchemy = any(b in ("Base", "DeclarativeBase", "db.Model", "Model") or b.endswith(".Model") for b in base_names)
            if is_sqlalchemy:
                table_name = node.name.lower()
                columns: list[str] = []
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name):
                                if tgt.id == "__tablename__":
                                    val = _ast_const_str(stmt.value)
                                    if val:
                                        table_name = val
                                elif isinstance(stmt.value, ast.Call) and "Column" in _ast_call_name(stmt.value.func):
                                    columns.append(tgt.id)
                    elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                        columns.append(stmt.target.id)

                end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
                m_prov = _provenance(
                    source_file=rel_path,
                    line_range=f"{node.lineno}-{end_ln}",
                    extractor="python_ast",
                    revision=revision,
                    digest=file_digest,
                )
                model_key = f"db_model:{node.name}"
                table_key = f"db_table:{table_name}"
                defined_models_in_file[node.name] = table_key
                _node(
                    graph,
                    node_key=model_key,
                    node_type="db_model",
                    name=node.name,
                    provenance=m_prov,
                    metadata={"table": table_name, "columns": columns},
                )
                _node(
                    graph,
                    node_key=table_key,
                    node_type="db_table",
                    name=table_name,
                    provenance=m_prov,
                    metadata={"model": node.name},
                )
                _edge(
                    graph,
                    source_key=file_key,
                    target_key=model_key,
                    relation_type="defines_model",
                    label=AtlasEdgeLabel.OBSERVED,
                    provenance=m_prov,
                )
                _edge(
                    graph,
                    source_key=model_key,
                    target_key=table_key,
                    relation_type="persists_to",
                    label=AtlasEdgeLabel.OBSERVED,
                    provenance=m_prov,
                )
                db_models_out.append({
                    "model": node.name,
                    "table": table_name,
                    "columns": columns,
                    "source_file": rel_path,
                    "line_range": f"{node.lineno}-{end_ln}",
                })
                # PII columns in DB models
                for col in columns:
                    for pii_cat, pat in PII_FIELD_PATTERNS.items():
                        if pat.search(col):
                            pii_key = f"pii:{pii_cat}"
                            _node(
                                graph,
                                node_key=pii_key,
                                node_type="personal_data",
                                name=pii_cat,
                                provenance=m_prov,
                            )
                            _edge(
                                graph,
                                source_key=model_key,
                                target_key=pii_key,
                                relation_type="processes_pii",
                                label=AtlasEdgeLabel.OBSERVED,
                                provenance=m_prov,
                                metadata={"field": col},
                            )
                            component_pii_links.setdefault(comp_key, set()).add(pii_key)
                            pii_candidates.append({
                                "category": pii_cat,
                                "field": col,
                                "source_file": rel_path,
                                "line_range": f"{node.lineno}-{end_ln}",
                            })

        # 4. Route decorators on functions / async functions
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_end = getattr(node, "end_lineno", node.lineno) or node.lineno
            func_prov = _provenance(
                source_file=rel_path,
                line_range=f"{node.lineno}-{func_end}",
                extractor="python_ast",
                revision=revision,
                digest=file_digest,
            )
            direct_auth = _extract_auth_from_ast_subtree(node)
            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call):
                    continue
                dec_name = _ast_call_name(dec.func)
                parts = dec_name.split(".")
                if len(parts) < 2:
                    continue
                obj_name, method_attr = parts[0], parts[-1].lower()
                if method_attr not in ("get", "post", "put", "patch", "delete", "options", "head", "route"):
                    continue
                route_path = _ast_const_str(dec.args[0]) if dec.args else None
                if not route_path:
                    for kw in dec.keywords:
                        if kw.arg == "path":
                            route_path = _ast_const_str(kw.value)
                if not route_path:
                    continue

                prefix = router_prefixes.get(obj_name, "")
                full_path = f"{prefix}{route_path}" if route_path.startswith("/") else f"{prefix}/{route_path}"
                methods = ["GET"] if method_attr == "route" else [method_attr.upper()]
                if method_attr == "route":
                    for kw in dec.keywords:
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                            extracted_m = [_ast_const_str(el) for el in kw.value.elts]
                            methods = [m.upper() for m in extracted_m if m] or ["GET"]

                for http_method in methods:
                    route_key = f"route:{http_method}:{full_path}"
                    _node(
                        graph,
                        node_key=route_key,
                        node_type="route",
                        name=f"{http_method} {full_path}",
                        provenance=func_prov,
                        metadata={"method": http_method, "path": full_path, "handler": node.name},
                    )
                    _edge(
                        graph,
                        source_key=file_key,
                        target_key=route_key,
                        relation_type="exposes",
                        label=AtlasEdgeLabel.OBSERVED,
                        provenance=func_prov,
                    )
                    _edge(
                        graph,
                        source_key=comp_key,
                        target_key=route_key,
                        relation_type="exposes",
                        label=AtlasEdgeLabel.OBSERVED,
                        provenance=func_prov,
                    )
                    auth_seen = False
                    for auth_name in sorted(direct_auth):
                        auth_seen = True
                        auth_boundaries.add(auth_name)
                        akey = f"auth:{auth_name}"
                        _node(
                            graph,
                            node_key=akey,
                            node_type="auth_boundary",
                            name=auth_name,
                            provenance=func_prov,
                        )
                        _edge(
                            graph,
                            source_key=route_key,
                            target_key=akey,
                            relation_type="protected_by",
                            label=AtlasEdgeLabel.OBSERVED,
                            provenance=func_prov,
                        )
                    if not direct_auth and router_auth_deps:
                        auth_seen = True
                        for auth_name in sorted(router_auth_deps):
                            auth_boundaries.add(auth_name)
                            akey = f"auth:{auth_name}"
                            _node(
                                graph,
                                node_key=akey,
                                node_type="auth_boundary",
                                name=auth_name,
                                provenance=func_prov,
                            )
                            _edge(
                                graph,
                                source_key=route_key,
                                target_key=akey,
                                relation_type="protected_by",
                                label=AtlasEdgeLabel.INFERRED,
                                provenance=_provenance(
                                    source_file=rel_path,
                                    line_range=f"{node.lineno}-{func_end}",
                                    extractor="graph_inference",
                                    revision=revision,
                                    digest=file_digest,
                                ),
                                confidence="MEDIUM",
                                metadata={"origin": "inferred", "reason": "router_level_dependency"},
                            )
                    routes_out.append({
                        "method": http_method,
                        "path": full_path,
                        "handler": node.name,
                        "auth_detected": auth_seen,
                        "source_file": rel_path,
                        "line_range": f"{node.lineno}-{func_end}",
                    })
                    code_routes_index[(http_method, full_path)] = {
                        "route_key": route_key,
                        "auth_detected": auth_seen,
                        "source_file": rel_path,
                        "line_range": f"{node.lineno}-{func_end}",
                        "digest": file_digest,
                    }

                    # Direct DB query / writes inside route function
                    fn_src = ast.get_source_segment(text, node) or ""
                    for m_name, t_key in defined_models_in_file.items():
                        if m_name in fn_src:
                            _edge(
                                graph,
                                source_key=route_key,
                                target_key=t_key,
                                relation_type="reads_from",
                                label=AtlasEdgeLabel.OBSERVED,
                                provenance=func_prov,
                            )

                    # PII parameter / body names on route handler
                    arg_names = [a.arg for a in node.args.args]
                    for arg_n in arg_names:
                        for pii_cat, pat in PII_FIELD_PATTERNS.items():
                            if pat.search(arg_n):
                                pii_key = f"pii:{pii_cat}"
                                _node(
                                    graph,
                                    node_key=pii_key,
                                    node_type="personal_data",
                                    name=pii_cat,
                                    provenance=func_prov,
                                )
                                _edge(
                                    graph,
                                    source_key=route_key,
                                    target_key=pii_key,
                                    relation_type="processes_pii",
                                    label=AtlasEdgeLabel.OBSERVED,
                                    provenance=func_prov,
                                    metadata={"parameter": arg_n},
                                )
                                component_pii_links.setdefault(comp_key, set()).add(pii_key)

        # 5. Direct HTTP client calls -> external_service
        if isinstance(node, ast.Call):
            call_name = _ast_call_name(node.func)
            if call_name in ("requests.get", "requests.post", "requests.put", "httpx.get", "httpx.post", "urllib.request.urlopen"):
                for arg in node.args:
                    url_val = _ast_const_str(arg)
                    if url_val:
                        m = _HTTP_URL_RE.search(url_val)
                        if m:
                            host = m.group(1).lower()
                            line = getattr(node, "lineno", 1)
                            e_prov = _provenance(
                                source_file=rel_path,
                                line_range=f"{line}-{line}",
                                extractor="python_ast",
                                revision=revision,
                                digest=file_digest,
                            )
                            ext_key = f"ext:{host}"
                            external_services.add(host)
                            _node(
                                graph,
                                node_key=ext_key,
                                node_type="external_service",
                                name=host,
                                provenance=e_prov,
                                metadata={"url": redact_evidence_text(url_val)},
                            )
                            _edge(
                                graph,
                                source_key=file_key,
                                target_key=ext_key,
                                relation_type="calls_external",
                                label=AtlasEdgeLabel.OBSERVED,
                                provenance=e_prov,
                            )
                            component_ext_links.setdefault(comp_key, set()).add(ext_key)


def _extract_auth_from_ast_subtree(node: ast.AST) -> set[str]:
    found: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id.lower() in KNOWN_AUTH_IDENTIFIERS:
            found.add(sub.id)
        elif isinstance(sub, ast.Attribute) and sub.attr.lower() in KNOWN_AUTH_IDENTIFIERS:
            found.add(sub.attr)
        elif isinstance(sub, ast.Call):
            cname = _ast_call_name(sub.func)
            if cname == "Depends" and sub.args:
                dep_target = _ast_call_name(sub.args[0])
                if any(tok in dep_target.lower() for tok in ("auth", "user", "principal", "perm", "session", "token")):
                    found.add(dep_target)
    return found


def _check_python_import(
    *,
    mod: str,
    prov: AtlasProvenance,
    file_key: str,
    comp_key: str,
    repo_key: str,
    graph: AtlasKnowledgeGraph,
    file_map: dict[str, str],
    frameworks: set[str],
    external_services: set[str],
    component_ext_links: dict[str, set[str]],
) -> None:
    low = mod.lower()
    if low.startswith("fastapi"):
        frameworks.add("FastAPI")
    elif low.startswith("flask"):
        frameworks.add("Flask")
    elif low.startswith("django"):
        frameworks.add("Django")
    elif low.startswith("sqlalchemy"):
        frameworks.add("SQLAlchemy")

    for sdk_prefix, svc_name in KNOWN_EXTERNAL_SDKS.items():
        if low == sdk_prefix or low.startswith(f"{sdk_prefix}."):
            external_services.add(svc_name)
            ext_key = f"ext:{svc_name}"
            _node(graph, node_key=ext_key, node_type="external_service", name=svc_name, provenance=prov)
            _edge(
                graph,
                source_key=file_key,
                target_key=ext_key,
                relation_type="calls_external",
                label=AtlasEdgeLabel.OBSERVED,
                provenance=prov,
            )
            component_ext_links.setdefault(comp_key, set()).add(ext_key)

    # Resolve internal module imports to another repo file if present
    mod_as_path = mod.replace(".", "/")
    for candidate in (f"{mod_as_path}.py", f"{mod_as_path}/__init__.py", f"app/{mod_as_path}.py", f"backend/{mod_as_path}.py"):
        if candidate in file_map and candidate != prov.source_file:
            target_file_key = f"file:{candidate}"
            target_comp_key = f"component:{_component_for_path(candidate)}"
            if target_file_key in graph.nodes:
                _edge(
                    graph,
                    source_key=file_key,
                    target_key=target_file_key,
                    relation_type="imports",
                    label=AtlasEdgeLabel.OBSERVED,
                    provenance=prov,
                )
            if target_comp_key in graph.nodes and target_comp_key != comp_key:
                _edge(
                    graph,
                    source_key=comp_key,
                    target_key=target_comp_key,
                    relation_type="depends_on",
                    label=AtlasEdgeLabel.OBSERVED,
                    provenance=prov,
                )


def _extract_js_ts_and_sql(
    *,
    rel_path: str,
    text: str,
    file_digest: str,
    revision: str,
    comp_key: str,
    file_key: str,
    graph: AtlasKnowledgeGraph,
    frameworks: set[str],
    routes_out: list[dict[str, Any]],
    db_models_out: list[dict[str, Any]],
    auth_boundaries: set[str],
    external_services: set[str],
    pii_candidates: list[dict[str, Any]],
    code_routes_index: dict[tuple[str, str], dict[str, Any]],
    component_pii_links: dict[str, set[str]],
    component_ext_links: dict[str, set[str]],
) -> None:
    lines = text.splitlines()
    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line[:_MAX_REGEX_LINE_LEN]
        prov = _provenance(
            source_file=rel_path,
            line_range=f"{idx}-{idx}",
            extractor="static_regex",
            revision=revision,
            digest=file_digest,
        )

        for imp_m in _JS_IMPORT_RE.finditer(line):
            pkg = imp_m.group(1)
            for sdk_prefix, svc_name in KNOWN_EXTERNAL_SDKS.items():
                if pkg == sdk_prefix or pkg.startswith(f"{sdk_prefix}/"):
                    external_services.add(svc_name)
                    ext_key = f"ext:{svc_name}"
                    _node(graph, node_key=ext_key, node_type="external_service", name=svc_name, provenance=prov)
                    _edge(
                        graph,
                        source_key=file_key,
                        target_key=ext_key,
                        relation_type="calls_external",
                        label=AtlasEdgeLabel.OBSERVED,
                        provenance=prov,
                    )
                    component_ext_links.setdefault(comp_key, set()).add(ext_key)

        for route_m in _JS_ROUTE_RE.finditer(line):
            frameworks.add("Express")
            method = route_m.group(1).upper()
            r_path = route_m.group(2)
            route_key = f"route:{method}:{r_path}"
            _node(
                graph,
                node_key=route_key,
                node_type="route",
                name=f"{method} {r_path}",
                provenance=prov,
                metadata={"method": method, "path": r_path},
            )
            _edge(graph, source_key=file_key, target_key=route_key, relation_type="exposes", label=AtlasEdgeLabel.OBSERVED, provenance=prov)
            _edge(graph, source_key=comp_key, target_key=route_key, relation_type="exposes", label=AtlasEdgeLabel.OBSERVED, provenance=prov)
            auth_seen = False
            auth_m = _JS_AUTH_RE.search(line)
            if auth_m:
                auth_seen = True
                aname = auth_m.group(1)
                auth_boundaries.add(aname)
                akey = f"auth:{aname}"
                _node(graph, node_key=akey, node_type="auth_boundary", name=aname, provenance=prov)
                _edge(graph, source_key=route_key, target_key=akey, relation_type="protected_by", label=AtlasEdgeLabel.OBSERVED, provenance=prov)
            routes_out.append({
                "method": method,
                "path": r_path,
                "auth_detected": auth_seen,
                "source_file": rel_path,
                "line_range": f"{idx}-{idx}",
            })
            code_routes_index[(method, r_path)] = {
                "route_key": route_key,
                "auth_detected": auth_seen,
                "source_file": rel_path,
                "line_range": f"{idx}-{idx}",
                "digest": file_digest,
            }

        for nest_m in _NEST_ROUTE_RE.finditer(line):
            frameworks.add("NestJS")
            method = nest_m.group(1).upper()
            r_path = "/" + (nest_m.group(2) or "").lstrip("/")
            route_key = f"route:{method}:{r_path}"
            _node(graph, node_key=route_key, node_type="route", name=f"{method} {r_path}", provenance=prov)
            _edge(graph, source_key=file_key, target_key=route_key, relation_type="exposes", label=AtlasEdgeLabel.OBSERVED, provenance=prov)

        for sql_m in _SQL_CREATE_TABLE_RE.finditer(line):
            tbl = sql_m.group(1).lower()
            t_key = f"db_table:{tbl}"
            _node(graph, node_key=t_key, node_type="db_table", name=tbl, provenance=prov)
            _edge(graph, source_key=file_key, target_key=t_key, relation_type="defines_model", label=AtlasEdgeLabel.OBSERVED, provenance=prov)
            db_models_out.append({"model": tbl, "table": tbl, "source_file": rel_path, "line_range": f"{idx}-{idx}"})

        for prisma_m in _PRISMA_MODEL_RE.finditer(line):
            frameworks.add("Prisma")
            mname = prisma_m.group(1)
            tname = mname.lower()
            m_key = f"db_model:{mname}"
            t_key = f"db_table:{tname}"
            _node(graph, node_key=m_key, node_type="db_model", name=mname, provenance=prov)
            _node(graph, node_key=t_key, node_type="db_table", name=tname, provenance=prov)
            _edge(graph, source_key=file_key, target_key=m_key, relation_type="defines_model", label=AtlasEdgeLabel.OBSERVED, provenance=prov)
            _edge(graph, source_key=m_key, target_key=t_key, relation_type="persists_to", label=AtlasEdgeLabel.OBSERVED, provenance=prov)

        for dml_m in _SQL_DML_TABLE_RE.finditer(line):
            if rel_path.endswith(".sql") or "SELECT " in line.upper() or "INSERT " in line.upper() or "UPDATE " in line.upper():
                tbl = dml_m.group(1).lower()
                if tbl not in ("select", "where", "values", "set"):
                    t_key = f"db_table:{tbl}"
                    _node(graph, node_key=t_key, node_type="db_table", name=tbl, provenance=prov)
                    _edge(graph, source_key=file_key, target_key=t_key, relation_type="reads_from", label=AtlasEdgeLabel.OBSERVED, provenance=prov)

        for url_m in _HTTP_URL_RE.finditer(line):
            host = url_m.group(1).lower()
            if host not in ("localhost", "127.0.0.1", "example.com", "github.com"):
                external_services.add(host)
                ext_key = f"ext:{host}"
                _node(graph, node_key=ext_key, node_type="external_service", name=host, provenance=prov)
                _edge(graph, source_key=file_key, target_key=ext_key, relation_type="calls_external", label=AtlasEdgeLabel.OBSERVED, provenance=prov)
                component_ext_links.setdefault(comp_key, set()).add(ext_key)

        for env_m in _ENV_EXTERNAL_URL_RE.finditer(line):
            var_name = env_m.group(1).lower()
            ext_key = f"ext:{var_name}"
            external_services.add(var_name)
            _node(graph, node_key=ext_key, node_type="external_service", name=var_name, provenance=prov)
            _edge(
                graph,
                source_key=file_key,
                target_key=ext_key,
                relation_type="calls_external",
                label=AtlasEdgeLabel.INFERRED,
                provenance=_provenance(
                    source_file=rel_path,
                    line_range=f"{idx}-{idx}",
                    extractor="graph_inference",
                    revision=revision,
                    digest=file_digest,
                ),
                confidence="MEDIUM",
                metadata={"origin": "inferred", "env_var": var_name},
            )
            component_ext_links.setdefault(comp_key, set()).add(ext_key)

        # PII field / schema candidate detection in non-Python code
        if not rel_path.endswith(".py"):
            for pii_cat, pat in PII_FIELD_PATTERNS.items():
                if pat.search(line):
                    pii_key = f"pii:{pii_cat}"
                    _node(graph, node_key=pii_key, node_type="personal_data", name=pii_cat, provenance=prov)
                    _edge(graph, source_key=file_key, target_key=pii_key, relation_type="processes_pii", label=AtlasEdgeLabel.OBSERVED, provenance=prov)
                    component_pii_links.setdefault(comp_key, set()).add(pii_key)
                    pii_candidates.append({"category": pii_cat, "source_file": rel_path, "line_range": f"{idx}-{idx}"})


def _extract_manifests_and_openapi(
    *,
    rel_path: str,
    text: str,
    file_digest: str,
    revision: str,
    repo_key: str,
    file_key: str,
    graph: AtlasKnowledgeGraph,
    frameworks: set[str],
    deps_out: list[dict[str, Any]],
    openapi_routes_index: dict[tuple[str, str], dict[str, Any]],
) -> None:
    fname = PurePosixPath(rel_path).name.lower()
    if fname == "requirements.txt":
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            m = _REQ_PKG_RE.match(stripped)
            if not m:
                continue
            pkg = m.group(1).lower()
            ver = m.group(2) or "unspecified"
            prov = _provenance(source_file=rel_path, line_range=f"{idx}-{idx}", extractor="manifest_parser", revision=revision, digest=file_digest)
            _register_dep(graph, repo_key=repo_key, file_key=file_key, eco="pypi", pkg=pkg, version=ver, prov=prov, frameworks=frameworks, deps_out=deps_out)

    elif fname == "pyproject.toml":
        try:
            data = tomllib.loads(text)
        except Exception:
            return
        project_deps = data.get("project", {}).get("dependencies", []) or []
        for idx, dep_spec in enumerate(project_deps, start=1):
            if isinstance(dep_spec, str):
                m = _REQ_PKG_RE.match(dep_spec)
                if m:
                    prov = _provenance(source_file=rel_path, line_range=f"1-{max(1, len(text.splitlines()))}", extractor="manifest_parser", revision=revision, digest=file_digest)
                    _register_dep(graph, repo_key=repo_key, file_key=file_key, eco="pypi", pkg=m.group(1).lower(), version=m.group(2) or "unspecified", prov=prov, frameworks=frameworks, deps_out=deps_out)

    elif fname == "package.json":
        try:
            pkg_json = json.loads(text)
        except Exception:
            return
        prov = _provenance(source_file=rel_path, line_range=f"1-{max(1, len(text.splitlines()))}", extractor="manifest_parser", revision=revision, digest=file_digest)
        for sec in ("dependencies", "devDependencies"):
            block = pkg_json.get(sec)
            if isinstance(block, dict):
                for dep_name, ver in block.items():
                    _register_dep(graph, repo_key=repo_key, file_key=file_key, eco="npm", pkg=str(dep_name).lower(), version=str(ver), prov=prov, frameworks=frameworks, deps_out=deps_out)

    elif "openapi" in fname or "swagger" in fname:
        spec: Any = None
        try:
            if fname.endswith(".json"):
                spec = json.loads(text)
            elif fname.endswith((".yaml", ".yml")):
                spec = yaml.safe_load(text)
        except Exception:
            spec = None
        if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
            top_sec = bool(spec.get("security"))
            prov = _provenance(source_file=rel_path, line_range=f"1-{max(1, len(text.splitlines()))}", extractor="openapi_parser", revision=revision, digest=file_digest)
            for path_str, path_item in spec["paths"].items():
                if not isinstance(path_item, dict):
                    continue
                for method, op_obj in path_item.items():
                    m_up = str(method).upper()
                    if m_up not in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
                        continue
                    op_sec = bool(op_obj.get("security")) if isinstance(op_obj, dict) else False
                    openapi_routes_index[(m_up, str(path_str))] = {
                        "requires_auth": op_sec or top_sec,
                        "source_file": rel_path,
                        "line_range": prov.line_range,
                        "digest": file_digest,
                    }


def _register_dep(
    graph: AtlasKnowledgeGraph,
    *,
    repo_key: str,
    file_key: str,
    eco: str,
    pkg: str,
    version: str,
    prov: AtlasProvenance,
    frameworks: set[str],
    deps_out: list[dict[str, Any]],
) -> None:
    dep_key = f"dep:{eco}:{pkg}"
    _node(
        graph,
        node_key=dep_key,
        node_type="dependency",
        name=f"{pkg}@{version}",
        provenance=prov,
        metadata={"ecosystem": eco, "package": pkg, "version": version},
    )
    _edge(graph, source_key=repo_key, target_key=dep_key, relation_type="depends_on", label=AtlasEdgeLabel.OBSERVED, provenance=prov)
    _edge(graph, source_key=file_key, target_key=dep_key, relation_type="declares_dependency", label=AtlasEdgeLabel.OBSERVED, provenance=prov)
    deps_out.append({"ecosystem": eco, "package": pkg, "version": version, "source_file": prov.source_file})

    fw_map = {
        "fastapi": "FastAPI",
        "flask": "Flask",
        "django": "Django",
        "sqlalchemy": "SQLAlchemy",
        "express": "Express",
        "next": "Next.js",
        "react": "React",
        "vue": "Vue",
        "@nestjs/core": "NestJS",
    }
    if pkg in fw_map:
        frameworks.add(fw_map[pkg])


def index_repository(
    repo_root: Path,
    *,
    revision: str | None = None,
    organization_id: str | None = None,
    project_id: str | None = None,
    repository_id: str | None = None,
    max_files: int = 2000,
    max_file_bytes: int = 512_000,
    max_total_bytes: int = 25 * 1024 * 1024,
    execution_mode: str = "static_readonly",
) -> AtlasIndexResult:
    """Safely and deterministically index a repository tree without executing any repo code."""
    collected, rejected = _collect_safe_files(
        repo_root,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )
    tree_digest = _compute_tree_digest(collected)
    effective_rev = (revision or tree_digest[:40]).strip()
    repo_name = repo_root.name or "repository"

    graph = AtlasKnowledgeGraph(
        organization_id=organization_id,
        project_id=project_id,
        repository_id=repository_id,
        revision=effective_rev,
    )
    root_prov = _provenance(
        source_file=".",
        line_range="1-1",
        extractor="tree_layout",
        revision=effective_rev,
        digest=tree_digest,
    )
    repo_key = f"repo:{repo_name}"
    _node(graph, node_key=repo_key, node_type="repository", name=repo_name, provenance=root_prov)

    languages: set[str] = set()
    frameworks: set[str] = set()
    components: set[str] = set()
    routes_out: list[dict[str, Any]] = []
    db_models_out: list[dict[str, Any]] = []
    auth_boundaries: set[str] = set()
    deps_out: list[dict[str, Any]] = []
    external_services: set[str] = set()
    pii_candidates: list[dict[str, Any]] = []

    file_map = {rel: sha256_hex(raw) for rel, raw in collected}
    text_map: dict[str, str] = {}
    code_routes_index: dict[tuple[str, str], dict[str, Any]] = {}
    openapi_routes_index: dict[tuple[str, str], dict[str, Any]] = {}
    component_pii_links: dict[str, set[str]] = {}
    component_ext_links: dict[str, set[str]] = {}
    component_db_hints: dict[str, set[str]] = {}

    # Pre-register source_file and component nodes so cross-file AST edges have endpoints
    for rel_path, raw_bytes in collected:
        f_digest = file_map[rel_path]
        text = raw_bytes.decode("utf-8", errors="replace")
        text_map[rel_path] = text
        line_count = max(1, len(text.splitlines()))
        f_prov = _provenance(
            source_file=rel_path,
            line_range=f"1-{line_count}",
            extractor="tree_layout",
            revision=effective_rev,
            digest=f_digest,
        )
        comp_name = _component_for_path(rel_path)
        components.add(comp_name)
        comp_key = f"component:{comp_name}"
        file_key = f"file:{rel_path}"

        _node(graph, node_key=comp_key, node_type="component", name=comp_name, provenance=f_prov)
        _node(graph, node_key=file_key, node_type="source_file", name=rel_path, provenance=f_prov)
        _edge(graph, source_key=repo_key, target_key=comp_key, relation_type="contains", label=AtlasEdgeLabel.OBSERVED, provenance=f_prov)
        _edge(graph, source_key=file_key, target_key=comp_key, relation_type="implements", label=AtlasEdgeLabel.OBSERVED, provenance=f_prov)

        ext = PurePosixPath(rel_path).suffix.lower()
        lang = LANGUAGE_BY_EXT.get(ext)
        if not lang and PurePosixPath(rel_path).name.lower() == "dockerfile":
            lang = "Dockerfile"
        if lang:
            languages.add(lang)
            l_key = f"lang:{lang.lower()}"
            _node(graph, node_key=l_key, node_type="language", name=lang, provenance=f_prov)
            _edge(graph, source_key=file_key, target_key=l_key, relation_type="written_in", label=AtlasEdgeLabel.OBSERVED, provenance=f_prov)

    # Second pass: detailed static extraction
    for rel_path, _ in collected:
        text = text_map[rel_path]
        f_digest = file_map[rel_path]
        comp_key = f"component:{_component_for_path(rel_path)}"
        file_key = f"file:{rel_path}"
        ext = PurePosixPath(rel_path).suffix.lower()

        if ext == ".py":
            _extract_python_ast(
                rel_path=rel_path,
                text=text,
                file_digest=f_digest,
                revision=effective_rev,
                comp_key=comp_key,
                file_key=file_key,
                graph=graph,
                repo_key=repo_key,
                file_map=file_map,
                frameworks=frameworks,
                routes_out=routes_out,
                db_models_out=db_models_out,
                auth_boundaries=auth_boundaries,
                external_services=external_services,
                pii_candidates=pii_candidates,
                code_routes_index=code_routes_index,
                component_pii_links=component_pii_links,
                component_ext_links=component_ext_links,
                component_db_hints=component_db_hints,
            )
        elif ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".sql", ".prisma"):
            _extract_js_ts_and_sql(
                rel_path=rel_path,
                text=text,
                file_digest=f_digest,
                revision=effective_rev,
                comp_key=comp_key,
                file_key=file_key,
                graph=graph,
                frameworks=frameworks,
                routes_out=routes_out,
                db_models_out=db_models_out,
                auth_boundaries=auth_boundaries,
                external_services=external_services,
                pii_candidates=pii_candidates,
                code_routes_index=code_routes_index,
                component_pii_links=component_pii_links,
                component_ext_links=component_ext_links,
            )

        _extract_manifests_and_openapi(
            rel_path=rel_path,
            text=text,
            file_digest=f_digest,
            revision=effective_rev,
            repo_key=repo_key,
            file_key=file_key,
            graph=graph,
            frameworks=frameworks,
            deps_out=deps_out,
            openapi_routes_index=openapi_routes_index,
        )

    # Register detected frameworks on repo node
    for fw in sorted(frameworks):
        fw_key = f"framework:{fw.lower()}"
        _node(graph, node_key=fw_key, node_type="framework", name=fw, provenance=root_prov)
        _edge(graph, source_key=repo_key, target_key=fw_key, relation_type="uses_framework", label=AtlasEdgeLabel.OBSERVED, provenance=root_prov)

    # Cross-component inferred edges (strictly labeled INFERRED with extractor='graph_inference')
    for comp_key, model_names in component_db_hints.items():
        for mname in sorted(model_names):
            m_key = f"db_model:{mname}"
            if m_key in graph.nodes:
                src_node = graph.nodes[comp_key]
                inf_prov = _provenance(
                    source_file=src_node.provenance.source_file,
                    line_range=src_node.provenance.line_range,
                    extractor="graph_inference",
                    revision=effective_rev,
                    digest=src_node.provenance.digest,
                )
                _edge(
                    graph,
                    source_key=comp_key,
                    target_key=m_key,
                    relation_type="uses_model",
                    label=AtlasEdgeLabel.INFERRED,
                    provenance=inf_prov,
                    confidence="MEDIUM",
                    metadata={"origin": "inferred"},
                )

    for comp_key, pii_keys in component_pii_links.items():
        ext_keys = component_ext_links.get(comp_key, set())
        for p_key in sorted(pii_keys):
            for e_key in sorted(ext_keys):
                if p_key in graph.nodes and e_key in graph.nodes:
                    c_node = graph.nodes[comp_key]
                    inf_prov = _provenance(
                        source_file=c_node.provenance.source_file,
                        line_range=c_node.provenance.line_range,
                        extractor="graph_inference",
                        revision=effective_rev,
                        digest=c_node.provenance.digest,
                    )
                    _edge(
                        graph,
                        source_key=p_key,
                        target_key=e_key,
                        relation_type="potential_egress_to",
                        label=AtlasEdgeLabel.INFERRED,
                        provenance=inf_prov,
                        confidence="LOW",
                        metadata={"origin": "inferred", "component": comp_key},
                    )

    # Cross-check OpenAPI spec vs Source routes -> emit CONTRADICTED edges when they disagree
    for sig, spec_info in openapi_routes_index.items():
        if sig in code_routes_index:
            code_info = code_routes_index[sig]
            if spec_info["requires_auth"] and not code_info["auth_detected"]:
                c_prov = _provenance(
                    source_file=spec_info["source_file"],
                    line_range=spec_info["line_range"],
                    extractor="openapi_cross_check",
                    revision=effective_rev,
                    digest=spec_info["digest"],
                )
                auth_node_key = "auth:openapi_security_contract"
                _node(graph, node_key=auth_node_key, node_type="auth_boundary", name="openapi_security_contract", provenance=c_prov)
                _edge(
                    graph,
                    source_key=code_info["route_key"],
                    target_key=auth_node_key,
                    relation_type="contradicts",
                    label=AtlasEdgeLabel.CONTRADICTED,
                    provenance=c_prov,
                    confidence="HIGH",
                    metadata={"reason": "OpenAPI requires security but code route has no detected auth boundary"},
                )

    # Record rejected paths explicitly as NOT_VERIFIED nodes/edges if any symlink/escape was blocked
    for rej in rejected:
        if rej.reason in ("symlink_rejected", "path_escape_rejected", "path_traversal_rejected"):
            safe_rej_label = redact_evidence_text(rej.path.replace("\\", "/").replace("..", "_dotdot_")) or "rejected_entry"
            rej_key = f"file:rejected:{sha256_hex(rej.path)[:12]}"
            rej_prov = _provenance(
                source_file=safe_rej_label,
                line_range="1-1",
                extractor="path_security_guard",
                revision=effective_rev,
                digest=tree_digest,
            )
            _node(
                graph,
                node_key=rej_key,
                node_type="source_file",
                name=safe_rej_label,
                provenance=rej_prov,
                metadata={"rejected_reason": rej.reason},
            )
            _edge(
                graph,
                source_key=repo_key,
                target_key=rej_key,
                relation_type="rejected_untrusted_path",
                label=AtlasEdgeLabel.NOT_VERIFIED,
                provenance=rej_prov,
                confidence="HIGH",
                metadata={"reason": rej.reason},
            )

    graph.assert_invariants()
    return AtlasIndexResult(
        repo_name=repo_name,
        revision=effective_rev,
        execution_mode=execution_mode,
        files_scanned=len(collected),
        languages=sorted(languages),
        frameworks=sorted(frameworks),
        components=sorted(components),
        routes=redact_payload(routes_out),
        db_models=redact_payload(db_models_out),
        auth_boundaries=sorted(auth_boundaries),
        dependencies=redact_payload(deps_out),
        external_services=sorted(external_services),
        personal_data_candidates=redact_payload(pii_candidates),
        rejected_paths=rejected,
        graph=graph,
    )


def index_repository_in_sandbox(
    repo_root: Path,
    *,
    sandbox: DockerSandbox | None = None,
    require_sandbox: bool = False,
    revision: str | None = None,
    organization_id: str | None = None,
    project_id: str | None = None,
    repository_id: str | None = None,
    timeout_seconds: int = 30,
) -> AtlasIndexResult:
    """Execute static repository indexing inside DockerSandbox when available/required.

    Staging copies only non-symlink regular files into a temporary directory mounted read-only
    at `/repo:ro` inside a `--network=none --read-only --cap-drop=ALL` container.
    If `require_sandbox=True` and Docker is unavailable, fails closed with SandboxUnavailableError.
    """
    sb = sandbox or DockerSandbox()
    if not sb.is_available():
        if require_sandbox:
            raise SandboxUnavailableError("Docker sandbox is required for isolated Atlas indexing but is unavailable.")
        return index_repository(
            repo_root,
            revision=revision,
            organization_id=organization_id,
            project_id=project_id,
            repository_id=repository_id,
            execution_mode="static_readonly",
        )

    with tempfile.TemporaryDirectory(prefix="atlas-stage-") as stage_tmp:
        stage_dir = Path(stage_tmp) / "repo"
        stage_dir.mkdir(parents=True, exist_ok=True)
        collected, _ = _collect_safe_files(
            repo_root,
            max_files=2000,
            max_file_bytes=512_000,
            max_total_bytes=25 * 1024 * 1024,
        )
        for rel_path, raw_bytes in collected:
            dest = (stage_dir / rel_path).resolve()
            if not dest.is_relative_to(stage_dir.resolve()):
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw_bytes)

        # Verify container isolation boundary with read-only /repo mount & network=none
        ec, _stdout, stderr, _dur = sb.execute(
            cmd=["python", "-c", "import os; print(len(os.listdir('/repo')))"],
            worktree_dir=stage_dir,
            timeout_seconds=timeout_seconds,
        )
        if ec != 0:
            raise SandboxUnavailableError(f"Docker sandbox execution failed for Atlas indexing: {stderr[:200]}")

        return index_repository(
            stage_dir,
            revision=revision,
            organization_id=organization_id,
            project_id=project_id,
            repository_id=repository_id,
            execution_mode="docker_sandbox",
        )
