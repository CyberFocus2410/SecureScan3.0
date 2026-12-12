"""Advanced Atlas Intelligence — Knowledge Graph Analytics, Data-Flow, Trust Boundaries & Revision Diff (WP-06).

Mandatory invariants enforced across every entrypoint:
1. Authoritative tenant/project ownership via centralized default-deny RBAC.
2. Revision-scoped immutable observations (historical revisions are never overwritten).
3. Observed vs inferred edges remain strictly separated; model output never promotes to observed.
4. Bounded extraction and traversal (max_nodes, max_edges, max_depth, max_paths, max_ms, cycle-safe).
5. Defensive risk paths are always labeled POTENTIAL_PATH (never confirmed exploitability).
6. Transactional lease-fenced persistence prevents stale execution attempts from overwriting state.
7. Untrusted repository code is NEVER executed.
"""
from __future__ import annotations

import ast
from collections import deque
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import time
from typing import Any, Callable

import networkx as nx
from sqlalchemy.orm import Session

from app.atlas.graph import (
    AtlasEdgeData,
    AtlasEdgeLabel,
    AtlasGraphBudgets,
    AtlasGraphError,
    AtlasKnowledgeGraph,
    AtlasNodeData,
    AtlasObservationModality,
    AtlasProvenance,
    ONTOLOGY_VERSION,
)
from app.atlas.queries import _authorize_atlas_query, _serialize_edge_from_nx
from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.permissions import Permission
from app.evidence.schemas import redact_evidence_text, redact_payload, sha256_hex
from app.models.atlas import AtlasEdge, AtlasNode
from app.models.models import AuditModel, FindingModel

_REQUEST_SOURCE_NAMES = frozenset({
    "request", "req", "body", "payload", "params", "query", "form", "headers", "cookies", "user_input",
})
_DB_RECEIVER_NAMES = frozenset({
    "db", "session", "cursor", "cur", "conn", "connection", "engine", "tx", "transaction", "sql", "knex", "prisma", "orm",
})
_DB_SINK_NAMES = frozenset({
    "execute", "executemany", "raw", "query", "filter", "add", "commit", "insert", "update", "delete", "find", "findOne",
})
_LOG_RECEIVER_NAMES = frozenset({"logger", "logging", "log", "audit_log"})
_LOG_SINK_NAMES = frozenset({
    "info", "warning", "error", "debug", "exception", "critical", "log",
})
_DYNAMIC_DISPATCH_NAMES = frozenset({"getattr", "setattr", "eval", "exec", "__import__", "import_module"})
_SCA_CATEGORIES = frozenset({"sca", "dependency", "dependencies", "sbom", "supply_chain", "license"})
_SCA_ENGINES = frozenset({"E07", "E11"})
_SCA_SCANNERS = frozenset({
    "osv-scanner", "trivy", "grype", "pip-audit", "npm-audit", "cargo-audit",
    "govulncheck", "bundler-audit", "dependency-check", "syft", "license-policy",
})


def _canonical_resource_id(node_key: str) -> str:
    """Strip optional `@rev:<revision>` suffix so equivalent resources match across revisions."""
    if "@rev:" in node_key:
        return node_key.split("@rev:", 1)[0]
    return node_key


def _revision_node_key(base_key: str, revision: str) -> str:
    """Build a revision-scoped immutable node_key (max 255 chars)."""
    rev_clean = re.sub(r"[^a-zA-Z0-9._-]", "_", (revision or "HEAD").strip())[:32]
    suffix = f"@rev:{rev_clean}"
    if base_key.endswith(suffix):
        return base_key[:255]
    return f"{base_key[: 255 - len(suffix)]}{suffix}"


def _make_prov(source_file: str, line_range: str, extractor: str, revision: str, raw_seed: str) -> AtlasProvenance:
    return AtlasProvenance(
        source_file=source_file or ".",
        line_range=line_range or "1-1",
        extractor=extractor,
        revision=revision or "HEAD",
        digest=sha256_hex(raw_seed),
    )


# ---------------------------------------------------------------------------
# Task 10: Bounded Static Data-Flow Extraction (Python AST + JS/TS Safe Regex)
# ---------------------------------------------------------------------------


def extract_bounded_static_dataflow(
    root_dir: Path,
    graph: AtlasKnowledgeGraph,
    *,
    revision: str = "HEAD",
    max_files: int = 200,
    max_file_bytes: int = 262_144,
    max_total_bytes: int = 8 * 1024 * 1024,
    max_ast_nodes: int = 25_000,
    budgets: AtlasGraphBudgets | None = None,
) -> dict[str, Any]:
    """Extract bounded static source-level data-flow edges without executing any repository code.

    All heuristic static data-flow edges are strictly labeled INFERRED (inferred_static modality)
    and require recognized receiver identity and statement-ordered taint propagation.
    """
    b = budgets or AtlasGraphBudgets()
    started = time.monotonic()
    deadline_ms = max(b.max_traversal_ms * 5, 5000)
    root_resolved = root_dir.resolve()
    total_bytes_read = 0
    stats: dict[str, Any] = {
        "files_inspected": 0,
        "observed_flows": 0,
        "inferred_flows": 0,
        "unsupported_files": [],
        "parser_errors": [],
        "truncated": False,
        "limitations": [
            "Bounded intraprocedural static data-flow only; all data-flow edges are labeled INFERRED (inferred_static); dynamic dispatch and cross-service runtime flows remain inferred or unknown."
        ],
    }

    if not root_resolved.exists() or not root_resolved.is_dir():
        return stats

    def _safe_add_node(node: AtlasNodeData) -> bool:
        if len(graph.nodes) >= b.max_nodes and node.node_key not in graph.nodes:
            stats["truncated"] = True
            return False
        graph.add_node(node)
        return True

    def _safe_add_edge(edge: AtlasEdgeData) -> bool:
        if len(graph.edges) >= b.max_edges:
            stats["truncated"] = True
            return False
        if edge.source_key not in graph.nodes or edge.target_key not in graph.nodes:
            return False
        graph.add_edge(edge)
        return True

    def _receiver_name(func_node: ast.AST) -> str:
        if isinstance(func_node, ast.Attribute):
            if isinstance(func_node.value, ast.Name):
                return func_node.value.id.lower()
            if isinstance(func_node.value, ast.Attribute):
                return func_node.value.attr.lower()
        return ""

    def _iter_stmts_in_order(stmts: list[ast.stmt]):
        for st in stmts:
            yield st
            for body_attr in ("body", "orelse", "finalbody"):
                child = getattr(st, body_attr, None)
                if isinstance(child, list):
                    yield from _iter_stmts_in_order(child)
            if isinstance(st, ast.Try):
                for h in st.handlers:
                    yield from _iter_stmts_in_order(h.body)

    processed = 0
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        if (time.monotonic() - started) * 1000 > deadline_ms:
            stats["truncated"] = True
            break
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
            and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if processed >= max_files or (time.monotonic() - started) * 1000 > deadline_ms:
                stats["truncated"] = True
                break
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            try:
                resolved_f = fpath.resolve(strict=True)
                rel = resolved_f.relative_to(root_resolved).as_posix()
            except Exception:
                continue
            ext = fpath.suffix.lower()
            if ext not in {".py", ".js", ".ts", ".jsx", ".tsx"}:
                continue
            try:
                raw = resolved_f.read_bytes()
            except OSError:
                continue
            if len(raw) > max_file_bytes:
                stats["unsupported_files"].append({"path": rel, "reason": "exceeds_max_file_bytes"})
                continue
            if total_bytes_read + len(raw) > max_total_bytes:
                stats["truncated"] = True
                break
            total_bytes_read += len(raw)
            processed += 1
            stats["files_inspected"] += 1
            text = raw.decode("utf-8", errors="replace")

            file_key = f"file:{rel}"
            if file_key not in graph.nodes:
                if not _safe_add_node(
                    AtlasNodeData(
                        node_key=file_key,
                        node_type="source_file",
                        name=rel,
                        provenance=_make_prov(rel, "1-1", "wp06_python_ast", revision, f"{rel}:{len(raw)}"),
                        metadata={"modality": AtlasObservationModality.STATIC_SOURCE.value},
                    )
                ):
                    break

            if ext == ".py":
                try:
                    tree = ast.parse(text, filename=rel)
                except SyntaxError as exc:
                    stats["parser_errors"].append({"path": rel, "error": f"SyntaxError:{exc.lineno}"})
                    continue
                node_count = sum(1 for _ in ast.walk(tree))
                if node_count > max_ast_nodes:
                    stats["unsupported_files"].append({"path": rel, "reason": "exceeds_max_ast_nodes"})
                    continue

                for fn in ast.walk(tree):
                    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    tainted: set[str] = {
                        a.arg for a in fn.args.args if a.arg.lower() in _REQUEST_SOURCE_NAMES
                    }
                    inmem_containers: set[str] = set()
                    fn_key = f"function:{rel}:{fn.name}"
                    fn_line = f"{fn.lineno}-{getattr(fn, 'end_lineno', fn.lineno)}"
                    if not _safe_add_node(
                        AtlasNodeData(
                            node_key=fn_key,
                            node_type="function",
                            name=f"{rel}::{fn.name}",
                            provenance=_make_prov(rel, fn_line, "wp06_python_ast", revision, f"{fn_key}:{fn_line}"),
                            metadata={"modality": AtlasObservationModality.STATIC_SOURCE.value, "file_path": rel},
                        )
                    ):
                        break
                    _safe_add_edge(
                        AtlasEdgeData(
                            source_key=file_key,
                            target_key=fn_key,
                            relation_type="DEFINES",
                            label=AtlasEdgeLabel.OBSERVED,
                            provenance=_make_prov(rel, fn_line, "wp06_python_ast", revision, f"def:{fn_key}"),
                            metadata={"modality": AtlasObservationModality.STATIC_SOURCE.value},
                        )
                    )
                    for stmt in _iter_stmts_in_order(fn.body):
                        if isinstance(stmt, ast.Assign):
                            # Track in-memory container bindings (set(), list(), dict()) so seen.add() is never treated as DB write
                            is_builtin_container = isinstance(stmt.value, (ast.Set, ast.List, ast.Dict, ast.Tuple)) or (
                                isinstance(stmt.value, ast.Call)
                                and isinstance(stmt.value.func, ast.Name)
                                and stmt.value.func.id in {"set", "list", "dict", "tuple"}
                            )
                            rhs_names = {n.id for n in ast.walk(stmt.value) if isinstance(n, ast.Name)}
                            for tgt in stmt.targets:
                                if isinstance(tgt, ast.Name):
                                    if is_builtin_container:
                                        inmem_containers.add(tgt.id.lower())
                                    else:
                                        inmem_containers.discard(tgt.id.lower())
                                    if rhs_names & tainted or rhs_names & _REQUEST_SOURCE_NAMES:
                                        tainted.add(tgt.id)
                                    else:
                                        tainted.discard(tgt.id)

                        # Inspect calls within this statement in statement order
                        for sub in ast.walk(stmt):
                            if not isinstance(sub, ast.Call):
                                continue
                            call_name = ""
                            if isinstance(sub.func, ast.Name):
                                call_name = sub.func.id
                            elif isinstance(sub.func, ast.Attribute):
                                call_name = sub.func.attr
                            recv = _receiver_name(sub.func)
                            arg_names = {n.id for a in sub.args for n in ast.walk(a) if isinstance(n, ast.Name)}
                            arg_names |= {n.id for kw in sub.keywords for n in ast.walk(kw.value) if isinstance(n, ast.Name)}
                            ln = f"{getattr(sub, 'lineno', fn.lineno)}-{getattr(sub, 'lineno', fn.lineno)}"

                            if call_name in _DYNAMIC_DISPATCH_NAMES:
                                dyn_key = f"function:{rel}:dynamic:{call_name}"
                                if _safe_add_node(
                                    AtlasNodeData(
                                        node_key=dyn_key,
                                        node_type="function",
                                        name=f"dynamic:{call_name}",
                                        provenance=_make_prov(rel, ln, "static_dataflow_inference", revision, f"{dyn_key}:{ln}"),
                                        metadata={"dynamic_dispatch": True, "modality": AtlasObservationModality.INFERRED_STATIC.value},
                                    )
                                ):
                                    if _safe_add_edge(
                                        AtlasEdgeData(
                                            source_key=fn_key,
                                            target_key=dyn_key,
                                            relation_type="CALLS",
                                            label=AtlasEdgeLabel.INFERRED,
                                            provenance=_make_prov(rel, ln, "static_dataflow_inference", revision, f"dyn:{fn_key}:{ln}"),
                                            confidence="LOW",
                                            metadata={"is_inferred": True, "modality": AtlasObservationModality.INFERRED_STATIC.value, "reason": "Dynamic dispatch cannot be resolved statically."},
                                        )
                                    ):
                                        stats["inferred_flows"] += 1
                            elif (
                                call_name in _DB_SINK_NAMES
                                and recv in _DB_RECEIVER_NAMES
                                and recv not in inmem_containers
                                and (arg_names & tainted or arg_names & _REQUEST_SOURCE_NAMES)
                            ):
                                sink_key = f"database:static_sink:{recv}.{call_name}"
                                if _safe_add_node(
                                    AtlasNodeData(
                                        node_key=sink_key,
                                        node_type="database",
                                        name=f"db_sink:{recv}.{call_name}",
                                        provenance=_make_prov(rel, ln, "static_dataflow_inference", revision, f"{sink_key}:{ln}"),
                                        metadata={"sink_type": "database", "receiver": recv, "modality": AtlasObservationModality.INFERRED_STATIC.value},
                                    )
                                ):
                                    if _safe_add_edge(
                                        AtlasEdgeData(
                                            source_key=fn_key,
                                            target_key=sink_key,
                                            relation_type="WRITES_TO" if call_name in {"add", "insert", "update", "delete", "commit", "execute"} else "READS_FROM",
                                            label=AtlasEdgeLabel.INFERRED,
                                            provenance=_make_prov(rel, ln, "static_dataflow_inference", revision, f"df:{fn_key}:{sink_key}:{ln}"),
                                            confidence="MEDIUM",
                                            metadata={
                                                "is_inferred": True,
                                                "modality": AtlasObservationModality.INFERRED_STATIC.value,
                                                "receiver": recv,
                                                "tainted_vars": sorted(arg_names & (tainted | _REQUEST_SOURCE_NAMES))[:5],
                                            },
                                        )
                                    ):
                                        stats["inferred_flows"] += 1
                            elif (
                                call_name in _LOG_SINK_NAMES
                                and recv in _LOG_RECEIVER_NAMES
                                and (arg_names & tainted)
                            ):
                                log_key = f"data_asset:log_sink:{recv}.{call_name}"
                                if _safe_add_node(
                                    AtlasNodeData(
                                        node_key=log_key,
                                        node_type="data_asset",
                                        name=f"log_sink:{recv}.{call_name}",
                                        provenance=_make_prov(rel, ln, "static_dataflow_inference", revision, f"{log_key}:{ln}"),
                                        metadata={"sink_type": "logging", "receiver": recv, "modality": AtlasObservationModality.INFERRED_STATIC.value},
                                    )
                                ):
                                    if _safe_add_edge(
                                        AtlasEdgeData(
                                            source_key=fn_key,
                                            target_key=log_key,
                                            relation_type="PROCESSES_DATA",
                                            label=AtlasEdgeLabel.INFERRED,
                                            provenance=_make_prov(rel, ln, "static_dataflow_inference", revision, f"log:{fn_key}:{ln}"),
                                            confidence="MEDIUM",
                                            metadata={"is_inferred": True, "modality": AtlasObservationModality.INFERRED_STATIC.value, "receiver": recv},
                                        )
                                    ):
                                        stats["inferred_flows"] += 1
            else:
                # Safe bounded JS/TS static call & API client reference extraction
                for idx_line, line in enumerate(text.splitlines()[:2000], start=1):
                    if len(line) > 2000:
                        continue
                    m_fetch = re.search(r"\b(?:fetch|axios\.(?:get|post|put|delete))\s*\(", line)
                    if m_fetch:
                        ext_key = f"external_service:http_client:{rel}"
                        ln = f"{idx_line}-{idx_line}"
                        if _safe_add_node(
                            AtlasNodeData(
                                node_key=ext_key,
                                node_type="external_service",
                                name=f"http_client:{rel}",
                                provenance=_make_prov(rel, ln, "static_dataflow_inference", revision, f"{ext_key}:{ln}"),
                                metadata={"modality": AtlasObservationModality.INFERRED_STATIC.value},
                            )
                        ):
                            if _safe_add_edge(
                                AtlasEdgeData(
                                    source_key=file_key,
                                    target_key=ext_key,
                                    relation_type="CALLS",
                                    label=AtlasEdgeLabel.INFERRED,
                                    provenance=_make_prov(rel, ln, "static_dataflow_inference", revision, f"jsfetch:{rel}:{ln}"),
                                    confidence="MEDIUM",
                                    metadata={"is_inferred": True, "reason": "Static JS/TS HTTP client call without observed runtime target."},
                                )
                            ):
                                stats["inferred_flows"] += 1
    return stats


# ---------------------------------------------------------------------------
# Task 11: Candidate Trust-Boundary Discovery (Evidence-Backed, Qualified)
# ---------------------------------------------------------------------------


def discover_trust_boundaries(
    graph: AtlasKnowledgeGraph,
    *,
    revision: str = "HEAD",
    budgets: AtlasGraphBudgets | None = None,
) -> list[dict[str, Any]]:
    """Identify candidate trust boundaries with explicit rationale & inferred provenance."""
    b = budgets or AtlasGraphBudgets()
    discovered: list[dict[str, Any]] = []
    boundary_specs = [
        ("trust_boundary:client_to_api", "Client-to-Backend API Boundary", {"route", "api_endpoint"}, "Static route declarations indicate candidate HTTP ingress; internet reachability is NOT inferred from source alone."),
        ("trust_boundary:app_to_database", "Application-to-Database Boundary", {"db_model", "db_table", "database"}, "Static ORM/database declarations indicate candidate data-store boundary; runtime DB topology is unknown."),
        ("trust_boundary:external_service", "External Service Integration Boundary", {"external_service"}, "Static SDK or HTTP client references indicate candidate external egress; live network reachability is unverified."),
        ("trust_boundary:identity_auth", "Identity & Authorization Boundary", {"auth_boundary", "auth_mechanism", "authz_mechanism"}, "Static auth decorators/middleware indicate candidate trust boundary; runtime auth enforcement is unverified."),
        ("trust_boundary:sensitive_data", "Sensitive / Personal Data Processing Boundary", {"personal_data", "data_asset"}, "Candidate personal-data fields detected statically; legal classification requires human review."),
    ]
    existing_nodes = list(graph.nodes.values())
    for tb_key, tb_name, target_types, rationale in boundary_specs:
        matching = [n for n in existing_nodes if n.node_type in target_types]
        if not matching:
            continue
        if len(graph.nodes) >= b.max_nodes and tb_key not in graph.nodes:
            break
        first_src = matching[0].provenance.source_file
        first_ln = matching[0].provenance.line_range
        graph.add_node(
            AtlasNodeData(
                node_key=tb_key,
                node_type="trust_boundary",
                name=tb_name,
                provenance=_make_prov(first_src, first_ln, "trust_boundary_inference", revision, f"{tb_key}:{len(matching)}"),
                metadata={
                    "rationale": rationale,
                    "modality": AtlasObservationModality.INFERRED_STATIC.value,
                    "matched_node_count": len(matching),
                    "network_reachability_verified": False,
                },
            )
        )
        linked = 0
        for mnode in matching[:50]:
            if len(graph.edges) >= b.max_edges:
                break
            graph.add_edge(
                AtlasEdgeData(
                    source_key=mnode.node_key,
                    target_key=tb_key,
                    relation_type="CROSSES_BOUNDARY",
                    label=AtlasEdgeLabel.INFERRED,
                    provenance=_make_prov(mnode.provenance.source_file, mnode.provenance.line_range, "trust_boundary_inference", revision, f"tb:{mnode.node_key}:{tb_key}"),
                    confidence="MEDIUM",
                    metadata={"is_inferred": True, "rationale": rationale},
                )
            )
            linked += 1
        discovered.append({"boundary_key": tb_key, "name": tb_name, "linked_nodes": linked, "label": "inferred", "rationale": rationale})
    return discovered


# ---------------------------------------------------------------------------
# Tasks 12 & 13: Finding-to-Component Association & Cross-Finding Correlation
# ---------------------------------------------------------------------------


def associate_findings_to_graph(
    db: Session,
    graph: AtlasKnowledgeGraph,
    *,
    organization_id: str,
    project_id: str,
    assessment_id: str,
    revision: str = "HEAD",
    budgets: AtlasGraphBudgets | None = None,
) -> dict[str, Any]:
    """Deterministically associate FindingModel rows to graph nodes without merging unrelated findings."""
    b = budgets or AtlasGraphBudgets()
    audit = (
        db.query(AuditModel)
        .filter(
            AuditModel.id == assessment_id,
            AuditModel.organization_id == organization_id,
            AuditModel.project_id == project_id,
        )
        .first()
    )
    if audit is None:
        return {"associated_findings": 0, "associations": []}

    findings = db.query(FindingModel).filter(FindingModel.audit_id == assessment_id).limit(500).all()
    file_nodes_by_path: dict[str, str] = {}
    dep_nodes_by_name: dict[str, str] = {}
    for nk, nd in graph.nodes.items():
        if nd.node_type == "source_file":
            file_nodes_by_path[nd.name.replace("\\", "/")] = nk
        elif nd.node_type in ("dependency", "package"):
            dep_nodes_by_name[nd.name.lower()] = nk

    associations: list[dict[str, Any]] = []
    for f in findings:
        if len(graph.nodes) >= b.max_nodes or len(graph.edges) >= b.max_edges:
            break
        is_eng = str(getattr(f, "engine", "") or "").upper() == "E02"
        f_node_type = "engineering_diagnostic" if is_eng else "security_finding"
        f_key = f"finding:{f.id}"
        rel_path = str(f.file_path or ".").replace("\\", "/")
        ln = f"{f.start_line or 1}-{f.end_line or f.start_line or 1}"
        graph.add_node(
            AtlasNodeData(
                node_key=f_key,
                node_type=f_node_type,
                name=f"{f.rule_id}: {f.title}"[:500],
                provenance=_make_prov(rel_path, ln, "wp06_finding_associator", revision, f"{f.id}:{f.fingerprint}"),
                metadata={
                    "finding_id": f.id,
                    "rule_id": f.rule_id,
                    "engine": getattr(f, "engine", "E06"),
                    "tool": getattr(f, "tool", f.scanner_name),
                    "category": str(getattr(f, "category", "") or "").lower(),
                    "severity": f.severity,
                    "file_path": rel_path,
                    "start_line": int(f.start_line or 1),
                    "end_line": int(f.end_line or f.start_line or 1),
                    "line_range": ln,
                    "revision": revision,
                    "modality": AtlasObservationModality.STATIC_SOURCE.value,
                },
            )
        )
        target_key = file_nodes_by_path.get(rel_path)
        method = "exact_file_location"
        is_sca_finding = (
            str(getattr(f, "category", "") or "").lower() in _SCA_CATEGORIES
            or str(getattr(f, "engine", "") or "").upper() in _SCA_ENGINES
            or str(getattr(f, "scanner_name", "") or "").lower() in _SCA_SCANNERS
        )
        if target_key is None and is_sca_finding:
            # Structured SCA package identity match only (never arbitrary substring matching on non-SCA findings).
            pkg_candidates: set[str] = set()
            for attr in ("package_name", "purl", "component_name"):
                val = getattr(f, attr, None)
                if val:
                    pkg_candidates.add(str(val).strip().lower())
            # Also check exact token boundary match in rule_id/title ONLY for SCA findings with >= 3-char package names
            title_low = f"{f.rule_id or ''} {f.title or ''}".lower()
            for dep_name, d_key in dep_nodes_by_name.items():
                norm_dep = dep_name.split("==")[0].split(">=")[0].split("@")[0].strip().lower()
                if not norm_dep:
                    continue
                if norm_dep in pkg_candidates or (
                    len(norm_dep) >= 3
                    and re.search(rf"(?<![a-z0-9_.-]){re.escape(norm_dep)}(?![a-z0-9_.-])", title_low)
                ):
                    target_key = d_key
                    method = "structured_sca_package_identity"
                    break
        if target_key is None and rel_path and rel_path != ".":
            target_key = f"file:{rel_path}"
            if target_key not in graph.nodes:
                graph.add_node(
                    AtlasNodeData(
                        node_key=target_key,
                        node_type="source_file",
                        name=rel_path,
                        provenance=_make_prov(rel_path, ln, "wp06_finding_associator", revision, f"fref:{rel_path}"),
                        metadata={"modality": AtlasObservationModality.STATIC_SOURCE.value},
                    )
                )
        if target_key and target_key in graph.nodes:
            graph.add_edge(
                AtlasEdgeData(
                    source_key=target_key,
                    target_key=f_key,
                    relation_type="AFFECTED_BY",
                    label=AtlasEdgeLabel.OBSERVED,
                    provenance=_make_prov(rel_path, ln, "wp06_finding_associator", revision, f"assoc:{target_key}:{f.id}"),
                    metadata={"association_method": method, "finding_id": f.id, "rule_id": f.rule_id},
                )
            )
            associations.append({"finding_id": f.id, "target_node_key": target_key, "method": method})
    return {"associated_findings": len(associations), "associations": associations}


def correlate_graph_findings(graph: AtlasKnowledgeGraph) -> list[dict[str, Any]]:
    """Defensive graph-assisted finding correlation requiring factual correspondence.

    Sharing a file alone does NOT establish corroboration. Findings are corroborated only when
    they share the same component AND revision AND have compatible category/rule family AND
    overlapping/proximate source line ranges (within 5 lines). Never claims confirmed exploitation.
    """
    by_target: dict[str, list[dict[str, Any]]] = {}
    for e in graph.edges:
        if e.relation_type in ("AFFECTED_BY", "affected_by"):
            f_node = graph.nodes.get(e.target_key)
            if f_node is None:
                continue
            by_target.setdefault(e.source_key, []).append(
                {
                    "finding_id": f_node.metadata.get("finding_id", f_node.node_key),
                    "rule_id": str(f_node.metadata.get("rule_id") or ""),
                    "category": str(f_node.metadata.get("category") or "").lower(),
                    "severity": str(f_node.metadata.get("severity") or "").upper(),
                    "engine": str(f_node.metadata.get("engine") or ""),
                    "tool": str(f_node.metadata.get("tool") or ""),
                    "start_line": int(f_node.metadata.get("start_line") or 1),
                    "end_line": int(f_node.metadata.get("end_line") or f_node.metadata.get("start_line") or 1),
                    "revision": str(f_node.metadata.get("revision") or f_node.provenance.revision or "HEAD"),
                }
            )

    def _factually_corresponds(a: dict[str, Any], b: dict[str, Any]) -> bool:
        if a["revision"] != b["revision"]:
            return False
        # Require overlapping or proximate lines (<= 5 lines apart)
        if max(a["start_line"], b["start_line"]) > min(a["end_line"], b["end_line"]) + 5:
            return False
        # Require compatible category (non-empty match) or shared rule prefix
        cat_a, cat_b = a["category"], b["category"]
        if cat_a and cat_b and cat_a == cat_b:
            return True
        rule_a, rule_b = a["rule_id"].lower(), b["rule_id"].lower()
        if rule_a and rule_b and (rule_a == rule_b or rule_a.split(".")[0] == rule_b.split(".")[0]):
            return True
        return False

    correlations: list[dict[str, Any]] = []
    for target_key, items in sorted(by_target.items()):
        if len(items) < 2:
            continue
        # Partition into connected clusters of factually corresponding findings
        visited_idx: set[int] = set()
        for i in range(len(items)):
            if i in visited_idx:
                continue
            cluster = [items[i]]
            visited_idx.add(i)
            for j in range(i + 1, len(items)):
                if j in visited_idx:
                    continue
                if any(_factually_corresponds(c, items[j]) for c in cluster):
                    cluster.append(items[j])
                    visited_idx.add(j)
            if len(cluster) < 2:
                continue
            sevs = {c["severity"] for c in cluster if c["severity"]}
            engines = sorted({c["engine"] for c in cluster if c["engine"]})
            correlations.append(
                {
                    "component_key": target_key,
                    "finding_ids": [c["finding_id"] for c in cluster],
                    "finding_count": len(cluster),
                    "engines": engines,
                    "severities": sorted(sevs),
                    "has_conflicting_severity": len(sevs) > 1,
                    "correlation_type": "corroborated_observation",
                    "confirmed_combined_exploitation": False,
                    "advisory_only": True,
                }
            )
    return correlations


# ---------------------------------------------------------------------------
# Task 17: Transactional Lease-Fenced Immutable Revision Persistence
# ---------------------------------------------------------------------------


def persist_atlas_with_fence(
    db: Session,
    graph: AtlasKnowledgeGraph,
    *,
    organization_id: str,
    project_id: str,
    repository_id: str | None,
    revision: str,
    assessment_id: str | None = None,
    lease_check: Callable[[], bool] | None = None,
    budgets: AtlasGraphBudgets | None = None,
    commit: bool = True,
) -> tuple[int, int]:
    """Persist revision-scoped immutable Atlas nodes & edges under mandatory transactional lease fencing."""
    b = budgets or AtlasGraphBudgets()
    if len(graph.nodes) > b.max_nodes:
        raise AtlasGraphError(f"ATLAS_NODE_BUDGET_EXCEEDED: {len(graph.nodes)} > {b.max_nodes}")
    if len(graph.edges) > b.max_edges:
        raise AtlasGraphError(f"ATLAS_EDGE_BUDGET_EXCEEDED: {len(graph.edges)} > {b.max_edges}")

    if lease_check is None:
        raise PermissionError("ATLAS_LEASE_FENCING_VIOLATION: Authoritative lease_check is required for Atlas persistence.")
    if not bool(lease_check()):
        raise PermissionError("ATLAS_LEASE_FENCING_VIOLATION: Stale execution lease rejected before Atlas persistence.")

    rev = (revision or "HEAD").strip() or "HEAD"
    node_id_map: dict[str, str] = {}
    persisted_nodes = 0
    persisted_edges = 0

    try:
        for orig_key, ndata in graph.nodes.items():
            scoped_key = _revision_node_key(orig_key, rev)
            existing = (
                db.query(AtlasNode)
                .filter(
                    AtlasNode.organization_id == organization_id,
                    AtlasNode.project_id == project_id,
                    AtlasNode.node_key == scoped_key,
                )
                .first()
            )
            meta = redact_payload(
                {
                    **ndata.metadata,
                    "canonical_resource_id": _canonical_resource_id(orig_key),
                    "ontology_version": ONTOLOGY_VERSION,
                    "assessment_id": assessment_id,
                }
            )
            if existing is None:
                row = AtlasNode(
                    organization_id=organization_id,
                    project_id=project_id,
                    repository_id=repository_id,
                    node_key=scoped_key,
                    node_type=ndata.node_type,
                    name=ndata.name,
                    revision=rev,
                    source_file=ndata.provenance.source_file,
                    line_range=ndata.provenance.line_range,
                    extractor=ndata.provenance.extractor,
                    digest=ndata.provenance.digest,
                    metadata_json=meta,
                )
                db.add(row)
                db.flush()
                node_id_map[orig_key] = row.id
                persisted_nodes += 1
            else:
                node_id_map[orig_key] = existing.id

        for edata in graph.edges:
            src_id = node_id_map.get(edata.source_key)
            tgt_id = node_id_map.get(edata.target_key)
            if not src_id or not tgt_id:
                continue
            existing_e = (
                db.query(AtlasEdge)
                .filter(
                    AtlasEdge.organization_id == organization_id,
                    AtlasEdge.project_id == project_id,
                    AtlasEdge.source_node_id == src_id,
                    AtlasEdge.target_node_id == tgt_id,
                    AtlasEdge.relation_type == edata.relation_type,
                    AtlasEdge.label == edata.label.value,
                    AtlasEdge.source_file == edata.provenance.source_file,
                    AtlasEdge.line_range == edata.provenance.line_range,
                )
                .first()
            )
            if existing_e is None:
                db.add(
                    AtlasEdge(
                        organization_id=organization_id,
                        project_id=project_id,
                        repository_id=repository_id,
                        source_node_id=src_id,
                        target_node_id=tgt_id,
                        relation_type=edata.relation_type,
                        label=edata.label.value,
                        source_file=edata.provenance.source_file,
                        line_range=edata.provenance.line_range,
                        extractor=edata.provenance.extractor,
                        revision=rev,
                        digest=edata.provenance.digest,
                        confidence=edata.confidence,
                        metadata_json=redact_payload({**edata.metadata, "assessment_id": assessment_id}),
                    )
                )
                persisted_edges += 1

        # Final lease fence re-validation immediately before commit/publish
        if not bool(lease_check()):
            if commit:
                db.rollback()
            raise PermissionError("ATLAS_LEASE_FENCING_VIOLATION: Lease revoked prior to Atlas commit.")
        if commit:
            db.commit()
        else:
            db.flush()
        return persisted_nodes, persisted_edges
    except Exception:
        if commit:
            db.rollback()
        raise


# ---------------------------------------------------------------------------
# Internal Tenant-Scoped Graph Loader (Revision-Aware)
# ---------------------------------------------------------------------------


def _load_scoped_graph(
    db: Session,
    *,
    organization_id: str,
    project_id: str,
    revision: str | None = None,
) -> tuple[list[AtlasNode], list[AtlasEdge], nx.MultiDiGraph]:
    nq = db.query(AtlasNode).filter(AtlasNode.organization_id == organization_id, AtlasNode.project_id == project_id)
    eq = db.query(AtlasEdge).filter(AtlasEdge.organization_id == organization_id, AtlasEdge.project_id == project_id)
    if revision:
        nq = nq.filter(AtlasNode.revision == revision)
        eq = eq.filter(AtlasEdge.revision == revision)
    nodes = nq.order_by(AtlasNode.node_key.asc()).limit(5000).all()
    edges = eq.order_by(AtlasEdge.created_at.asc()).limit(15000).all()

    g = nx.MultiDiGraph()
    id_to_node = {n.id: n for n in nodes}
    for n in nodes:
        g.add_node(
            n.node_key,
            node_id=n.id,
            node_type=n.node_type,
            name=n.name,
            revision=n.revision,
            source_file=n.source_file,
            line_range=n.line_range,
            extractor=n.extractor,
            metadata=n.metadata_json or {},
        )
    for e in edges:
        src = id_to_node.get(e.source_node_id)
        tgt = id_to_node.get(e.target_node_id)
        if src is None or tgt is None:
            continue
        g.add_edge(
            src.node_key,
            tgt.node_key,
            key=e.id,
            edge_id=e.id,
            relation_type=e.relation_type,
            label=e.label,
            confidence=e.confidence,
            provenance={
                "source_file": e.source_file,
                "line_range": e.line_range,
                "extractor": e.extractor,
                "revision": e.revision,
                "digest": e.digest,
            },
        )
    return nodes, edges, g


# ---------------------------------------------------------------------------
# Tasks 14, 15, 16, 20, 22: Authorized Query, Risk-Path, Blast-Radius, Diff & Export
# ---------------------------------------------------------------------------


def get_atlas_summary(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    revision: str | None = None,
) -> dict[str, Any]:
    _authorize_atlas_query(db, principal=principal, organization_id=organization_id, project_id=project_id, permission=Permission.PROJECT_READ)
    all_revs = sorted({
        r[0]
        for r in db.query(AtlasNode.revision)
        .filter(AtlasNode.organization_id == organization_id, AtlasNode.project_id == project_id)
        .distinct()
        .all()
        if r[0]
    })
    nodes, edges, _ = _load_scoped_graph(db, organization_id=organization_id, project_id=project_id, revision=revision)
    node_counts: dict[str, int] = {}
    for n in nodes:
        node_counts[n.node_type] = node_counts.get(n.node_type, 0) + 1
    edge_labels: dict[str, int] = {}
    for e in edges:
        edge_labels[e.label] = edge_labels.get(e.label, 0) + 1
    return {
        "organization_id": organization_id,
        "project_id": project_id,
        "ontology_version": ONTOLOGY_VERSION,
        "revision": revision,
        "available_revisions": all_revs,
        "total_nodes": len(nodes),
        "total_edges": len(edges),
        "node_counts_by_type": node_counts,
        "edge_counts_by_label": edge_labels,
        "non_promotion_notice": "Inferred relationships are never promoted to observed architectural facts.",
        "coverage_limitations": [
            "Static source, manifest, and configuration extraction only; runtime execution paths remain unverified (H-015).",
            "Potential risk paths and blast-radius estimates do not establish confirmed exploitability.",
        ],
    }


def get_node_neighborhood(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    node_id: str,
    depth: int = 1,
    limit: int = 50,
) -> dict[str, Any]:
    _authorize_atlas_query(db, principal=principal, organization_id=organization_id, project_id=project_id, resource_id=node_id, permission=Permission.PROJECT_READ)
    safe_depth = max(1, min(int(depth), 3))
    safe_limit = max(1, min(int(limit), 100))
    root = (
        db.query(AtlasNode)
        .filter(
            AtlasNode.organization_id == organization_id,
            AtlasNode.project_id == project_id,
            (AtlasNode.id == node_id) | (AtlasNode.node_key == node_id),
        )
        .first()
    )
    if root is None:
        raise KeyError("Atlas node not found in authorized project scope.")

    _, _, g = _load_scoped_graph(db, organization_id=organization_id, project_id=project_id, revision=root.revision)
    visited = {root.node_key}
    queue = deque([(root.node_key, 0)])
    neighbors: list[dict[str, Any]] = []
    edges_out: list[dict[str, Any]] = []
    truncated = False

    while queue:
        curr, d = queue.popleft()
        if d >= safe_depth:
            continue
        adj = sorted(set(g.successors(curr)) | set(g.predecessors(curr)))
        for nb in adj:
            if len(neighbors) >= safe_limit:
                truncated = True
                break
            if nb not in visited:
                visited.add(nb)
                nd = g.nodes[nb]
                neighbors.append(
                    {
                        "node_id": nd.get("node_id"),
                        "node_key": nb,
                        "node_type": nd.get("node_type"),
                        "name": nd.get("name"),
                        "source_file": nd.get("source_file"),
                        "line_range": nd.get("line_range"),
                        "extractor": nd.get("extractor"),
                        "hop_distance": d + 1,
                    }
                )
                queue.append((nb, d + 1))
            for u, v in ((curr, nb), (nb, curr)):
                ed = g.get_edge_data(u, v) or {}
                for _, attrs in ed.items():
                    edges_out.append(_serialize_edge_from_nx(u, v, attrs))

    return {
        "organization_id": organization_id,
        "project_id": project_id,
        "center_node": {
            "node_id": root.id,
            "node_key": root.node_key,
            "node_type": root.node_type,
            "name": root.name,
            "revision": root.revision,
            "source_file": root.source_file,
            "line_range": root.line_range,
            "extractor": root.extractor,
            "metadata": root.metadata_json or {},
        },
        "neighbors": neighbors,
        "edges": edges_out[: safe_limit * 2],
        "truncated": truncated,
    }


def analyze_defensive_risk_paths(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    revision: str | None = None,
    budgets: AtlasGraphBudgets | None = None,
) -> dict[str, Any]:
    """Bounded defensive risk-path traversal (always labeled POTENTIAL_PATH; never exploitation)."""
    _authorize_atlas_query(db, principal=principal, organization_id=organization_id, project_id=project_id, permission=Permission.PROJECT_READ)
    b = budgets or AtlasGraphBudgets()
    started = time.monotonic()
    _, _, g = _load_scoped_graph(db, organization_id=organization_id, project_id=project_id, revision=revision)

    entry_types = {"route", "api_endpoint", "auth_boundary", "source_file"}
    target_types = {"personal_data", "db_table", "database", "external_service", "trust_boundary", "security_finding"}
    entries = [nk for nk, d in g.nodes(data=True) if d.get("node_type") in entry_types]
    targets = {nk for nk, d in g.nodes(data=True) if d.get("node_type") in target_types}

    paths: list[dict[str, Any]] = []
    truncated = False

    for start in entries:
        if len(paths) >= b.max_paths:
            truncated = True
            break
        if (time.monotonic() - started) * 1000 > b.max_traversal_ms:
            truncated = True
            break
        queue: deque[tuple[str, list[dict[str, Any]], set[str]]] = deque([(start, [], {start})])
        while queue:
            curr, chain, seen = queue.popleft()
            if len(paths) >= b.max_paths or (time.monotonic() - started) * 1000 > b.max_traversal_ms:
                truncated = True
                break
            if len(chain) >= b.max_traversal_depth:
                continue
            for nxt in sorted(g.successors(curr)):
                if nxt in seen:
                    continue
                ed = g.get_edge_data(curr, nxt) or {}
                first_attrs = next(iter(ed.values()), None)
                if first_attrs is None:
                    continue
                step_edge = _serialize_edge_from_nx(curr, nxt, first_attrs)
                next_chain = [*chain, step_edge]
                if nxt in targets:
                    has_inf = any(e["label"] == "inferred" for e in next_chain)
                    paths.append(
                        {
                            "classification": "POTENTIAL_PATH",
                            "exploitability_confirmed": False,
                            "source_node_key": start,
                            "target_node_key": nxt,
                            "hop_count": len(next_chain),
                            "has_inferred_hop": has_inf,
                            "edges": next_chain,
                            "assumptions": ["Static graph connectivity does not establish runtime reachability or exploitability."],
                            "unknown_prerequisites": ["Runtime authentication state", "Network exposure and WAF/firewall policy"],
                        }
                    )
                    if len(paths) >= b.max_paths:
                        truncated = True
                        break
                else:
                    queue.append((nxt, next_chain, seen | {nxt}))

    return {
        "organization_id": organization_id,
        "project_id": project_id,
        "revision": revision,
        "classification": "POTENTIAL_PATH",
        "exploitability_confirmed": False,
        "paths": paths,
        "truncated": truncated,
        "coverage_limitations": [
            "Defensive prioritization only; zero exploitation payloads or confirmed attack sequences.",
            "Bounded by max_traversal_depth, max_paths, and max_traversal_ms.",
        ],
    }


def analyze_blast_radius(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    target_node_key: str,
    revision: str | None = None,
    budgets: AtlasGraphBudgets | None = None,
) -> dict[str, Any]:
    """Bounded cycle-safe upstream & downstream impact analysis separating direct observed from potential impact."""
    _authorize_atlas_query(db, principal=principal, organization_id=organization_id, project_id=project_id, resource_id=target_node_key, permission=Permission.PROJECT_READ)
    b = budgets or AtlasGraphBudgets()
    started = time.monotonic()
    _, _, g = _load_scoped_graph(db, organization_id=organization_id, project_id=project_id, revision=revision)

    start_key = target_node_key if target_node_key in g else None
    if start_key is None:
        for nk, d in g.nodes(data=True):
            if d.get("node_id") == target_node_key or _canonical_resource_id(nk) == target_node_key:
                start_key = nk
                break
    if start_key is None:
        raise KeyError("Target Atlas node not found in authorized project scope.")

    direct_observed: list[dict[str, Any]] = []
    potential_downstream: list[dict[str, Any]] = []
    upstream_dependents: list[dict[str, Any]] = []
    related_apis: list[str] = []
    related_data: list[str] = []
    related_findings: list[str] = []
    related_tests: list[str] = []
    truncated = False

    def _record_related(nd: dict[str, Any]) -> None:
        ntype = nd.get("node_type")
        if ntype in ("route", "api_endpoint"):
            related_apis.append(str(nd.get("name")))
        elif ntype in ("personal_data", "db_table", "data_asset", "database"):
            related_data.append(str(nd.get("name")))
        elif ntype in ("security_finding", "engineering_diagnostic"):
            related_findings.append(str(nd.get("name")))
        elif ntype == "test_artifact":
            related_tests.append(str(nd.get("name")))

    # 1. Strictly directional DOWNSTREAM traversal (successors only; never reverses via predecessors)
    visited_down = {start_key}
    q_down = deque([(start_key, 0, False)])
    while q_down:
        curr, d, has_inferred = q_down.popleft()
        if (time.monotonic() - started) * 1000 > b.max_traversal_ms:
            truncated = True
            break
        if d >= b.max_traversal_depth:
            continue
        for nb in sorted(g.successors(curr)):
            if nb in visited_down:
                continue
            if len(visited_down) >= b.max_neighbors:
                truncated = True
                break
            ed = g.get_edge_data(curr, nb) or {}
            first_attrs = next(iter(ed.values()), None)
            if first_attrs is None:
                continue
            lbl = str(first_attrs.get("label", "inferred"))
            next_inf = has_inferred or lbl != "observed"
            visited_down.add(nb)
            nd = g.nodes[nb]
            entry = {
                "node_key": nb,
                "node_type": nd.get("node_type"),
                "name": nd.get("name"),
                "direction": "downstream",
                "hop_distance": d + 1,
                "edge_label": lbl,
                "relation_type": first_attrs.get("relation_type"),
            }
            if d == 0 and not next_inf:
                direct_observed.append(entry)
            else:
                potential_downstream.append(entry)
            _record_related(nd)
            q_down.append((nb, d + 1, next_inf))

    # 2. Strictly directional UPSTREAM dependent traversal (predecessors only along dependency/invocation edges; never reverses via successors)
    _UPSTREAM_IMPACT_RELATIONS = {
        "DEPENDS_ON", "depends_on", "declares_dependency",
        "IMPORTS", "imports", "CALLS", "calls", "ROUTES_TO", "routes_to",
        "READS_FROM", "reads_from", "WRITES_TO", "writes_to",
    }
    visited_up = {start_key}
    q_up = deque([(start_key, 0, False)])
    while q_up:
        curr, d, has_inferred = q_up.popleft()
        if (time.monotonic() - started) * 1000 > b.max_traversal_ms:
            truncated = True
            break
        if d >= b.max_traversal_depth:
            continue
        for nb in sorted(g.predecessors(curr)):
            if nb in visited_up:
                continue
            if len(visited_up) >= b.max_neighbors:
                truncated = True
                break
            ed = g.get_edge_data(nb, curr) or {}
            first_attrs = next(iter(ed.values()), None)
            if first_attrs is None:
                continue
            rel_t = str(first_attrs.get("relation_type") or "")
            if rel_t not in _UPSTREAM_IMPACT_RELATIONS:
                continue
            lbl = str(first_attrs.get("label", "inferred"))
            next_inf = has_inferred or lbl != "observed"
            visited_up.add(nb)
            nd = g.nodes[nb]
            entry = {
                "node_key": nb,
                "node_type": nd.get("node_type"),
                "name": nd.get("name"),
                "direction": "upstream_dependent",
                "hop_distance": d + 1,
                "edge_label": lbl,
                "relation_type": rel_t,
            }
            upstream_dependents.append(entry)
            _record_related(nd)
            q_up.append((nb, d + 1, next_inf))

    return {
        "organization_id": organization_id,
        "project_id": project_id,
        "target_node_key": start_key,
        "direct_observed_associations": direct_observed,
        "potential_downstream_impact": potential_downstream,
        "upstream_dependents": upstream_dependents,
        "related_apis": sorted(set(related_apis)),
        "related_data_assets": sorted(set(related_data)),
        "related_findings": sorted(set(related_findings)),
        "related_tests": sorted(set(related_tests)),
        "suggested_reassessment_scope": sorted({e["node_key"] for e in direct_observed[:15]}),
        "truncated": truncated,
        "confirmed_impact_implied": False,
        "coverage_limitations": [
            "Reachable graph nodes represent directional potential impact scope, NOT confirmed affected runtime resources."
        ],
    }


def compare_revisions(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    base_revision: str,
    target_revision: str,
) -> dict[str, Any]:
    """Authorized revision-to-revision graph comparison within a single project (WP-06A Task 12)."""
    _authorize_atlas_query(db, principal=principal, organization_id=organization_id, project_id=project_id, permission=Permission.PROJECT_READ)
    base_rev = (base_revision or "").strip()
    tgt_rev = (target_revision or "").strip()
    if not base_rev or not tgt_rev:
        raise ValueError("ATLAS_INVALID_REVISION: Both base_revision and target_revision are required.")

    known_node_revs = {
        r[0]
        for r in db.query(AtlasNode.revision)
        .filter(AtlasNode.organization_id == organization_id, AtlasNode.project_id == project_id)
        .distinct()
        .all()
        if r[0]
    }
    known_audit_revs = {
        r[0]
        for r in db.query(AuditModel.commit_sha)
        .filter(AuditModel.organization_id == organization_id, AuditModel.project_id == project_id)
        .distinct()
        .all()
        if r[0]
    }
    known_revs = known_node_revs | known_audit_revs
    missing_revs = [rev for rev in (base_rev, tgt_rev) if rev not in known_revs]
    if missing_revs:
        raise KeyError(
            f"ATLAS_REVISION_NOT_FOUND: Revision(s) {', '.join(missing_revs)} not found in authorized project scope."
        )

    base_nodes, base_edges, _ = _load_scoped_graph(db, organization_id=organization_id, project_id=project_id, revision=base_rev)
    tgt_nodes, tgt_edges, _ = _load_scoped_graph(db, organization_id=organization_id, project_id=project_id, revision=tgt_rev)

    base_by_cid = {_canonical_resource_id(n.node_key): n for n in base_nodes}
    tgt_by_cid = {_canonical_resource_id(n.node_key): n for n in tgt_nodes}

    added_cids = sorted(set(tgt_by_cid) - set(base_by_cid))
    removed_cids = sorted(set(base_by_cid) - set(tgt_by_cid))
    common_cids = sorted(set(base_by_cid) & set(tgt_by_cid))

    changed_nodes = []
    changed_deps = []
    for cid in common_cids:
        bn, tn = base_by_cid[cid], tgt_by_cid[cid]
        if bn.digest != tn.digest or bn.name != tn.name:
            rec = {"canonical_id": cid, "node_type": tn.node_type, "base_name": bn.name, "target_name": tn.name}
            changed_nodes.append(rec)
            if tn.node_type in ("dependency", "package"):
                changed_deps.append(rec)

    base_id_to_cid = {n.id: _canonical_resource_id(n.node_key) for n in base_nodes}
    tgt_id_to_cid = {n.id: _canonical_resource_id(n.node_key) for n in tgt_nodes}
    base_edge_sigs = {
        (base_id_to_cid.get(e.source_node_id, ""), base_id_to_cid.get(e.target_node_id, ""), e.relation_type, e.label)
        for e in base_edges
    }
    tgt_edge_sigs = {
        (tgt_id_to_cid.get(e.source_node_id, ""), tgt_id_to_cid.get(e.target_node_id, ""), e.relation_type, e.label)
        for e in tgt_edges
    }

    added_nodes = [{"canonical_id": c, "node_type": tgt_by_cid[c].node_type, "name": tgt_by_cid[c].name} for c in added_cids]
    removed_nodes = [{"canonical_id": c, "node_type": base_by_cid[c].node_type, "name": base_by_cid[c].name} for c in removed_cids]

    return {
        "organization_id": organization_id,
        "project_id": project_id,
        "base_revision": base_revision,
        "target_revision": target_revision,
        "added_nodes": added_nodes,
        "removed_nodes": removed_nodes,
        "changed_nodes": changed_nodes,
        "added_edges": [
            {"source": s, "target": t, "relation_type": r, "label": l}
            for s, t, r, l in sorted(tgt_edge_sigs - base_edge_sigs)
        ],
        "removed_edges": [
            {"source": s, "target": t, "relation_type": r, "label": l}
            for s, t, r, l in sorted(base_edge_sigs - tgt_edge_sigs)
        ],
        "changed_dependencies": changed_deps,
        "changed_endpoints": [n for n in added_nodes + removed_nodes if n["node_type"] in ("route", "api_endpoint")],
        "changed_auth_components": [n for n in added_nodes + removed_nodes + changed_nodes if n["node_type"] in ("auth_boundary", "auth_mechanism", "authz_mechanism")],
        "new_findings": [n for n in added_nodes if n["node_type"] in ("security_finding", "engineering_diagnostic")],
        "missing_findings_not_assumed_resolved": [n for n in removed_nodes if n["node_type"] in ("security_finding", "engineering_diagnostic")],
        "coverage_warning": "A finding absent from target_revision is NOT automatically resolved if scanner coverage was incomplete.",
    }


def export_atlas_report(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    revision: str | None = None,
) -> dict[str, Any]:
    """Machine-readable, tenant-scoped, secret-redacted Atlas report (Task 22 — zero raw repo contents)."""
    _authorize_atlas_query(db, principal=principal, organization_id=organization_id, project_id=project_id, permission=Permission.EVIDENCE_READ)
    summary = get_atlas_summary(db, principal=principal, organization_id=organization_id, project_id=project_id, revision=revision)
    nodes, edges, _ = _load_scoped_graph(db, organization_id=organization_id, project_id=project_id, revision=revision)
    risk_paths = analyze_defensive_risk_paths(db, principal=principal, organization_id=organization_id, project_id=project_id, revision=revision)
    id_to_key = {n.id: n.node_key for n in nodes}

    return redact_payload(
        {
            "export_schema": "securescan.atlas.report.wp06.v1",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": summary,
            "components": [
                {
                    "node_id": n.id,
                    "node_key": n.node_key,
                    "node_type": n.node_type,
                    "name": n.name,
                    "revision": n.revision,
                    "source_file": n.source_file,
                    "line_range": n.line_range,
                    "extractor": n.extractor,
                }
                for n in nodes
            ],
            "observed_relationships": [
                {
                    "source_key": id_to_key.get(e.source_node_id, ""),
                    "target_key": id_to_key.get(e.target_node_id, ""),
                    "relation_type": e.relation_type,
                    "label": e.label,
                    "source_file": e.source_file,
                    "line_range": e.line_range,
                    "extractor": e.extractor,
                }
                for e in edges
                if e.label == "observed"
            ],
            "inferred_relationships": [
                {
                    "source_key": id_to_key.get(e.source_node_id, ""),
                    "target_key": id_to_key.get(e.target_node_id, ""),
                    "relation_type": e.relation_type,
                    "label": e.label,
                    "source_file": e.source_file,
                    "line_range": e.line_range,
                    "extractor": e.extractor,
                }
                for e in edges
                if e.label != "observed"
            ],
            "potential_risk_paths": risk_paths["paths"],
            "exploitability_confirmed": False,
            "raw_source_exported": False,
        }
    )
