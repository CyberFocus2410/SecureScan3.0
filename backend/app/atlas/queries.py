"""Tenant-scoped Atlas knowledge graph query engine (WO-05).

All queries enforce central default-deny RBAC via `require_authorized`
(`app.authorization.engine`) and strictly scope database reads to the verified
`(organization_id, project_id)` boundary.

Epistemic integrity rules:
- Edge labels (`observed`, `inferred`, `contradicted`, `not_verified`) are preserved verbatim.
- Any path containing an `inferred` edge is classified as `inferred`, NEVER `observed`.
"""
from __future__ import annotations

from typing import Any, Iterable

import networkx as nx
from sqlalchemy.orm import Session

from app.atlas.graph import AtlasEdgeLabel, AtlasKnowledgeGraph, VALID_EDGE_LABELS
from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import (
    AuthenticatedPrincipal,
    AuthorizationDecision,
    AuthorizationRequest,
)
from app.authorization.permissions import Permission


def _authorize_atlas_query(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    resource_id: str | None = None,
    permission: Permission = Permission.REPOSITORY_READ,
    not_found_on_deny: bool = True,
    delegated_permissions: frozenset[Permission] | None = None,
    delegator_user_id: str | None = None,
) -> AuthorizationDecision:
    """Enforce central default-deny RBAC for all Atlas graph queries."""
    if principal is None:
        decision = AuthorizationDecision(
            allowed=False,
            permission=permission,
            reason="Authentication required for Atlas graph access.",
            principal_id="anonymous",
            organization_id=organization_id,
            project_id=project_id,
            resource_type="atlas_graph",
            resource_id=resource_id or project_id,
            reason_code="PRINCIPAL_MISSING",
        )
        raise AuthorizationDeniedError(decision, status_code=404 if not_found_on_deny else 403)

    return require_authorized(
        db,
        AuthorizationRequest(
            principal=principal,
            permission=permission,
            organization_id=organization_id,
            project_id=project_id,
            resource_type="atlas_graph",
            resource_id=resource_id or project_id,
            delegated_permissions=delegated_permissions,
            delegator_user_id=delegator_user_id,
        ),
        not_found_on_deny=not_found_on_deny,
    )


def _resolve_target_node_keys(graph: AtlasKnowledgeGraph, needle: str) -> list[str]:
    """Resolve an exact node_key, node_id, file path, dependency name, or route string within the tenant graph."""
    if not needle:
        return []
    if needle in graph.nodes:
        return [needle]
    matches: list[str] = []
    needle_low = needle.lower()
    for nkey, ndata in graph.nodes.items():
        if ndata.node_id == needle or ndata.name.lower() == needle_low:
            matches.append(nkey)
        elif nkey.endswith(f":{needle}") or nkey.endswith(f":{needle_low}"):
            matches.append(nkey)
    return sorted(set(matches))


def _path_epistemic_label(edge_labels: Iterable[str]) -> str:
    labels = set(edge_labels)
    if AtlasEdgeLabel.CONTRADICTED.value in labels:
        return AtlasEdgeLabel.CONTRADICTED.value
    if AtlasEdgeLabel.NOT_VERIFIED.value in labels:
        return AtlasEdgeLabel.NOT_VERIFIED.value
    if AtlasEdgeLabel.INFERRED.value in labels:
        return AtlasEdgeLabel.INFERRED.value
    return AtlasEdgeLabel.OBSERVED.value


def _serialize_edge_from_nx(u: str, v: str, attrs: dict[str, Any]) -> dict[str, Any]:
    label = str(attrs["label"])
    return {
        "edge_id": attrs.get("edge_id"),
        "source_key": u,
        "target_key": v,
        "relation_type": attrs.get("relation_type"),
        "label": label,
        "is_observed": label == AtlasEdgeLabel.OBSERVED.value,
        "is_inferred": label == AtlasEdgeLabel.INFERRED.value,
        "confidence": attrs.get("confidence", "HIGH"),
        "provenance": attrs.get("provenance", {}),
    }


def _traverse_paths(
    nx_graph: nx.MultiDiGraph,
    start_keys: list[str],
    *,
    reverse: bool,
    max_depth: int,
    include_inferred: bool,
) -> list[dict[str, Any]]:
    """Bounded BFS/DFS path discovery preserving multi-edge epistemic labels and provenance."""
    view = nx_graph.reverse(copy=False) if reverse else nx_graph
    paths_out: list[dict[str, Any]] = []

    def _dfs(current: str, depth: int, visited: set[str], edge_chain: list[dict[str, Any]]) -> None:
        if depth >= max_depth:
            return
        for neighbor in sorted(view.neighbors(current)):
            if neighbor in visited:
                continue
            edge_dict = view.get_edge_data(current, neighbor) or {}
            for _, attrs in sorted(edge_dict.items(), key=lambda kv: str(kv[0])):
                lbl = str(attrs.get("label", ""))
                if lbl not in VALID_EDGE_LABELS:
                    continue
                if not include_inferred and lbl == AtlasEdgeLabel.INFERRED.value:
                    continue
                u, v = (neighbor, current) if reverse else (current, neighbor)
                serialized = _serialize_edge_from_nx(u, v, attrs)
                next_chain = [*edge_chain, serialized]
                path_label = _path_epistemic_label(e["label"] for e in next_chain)
                paths_out.append(
                    {
                        "target_node_key": neighbor,
                        "path_length": len(next_chain),
                        "path_label": path_label,
                        "is_observed": path_label == AtlasEdgeLabel.OBSERVED.value,
                        "has_inferred_hop": any(e["label"] == AtlasEdgeLabel.INFERRED.value for e in next_chain),
                        "edges": next_chain,
                    }
                )
                _dfs(neighbor, depth + 1, visited | {neighbor}, next_chain)

    for sk in start_keys:
        if sk in view:
            _dfs(sk, 0, {sk}, [])
    return paths_out


def list_graph_for_project(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    repository_id: str | None = None,
    include_inferred: bool = True,
    label_filter: Iterable[str] | None = None,
    not_found_on_deny: bool = True,
    delegated_permissions: frozenset[Permission] | None = None,
    delegator_user_id: str | None = None,
) -> dict[str, Any]:
    """Return the full tenant-scoped Atlas knowledge graph for a project."""
    _authorize_atlas_query(
        db,
        principal=principal,
        organization_id=organization_id,
        project_id=project_id,
        resource_id=repository_id or project_id,
        not_found_on_deny=not_found_on_deny,
        delegated_permissions=delegated_permissions,
        delegator_user_id=delegator_user_id,
    )
    graph = AtlasKnowledgeGraph.load_from_db(
        db,
        organization_id=organization_id,
        project_id=project_id,
        repository_id=repository_id,
        include_inferred=include_inferred,
    )
    return graph.to_dict(include_inferred=include_inferred, label_filter=label_filter)


def affected_components(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    target: str,
    repository_id: str | None = None,
    include_inferred: bool = True,
    max_depth: int = 5,
    not_found_on_deny: bool = True,
    delegated_permissions: frozenset[Permission] | None = None,
    delegator_user_id: str | None = None,
) -> dict[str, Any]:
    """Identify components, routes, and data flows affected by a source file, node, or dependency."""
    _authorize_atlas_query(
        db,
        principal=principal,
        organization_id=organization_id,
        project_id=project_id,
        resource_id=target,
        not_found_on_deny=not_found_on_deny,
        delegated_permissions=delegated_permissions,
        delegator_user_id=delegator_user_id,
    )
    graph = AtlasKnowledgeGraph.load_from_db(
        db,
        organization_id=organization_id,
        project_id=project_id,
        repository_id=repository_id,
        include_inferred=include_inferred,
    )
    start_keys = _resolve_target_node_keys(graph, target)
    if not start_keys:
        return {
            "organization_id": organization_id,
            "project_id": project_id,
            "target": target,
            "matched_nodes": [],
            "affected_components": [],
            "affected_routes": [],
            "affected_nodes": [],
            "paths": [],
        }

    # Walk impact with full prefix chain preservation so an inferred hop anywhere on a path
    # keeps the entire composite path labeled as inferred (never promoted to observed).
    fwd_paths = _traverse_paths(
        graph.nx_graph,
        start_keys,
        reverse=False,
        max_depth=max_depth,
        include_inferred=include_inferred,
    )
    prefix_by_node: dict[str, list[dict[str, Any]]] = {sk: [] for sk in start_keys}
    for p in fwd_paths:
        nk = p["target_node_key"]
        ndata = graph.nodes.get(nk)
        if ndata and ndata.node_type in ("db_model", "db_table", "source_file"):
            if nk not in prefix_by_node or (p["is_observed"] and any(e["label"] != "observed" for e in prefix_by_node[nk])):
                prefix_by_node[nk] = p["edges"]

    rev_paths: list[dict[str, Any]] = []
    for seed_key, prefix_edges in prefix_by_node.items():
        if len(prefix_edges) >= max_depth:
            continue
        sub_rev = _traverse_paths(
            graph.nx_graph,
            [seed_key],
            reverse=True,
            max_depth=max(1, max_depth - len(prefix_edges)),
            include_inferred=include_inferred,
        )
        for sp in sub_rev:
            combined_edges = [*prefix_edges, *sp["edges"]]
            combined_label = _path_epistemic_label(e["label"] for e in combined_edges)
            rev_paths.append(
                {
                    "target_node_key": sp["target_node_key"],
                    "path_length": len(combined_edges),
                    "path_label": combined_label,
                    "is_observed": combined_label == AtlasEdgeLabel.OBSERVED.value,
                    "has_inferred_hop": any(e["label"] == AtlasEdgeLabel.INFERRED.value for e in combined_edges),
                    "edges": combined_edges,
                }
            )

    consumer_prefix: dict[str, list[dict[str, Any]]] = {}
    for p in rev_paths:
        nk = p["target_node_key"]
        ndata = graph.nodes.get(nk)
        if ndata and ndata.node_type in ("source_file", "component"):
            if nk not in consumer_prefix or (p["is_observed"] and any(e["label"] != "observed" for e in consumer_prefix[nk])):
                consumer_prefix[nk] = p["edges"]

    filtered_consumer_paths: list[dict[str, Any]] = []
    for c_seed, c_prefix in consumer_prefix.items():
        sub_fwd = _traverse_paths(
            graph.nx_graph,
            [c_seed],
            reverse=False,
            max_depth=2,
            include_inferred=include_inferred,
        )
        for sp in sub_fwd:
            ndata = graph.nodes.get(sp["target_node_key"])
            if ndata and ndata.node_type in ("component", "route", "personal_data", "external_service"):
                combined_edges = [*c_prefix, *sp["edges"]]
                combined_label = _path_epistemic_label(e["label"] for e in combined_edges)
                filtered_consumer_paths.append(
                    {
                        "target_node_key": sp["target_node_key"],
                        "path_length": len(combined_edges),
                        "path_label": combined_label,
                        "is_observed": combined_label == AtlasEdgeLabel.OBSERVED.value,
                        "has_inferred_hop": any(e["label"] == AtlasEdgeLabel.INFERRED.value for e in combined_edges),
                        "edges": combined_edges,
                    }
                )
    all_paths = fwd_paths + rev_paths + filtered_consumer_paths

    affected_by_key: dict[str, dict[str, Any]] = {}
    for p in all_paths:
        nkey = p["target_node_key"]
        ndata = graph.nodes.get(nkey)
        if ndata is None:
            continue
        existing = affected_by_key.get(nkey)
        if existing is None:
            affected_by_key[nkey] = {
                "node_key": nkey,
                "node_type": ndata.node_type,
                "name": ndata.name,
                "best_path_label": p["path_label"],
                "is_observed": p["is_observed"],
                "min_depth": p["path_length"],
            }
        else:
            existing["min_depth"] = min(existing["min_depth"], p["path_length"])
            if p["is_observed"]:
                existing["best_path_label"] = AtlasEdgeLabel.OBSERVED.value
                existing["is_observed"] = True

    affected_list = sorted(affected_by_key.values(), key=lambda x: (x["min_depth"], x["node_key"]))
    return {
        "organization_id": organization_id,
        "project_id": project_id,
        "target": target,
        "matched_nodes": start_keys,
        "affected_components": [n for n in affected_list if n["node_type"] == "component"],
        "affected_routes": [n for n in affected_list if n["node_type"] == "route"],
        "affected_nodes": affected_list,
        "paths": all_paths,
    }


def dependency_impact(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    dependency: str,
    repository_id: str | None = None,
    include_inferred: bool = True,
    max_depth: int = 5,
    not_found_on_deny: bool = True,
    delegated_permissions: frozenset[Permission] | None = None,
    delegator_user_id: str | None = None,
) -> dict[str, Any]:
    """Trace all files, components, routes, and external flows impacted by a dependency."""
    _authorize_atlas_query(
        db,
        principal=principal,
        organization_id=organization_id,
        project_id=project_id,
        resource_id=dependency,
        not_found_on_deny=not_found_on_deny,
        delegated_permissions=delegated_permissions,
        delegator_user_id=delegator_user_id,
    )
    graph = AtlasKnowledgeGraph.load_from_db(
        db,
        organization_id=organization_id,
        project_id=project_id,
        repository_id=repository_id,
        include_inferred=include_inferred,
    )
    dep_low = dependency.lower()
    matched = [
        nkey
        for nkey, ndata in graph.nodes.items()
        if nkey == dependency
        or nkey == f"dep:pypi:{dep_low}"
        or nkey == f"dep:npm:{dep_low}"
        or ndata.metadata.get("package", "").lower() == dep_low
        or ndata.name.lower().startswith(f"{dep_low}@")
        or (ndata.node_type == "component" and ndata.name.lower() == dep_low)
    ]
    matched = sorted(set(matched))
    if not matched:
        return {
            "organization_id": organization_id,
            "project_id": project_id,
            "dependency": dependency,
            "matched_nodes": [],
            "impacted_nodes": [],
            "observed_only_count": 0,
            "inferred_count": 0,
            "paths": [],
        }

    # Reverse walk from dependency -> declaring files/repos/components -> dependents
    rev_paths = _traverse_paths(
        graph.nx_graph,
        matched,
        reverse=True,
        max_depth=max_depth,
        include_inferred=include_inferred,
    )
    impacted_map: dict[str, dict[str, Any]] = {}
    for p in rev_paths:
        nkey = p["target_node_key"]
        ndata = graph.nodes.get(nkey)
        if ndata is None:
            continue
        prev = impacted_map.get(nkey)
        if prev is None:
            impacted_map[nkey] = {
                "node_key": nkey,
                "node_type": ndata.node_type,
                "name": ndata.name,
                "path_label": p["path_label"],
                "is_observed": p["is_observed"],
                "has_inferred_hop": p["has_inferred_hop"],
                "distance": p["path_length"],
            }
        else:
            prev["distance"] = min(prev["distance"], p["path_length"])
            if p["is_observed"]:
                prev["path_label"] = AtlasEdgeLabel.OBSERVED.value
                prev["is_observed"] = True
                prev["has_inferred_hop"] = False

    impacted_nodes = sorted(impacted_map.values(), key=lambda x: (x["distance"], x["node_key"]))
    return {
        "organization_id": organization_id,
        "project_id": project_id,
        "dependency": dependency,
        "matched_nodes": matched,
        "impacted_nodes": impacted_nodes,
        "observed_only_count": sum(1 for n in impacted_nodes if n["is_observed"]),
        "inferred_count": sum(1 for n in impacted_nodes if n["path_label"] == AtlasEdgeLabel.INFERRED.value),
        "paths": rev_paths,
    }


def root_cause_paths(
    db: Session,
    *,
    principal: AuthenticatedPrincipal | None,
    organization_id: str,
    project_id: str,
    symptom_node: str,
    repository_id: str | None = None,
    include_inferred: bool = True,
    max_depth: int = 6,
    not_found_on_deny: bool = True,
    delegated_permissions: frozenset[Permission] | None = None,
    delegator_user_id: str | None = None,
) -> dict[str, Any]:
    """Discover upstream root-cause paths leading to a route, PII node, external service, or component."""
    _authorize_atlas_query(
        db,
        principal=principal,
        organization_id=organization_id,
        project_id=project_id,
        resource_id=symptom_node,
        not_found_on_deny=not_found_on_deny,
        delegated_permissions=delegated_permissions,
        delegator_user_id=delegator_user_id,
    )
    graph = AtlasKnowledgeGraph.load_from_db(
        db,
        organization_id=organization_id,
        project_id=project_id,
        repository_id=repository_id,
        include_inferred=include_inferred,
    )
    start_keys = _resolve_target_node_keys(graph, symptom_node)
    if not start_keys:
        return {
            "organization_id": organization_id,
            "project_id": project_id,
            "symptom_node": symptom_node,
            "matched_nodes": [],
            "paths": [],
        }

    # Walk incoming edges backwards to find upstream source files, components, models, and dependencies
    upstream_paths = _traverse_paths(
        graph.nx_graph,
        start_keys,
        reverse=True,
        max_depth=max_depth,
        include_inferred=include_inferred,
    )
    # Also include outgoing edges to auth_boundaries / contradictions / DB tables for root cause context
    context_paths = _traverse_paths(
        graph.nx_graph,
        start_keys,
        reverse=False,
        max_depth=min(2, max_depth),
        include_inferred=include_inferred,
    )
    formatted_paths: list[dict[str, Any]] = []
    for direction, raw_list in (("upstream", upstream_paths), ("downstream_context", context_paths)):
        for p in raw_list:
            target_data = graph.nodes.get(p["target_node_key"])
            formatted_paths.append(
                {
                    "direction": direction,
                    "root_node_key": p["target_node_key"],
                    "root_node_type": target_data.node_type if target_data else "unknown",
                    "root_node_name": target_data.name if target_data else p["target_node_key"],
                    "path_length": p["path_length"],
                    "path_label": p["path_label"],
                    "is_observed": p["is_observed"],
                    "has_inferred_hop": p["has_inferred_hop"],
                    "edges": p["edges"],
                }
            )

    return {
        "organization_id": organization_id,
        "project_id": project_id,
        "symptom_node": symptom_node,
        "matched_nodes": start_keys,
        "paths": formatted_paths,
    }
