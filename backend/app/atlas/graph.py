"""Knowledge graph core for Repository Intelligence & Atlas (WO-05).

Backed by NetworkX (MultiDiGraph) for graph traversal and SQLAlchemy (`AtlasNode`, `AtlasEdge`)
for tenant-isolated persistence. Enforces strict epistemic edge labels and provenance:
- Allowed edge labels: {"observed", "inferred", "contradicted", "not_verified"}
- Every edge carries non-empty provenance: source_file, line_range, extractor, revision, digest
- Inferred edges are NEVER promoted, returned, or serialized as observed
- All metadata is scrubbed at the boundary via redact_payload()
"""
from __future__ import annotations

from enum import StrEnum
from typing import Any, Iterable
from uuid import uuid4

import networkx as nx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy.orm import Session

from app.evidence.schemas import redact_evidence_text, redact_payload, sha256_hex
from app.models.atlas import AtlasEdge, AtlasNode
from app.models.models import RepositoryModel


class AtlasEdgeLabel(StrEnum):
    """Strict epistemic edge labels for the Atlas knowledge graph."""

    OBSERVED = "observed"
    INFERRED = "inferred"
    CONTRADICTED = "contradicted"
    NOT_VERIFIED = "not_verified"


class AtlasObservationModality(StrEnum):
    """Observation modality distinguishing static source from manifests, config, or runtime."""

    STATIC_SOURCE = "static_source"
    MANIFEST = "manifest"
    CONFIGURATION = "configuration"
    IMPORTED_ARTIFACT = "imported_artifact"
    RUNTIME_OBSERVED = "runtime_observed"
    INFERRED_STATIC = "inferred_static"


ONTOLOGY_VERSION: str = "wp06.v1"

VALID_EDGE_LABELS: frozenset[str] = frozenset(label.value for label in AtlasEdgeLabel)

# Canonical WP-06 node ontology (backward-compatible with WO-05 node types)
VALID_NODE_TYPES: frozenset[str] = frozenset({
    # Legacy WO-05 types preserved verbatim
    "repository",
    "language",
    "framework",
    "component",
    "source_file",
    "route",
    "db_model",
    "db_table",
    "auth_boundary",
    "dependency",
    "external_service",
    "personal_data",
    # Extended WP-06 ontology types (Task 03)
    "application",
    "source_revision",
    "package",
    "module",
    "service",
    "function",
    "api_endpoint",
    "api_handler",
    "auth_mechanism",
    "authz_mechanism",
    "database",
    "data_asset",
    "config_artifact",
    "deployment_artifact",
    "test_artifact",
    "security_finding",
    "engineering_diagnostic",
    "compliance_observation",
    "trust_boundary",
})

# Canonical WP-06 typed relationships (upper-case canonical + legacy lowercase WO-05 aliases)
CANONICAL_RELATION_TYPES: frozenset[str] = frozenset({
    "CONTAINS",
    "IMPORTS",
    "DEPENDS_ON",
    "DECLARES",
    "DEFINES",
    "ROUTES_TO",
    "CALLS",
    "READS_FROM",
    "WRITES_TO",
    "AUTHENTICATES_WITH",
    "AUTHORIZES_WITH",
    "PROCESSES_DATA",
    "REFERENCES",
    "DEPLOYED_WITH",
    "TESTED_BY",
    "AFFECTED_BY",
    "CORROBORATES",
    "CROSSES_BOUNDARY",
})

LEGACY_RELATION_TYPES: frozenset[str] = frozenset({
    "analysis_incomplete",
    "contains",
    "contradicts",
    "uses_language",
    "uses_framework",
    "uses_model",
    "written_in",
    "imports",
    "depends_on",
    "declares",
    "declares_dependency",
    "defines",
    "defines_model",
    "defines_route",
    "exposes",
    "implements",
    "routes_to",
    "calls",
    "reads_from",
    "writes_to",
    "reads_table",
    "writes_table",
    "maps_to_table",
    "persists_to",
    "potential_egress_to",
    "protected_by",
    "authenticates_with",
    "authorizes_with",
    "processes_data",
    "processes_pii",
    "handles_personal_data",
    "references",
    "rejected_untrusted_path",
    "rel",
    "calls_external",
    "deployed_with",
    "tested_by",
    "affected_by",
    "corroborates",
    "crosses_boundary",
    "flows_to",
})

VALID_RELATION_TYPES: frozenset[str] = CANONICAL_RELATION_TYPES | LEGACY_RELATION_TYPES


class AtlasGraphBudgets(BaseModel):
    """Explicit resource limits for bounded Atlas extraction and traversal (WP-06 Task 01 & 17)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_nodes: int = Field(default=5000, ge=10, le=50000)
    max_edges: int = Field(default=15000, ge=10, le=150000)
    max_traversal_depth: int = Field(default=6, ge=1, le=12)
    max_paths: int = Field(default=50, ge=1, le=200)
    max_neighbors: int = Field(default=100, ge=1, le=500)
    max_traversal_ms: int = Field(default=2000, ge=100, le=30000)


_INFERENCE_EXTRACTORS: frozenset[str] = frozenset({
    "graph_inference",
    "heuristic_inference",
    "cross_file_inference",
    "llm_inference",
    "swarm_model",
    "trust_boundary_inference",
    "static_dataflow_inference",
})


class AtlasProvenance(BaseModel):
    """Mandatory provenance attached to every Atlas node and edge."""

    model_config = ConfigDict(extra="forbid")

    source_file: str = Field(..., min_length=1, max_length=512)
    line_range: str = Field(..., min_length=1, max_length=64)
    extractor: str = Field(..., min_length=1, max_length=64)
    revision: str = Field(..., min_length=1, max_length=64)
    digest: str = Field(..., pattern=r"^[0-9a-f]{64}$")

    @field_validator("source_file")
    @classmethod
    def _validate_source_file(cls, value: str) -> str:
        cleaned = value.replace("\\", "/").strip()
        if not cleaned or "\x00" in cleaned:
            raise ValueError("Provenance source_file must be a non-empty valid path.")
        parts = [p for p in cleaned.split("/") if p]
        if ".." in parts:
            raise ValueError("Provenance source_file must not contain path traversal '..'.")
        return redact_evidence_text(cleaned)

    @field_validator("line_range", "extractor", "revision")
    @classmethod
    def _validate_nonempty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Provenance field cannot be empty.")
        return redact_evidence_text(cleaned)


class AtlasNodeData(BaseModel):
    """Validated Atlas graph node representation."""

    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(default_factory=lambda: str(uuid4()))
    node_key: str = Field(..., min_length=1, max_length=255)
    node_type: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=512)
    provenance: AtlasProvenance
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("node_type")
    @classmethod
    def _validate_node_type(cls, value: str) -> str:
        if value not in VALID_NODE_TYPES:
            raise ValueError(f"Unsupported Atlas node_type '{value}'.")
        return value

    @field_validator("name", "node_key")
    @classmethod
    def _redact_strings(cls, value: str) -> str:
        cleaned = redact_evidence_text(value).strip()
        if not cleaned:
            raise ValueError("Node identifier/name cannot be empty.")
        return cleaned

    @field_validator("metadata")
    @classmethod
    def _redact_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        return redact_payload(value)


class AtlasEdgeData(BaseModel):
    """Validated Atlas directed graph edge with strict label and provenance checks."""

    model_config = ConfigDict(extra="forbid")

    edge_id: str = Field(default_factory=lambda: str(uuid4()))
    source_key: str = Field(..., min_length=1, max_length=255)
    target_key: str = Field(..., min_length=1, max_length=255)
    relation_type: str = Field(..., min_length=1, max_length=64)
    label: AtlasEdgeLabel
    provenance: AtlasProvenance
    confidence: str = Field(default="HIGH", min_length=1, max_length=20)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def _redact_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        return redact_payload(value)

    @field_validator("relation_type")
    @classmethod
    def _validate_relation_type(cls, value: str) -> str:
        cleaned = value.strip()
        if cleaned not in VALID_RELATION_TYPES:
            raise ValueError(
                f"Unsupported Atlas relation_type '{cleaned}'; must be in canonical WP-06 ontology."
            )
        return cleaned

    @model_validator(mode="after")
    def _enforce_epistemic_integrity(self) -> "AtlasEdgeData":
        if self.label.value not in VALID_EDGE_LABELS:
            raise ValueError(f"Invalid Atlas edge label: {self.label}")
        # Prevent inferred, heuristic, or model-generated edges from ever masquerading as observed (WP-06A Task 04).
        origin = str(self.metadata.get("origin", "")).lower()
        modality = str(self.metadata.get("modality", "")).lower()
        ext_low = self.provenance.extractor.lower()
        is_inference_extractor = (
            self.provenance.extractor in _INFERENCE_EXTRACTORS
            or any(tok in ext_low for tok in ("inferred", "heuristic", "model", "llm", "swarm", "dataflow"))
        )
        if (
            is_inference_extractor
            or origin in ("inferred", "model", "llm", "heuristic")
            or modality == AtlasObservationModality.INFERRED_STATIC.value
            or self.metadata.get("is_inferred") is True
            or self.metadata.get("model_generated") is True
        ) and self.label == AtlasEdgeLabel.OBSERVED:
            raise ValueError("Inferred, heuristic, or model-generated edges must NEVER be labeled as 'observed'.")
        if (
            modality == AtlasObservationModality.RUNTIME_OBSERVED.value
            and self.label == AtlasEdgeLabel.OBSERVED
            and not (self.metadata.get("runtime_evidence_verified") is True and bool(self.metadata.get("runtime_evidence_id")))
        ):
            raise ValueError("Runtime-observed edges labeled 'observed' require verified runtime_evidence_id.")
        return self

    @property
    def is_observed(self) -> bool:
        return self.label == AtlasEdgeLabel.OBSERVED

    @property
    def is_inferred(self) -> bool:
        return self.label == AtlasEdgeLabel.INFERRED

    def to_serializable(self) -> dict[str, Any]:
        """Serialize edge with explicit epistemic flags that preserve inferred vs observed."""
        return {
            "edge_id": self.edge_id,
            "source_key": self.source_key,
            "target_key": self.target_key,
            "relation_type": self.relation_type,
            "label": self.label.value,
            "is_observed": self.label == AtlasEdgeLabel.OBSERVED,
            "is_inferred": self.label == AtlasEdgeLabel.INFERRED,
            "confidence": self.confidence,
            "provenance": self.provenance.model_dump(mode="json"),
            "metadata": redact_payload(self.metadata),
        }


class AtlasGraphError(ValueError):
    """Raised on Atlas graph invariant violations."""


class AtlasKnowledgeGraph:
    """In-memory NetworkX MultiDiGraph synchronized with tenant-scoped SQLAlchemy persistence."""

    def __init__(
        self,
        *,
        organization_id: str | None = None,
        project_id: str | None = None,
        repository_id: str | None = None,
        revision: str = "HEAD",
    ) -> None:
        self.organization_id = organization_id
        self.project_id = project_id
        self.repository_id = repository_id
        self.revision = revision
        self._graph = nx.MultiDiGraph()
        self._nodes: dict[str, AtlasNodeData] = {}
        self._edges: list[AtlasEdgeData] = []
        self._edge_keys: set[tuple[str, str, str, str, str, str]] = set()

    @property
    def nx_graph(self) -> nx.MultiDiGraph:
        return self._graph

    @property
    def nodes(self) -> dict[str, AtlasNodeData]:
        return dict(self._nodes)

    @property
    def edges(self) -> list[AtlasEdgeData]:
        return list(self._edges)

    def add_node(self, node: AtlasNodeData) -> AtlasNodeData:
        """Insert or merge metadata into a graph node by deterministic node_key."""
        if node.node_key in self._nodes:
            existing = self._nodes[node.node_key]
            merged_meta = redact_payload({**existing.metadata, **node.metadata})
            updated = existing.model_copy(update={"metadata": merged_meta})
            self._nodes[node.node_key] = updated
            self._graph.nodes[node.node_key].update(
                {
                    "node_id": updated.node_id,
                    "node_type": updated.node_type,
                    "name": updated.name,
                    "metadata": merged_meta,
                    "provenance": updated.provenance.model_dump(mode="json"),
                }
            )
            return updated

        self._nodes[node.node_key] = node
        self._graph.add_node(
            node.node_key,
            node_id=node.node_id,
            node_key=node.node_key,
            node_type=node.node_type,
            name=node.name,
            metadata=node.metadata,
            provenance=node.provenance.model_dump(mode="json"),
        )
        return node

    def add_edge(self, edge: AtlasEdgeData) -> AtlasEdgeData:
        """Add a directed edge after verifying endpoints, valid label, and provenance."""
        if edge.source_key not in self._nodes:
            raise AtlasGraphError(f"Missing source node '{edge.source_key}' for edge '{edge.relation_type}'.")
        if edge.target_key not in self._nodes:
            raise AtlasGraphError(f"Missing target node '{edge.target_key}' for edge '{edge.relation_type}'.")
        if edge.label.value not in VALID_EDGE_LABELS:
            raise AtlasGraphError(f"Invalid edge label '{edge.label}'.")

        dedupe_key = (
            edge.source_key,
            edge.target_key,
            edge.relation_type,
            edge.label.value,
            edge.provenance.source_file,
            edge.provenance.line_range,
        )
        if dedupe_key in self._edge_keys:
            return edge

        self._edge_keys.add(dedupe_key)
        self._edges.append(edge)
        nx_key = f"{edge.relation_type}:{edge.label.value}:{sha256_hex('|'.join(dedupe_key))[:12]}"
        self._graph.add_edge(
            edge.source_key,
            edge.target_key,
            key=nx_key,
            edge_id=edge.edge_id,
            relation_type=edge.relation_type,
            label=edge.label.value,
            is_observed=(edge.label == AtlasEdgeLabel.OBSERVED),
            is_inferred=(edge.label == AtlasEdgeLabel.INFERRED),
            confidence=edge.confidence,
            provenance=edge.provenance.model_dump(mode="json"),
            metadata=edge.metadata,
        )
        return edge

    def assert_invariants(self) -> None:
        """Verify all edges have valid labels, complete provenance, and no inferred->observed coercion."""
        for edge in self._edges:
            if edge.label.value not in VALID_EDGE_LABELS:
                raise AtlasGraphError(f"Edge {edge.edge_id} has invalid label '{edge.label}'.")
            if not (
                edge.provenance.source_file
                and edge.provenance.line_range
                and edge.provenance.extractor
                and edge.provenance.revision
                and edge.provenance.digest
            ):
                raise AtlasGraphError(f"Edge {edge.edge_id} is missing required provenance fields.")
            if edge.provenance.extractor in _INFERENCE_EXTRACTORS and edge.label == AtlasEdgeLabel.OBSERVED:
                raise AtlasGraphError(f"Inferred edge {edge.edge_id} was illegally labeled 'observed'.")

    def to_dict(
        self,
        *,
        include_inferred: bool = True,
        label_filter: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """Serialize the graph deterministically while preserving epistemic distinctions."""
        self.assert_invariants()
        allowed_labels = set(label_filter) if label_filter is not None else set(VALID_EDGE_LABELS)
        if not include_inferred:
            allowed_labels.discard(AtlasEdgeLabel.INFERRED.value)

        nodes_out = [
            {
                "node_id": n.node_id,
                "node_key": n.node_key,
                "node_type": n.node_type,
                "name": n.name,
                "provenance": n.provenance.model_dump(mode="json"),
                "metadata": redact_payload(n.metadata),
            }
            for n in sorted(self._nodes.values(), key=lambda x: (x.node_type, x.node_key))
        ]
        edges_out = [
            e.to_serializable()
            for e in sorted(
                self._edges,
                key=lambda x: (x.source_key, x.target_key, x.relation_type, x.label.value, x.provenance.source_file),
            )
            if e.label.value in allowed_labels
        ]
        label_counts = {lbl: 0 for lbl in sorted(VALID_EDGE_LABELS)}
        for e in edges_out:
            label_counts[e["label"]] = label_counts.get(e["label"], 0) + 1

        node_type_counts: dict[str, int] = {}
        for n in nodes_out:
            nt = n["node_type"]
            node_type_counts[nt] = node_type_counts.get(nt, 0) + 1

        return {
            "organization_id": self.organization_id,
            "project_id": self.project_id,
            "repository_id": self.repository_id,
            "revision": self.revision,
            "nodes": nodes_out,
            "edges": edges_out,
            "summary": {
                "node_count": len(nodes_out),
                "edge_count": len(edges_out),
                "edge_labels": label_counts,
                "node_types": node_type_counts,
            },
        }

    def persist_to_db(
        self,
        db: Session,
        *,
        organization_id: str,
        project_id: str,
        repository_id: str | None = None,
        replace_existing: bool = True,
        commit: bool = True,
    ) -> tuple[int, int]:
        """Persist graph nodes and edges to SQLAlchemy strictly scoped to (organization_id, project_id)."""
        if not organization_id or not project_id:
            raise AtlasGraphError("organization_id and project_id are required to persist Atlas graph.")
        if repository_id is not None:
            repo = db.query(RepositoryModel).filter(RepositoryModel.id == repository_id).first()
            if repo is None or repo.organization_id != organization_id or repo.project_id != project_id:
                raise AtlasGraphError("Repository does not belong to the target organization/project.")

        self.assert_invariants()
        self.organization_id = organization_id
        self.project_id = project_id
        self.repository_id = repository_id

        if replace_existing:
            edge_q = db.query(AtlasEdge).filter(
                AtlasEdge.organization_id == organization_id,
                AtlasEdge.project_id == project_id,
            )
            node_q = db.query(AtlasNode).filter(
                AtlasNode.organization_id == organization_id,
                AtlasNode.project_id == project_id,
            )
            if repository_id is not None:
                edge_q = edge_q.filter(AtlasEdge.repository_id == repository_id)
                node_q = node_q.filter(AtlasNode.repository_id == repository_id)
            edge_q.delete(synchronize_session=False)
            node_q.delete(synchronize_session=False)
            db.flush()

        key_to_db_id: dict[str, str] = {}
        nodes_written = 0
        for node in self._nodes.values():
            db_node = AtlasNode(
                id=node.node_id,
                organization_id=organization_id,
                project_id=project_id,
                repository_id=repository_id,
                node_key=node.node_key,
                node_type=node.node_type,
                name=node.name,
                revision=node.provenance.revision,
                source_file=node.provenance.source_file,
                line_range=node.provenance.line_range,
                extractor=node.provenance.extractor,
                digest=node.provenance.digest,
                metadata_json=redact_payload(node.metadata),
            )
            db.add(db_node)
            key_to_db_id[node.node_key] = node.node_id
            nodes_written += 1

        db.flush()

        edges_written = 0
        for edge in self._edges:
            db_edge = AtlasEdge(
                id=edge.edge_id,
                organization_id=organization_id,
                project_id=project_id,
                repository_id=repository_id,
                source_node_id=key_to_db_id[edge.source_key],
                target_node_id=key_to_db_id[edge.target_key],
                relation_type=edge.relation_type,
                label=edge.label.value,
                source_file=edge.provenance.source_file,
                line_range=edge.provenance.line_range,
                extractor=edge.provenance.extractor,
                revision=edge.provenance.revision,
                digest=edge.provenance.digest,
                confidence=edge.confidence,
                metadata_json=redact_payload(edge.metadata),
            )
            db.add(db_edge)
            edges_written += 1

        if commit:
            db.commit()
        else:
            db.flush()
        return nodes_written, edges_written

    @classmethod
    def load_from_db(
        cls,
        db: Session,
        *,
        organization_id: str,
        project_id: str,
        repository_id: str | None = None,
        include_inferred: bool = True,
    ) -> "AtlasKnowledgeGraph":
        """Reconstruct a tenant-scoped AtlasKnowledgeGraph from persisted SQLAlchemy rows."""
        if not organization_id or not project_id:
            raise AtlasGraphError("organization_id and project_id are required to load Atlas graph.")

        node_q = db.query(AtlasNode).filter(
            AtlasNode.organization_id == organization_id,
            AtlasNode.project_id == project_id,
        )
        edge_q = db.query(AtlasEdge).filter(
            AtlasEdge.organization_id == organization_id,
            AtlasEdge.project_id == project_id,
        )
        if repository_id is not None:
            node_q = node_q.filter(AtlasNode.repository_id == repository_id)
            edge_q = edge_q.filter(AtlasEdge.repository_id == repository_id)
        if not include_inferred:
            edge_q = edge_q.filter(AtlasEdge.label != AtlasEdgeLabel.INFERRED.value)

        db_nodes = node_q.all()
        db_edges = edge_q.all()

        revision = db_nodes[0].revision if db_nodes else "HEAD"
        graph = cls(
            organization_id=organization_id,
            project_id=project_id,
            repository_id=repository_id,
            revision=revision,
        )
        id_to_key: dict[str, str] = {}
        for row in db_nodes:
            id_to_key[row.id] = row.node_key
            graph.add_node(
                AtlasNodeData(
                    node_id=row.id,
                    node_key=row.node_key,
                    node_type=row.node_type,
                    name=row.name,
                    provenance=AtlasProvenance(
                        source_file=row.source_file or ".",
                        line_range=row.line_range or "1-1",
                        extractor=row.extractor,
                        revision=row.revision,
                        digest=row.digest,
                    ),
                    metadata=row.metadata_json or {},
                )
            )

        for row in db_edges:
            src_key = id_to_key.get(row.source_node_id)
            dst_key = id_to_key.get(row.target_node_id)
            if not src_key or not dst_key:
                continue
            graph.add_edge(
                AtlasEdgeData(
                    edge_id=row.id,
                    source_key=src_key,
                    target_key=dst_key,
                    relation_type=row.relation_type,
                    label=AtlasEdgeLabel(row.label),
                    provenance=AtlasProvenance(
                        source_file=row.source_file,
                        line_range=row.line_range,
                        extractor=row.extractor,
                        revision=row.revision,
                        digest=row.digest,
                    ),
                    confidence=row.confidence,
                    metadata=row.metadata_json or {},
                )
            )
        return graph
