"""SQLAlchemy ORM models for Repository Intelligence & Atlas (WO-05, Migration 016)."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    JSON,
    String,
    UniqueConstraint,
)

from app.core.db import Base
from app.models.models import generate_uuid


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AtlasNode(Base):
    """Persisted knowledge graph node scoped strictly to an organization and project."""

    __tablename__ = "atlas_nodes"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "project_id",
            "node_key",
            name="uq_atlas_nodes_tenant_node_key",
        ),
        CheckConstraint(
            "node_key <> '' AND node_type <> '' AND name <> '' AND extractor <> '' AND revision <> '' AND digest <> ''",
            name="ck_atlas_nodes_nonempty",
        ),
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_atlas_nodes_project_org",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    repository_id = Column(
        String(36),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    node_key = Column(String(255), nullable=False, index=True)
    node_type = Column(String(64), nullable=False, index=True)
    name = Column(String(512), nullable=False)
    revision = Column(String(64), nullable=False, default="HEAD")
    source_file = Column(String(512), nullable=True)
    line_range = Column(String(64), nullable=True)
    extractor = Column(String(64), nullable=False)
    digest = Column(String(64), nullable=False)
    metadata_json = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, default=_utc_now_naive, nullable=False)
    updated_at = Column(DateTime, default=_utc_now_naive, onupdate=_utc_now_naive, nullable=False)


class AtlasEdge(Base):
    """Persisted directed knowledge graph edge with strict label and provenance invariants."""

    __tablename__ = "atlas_edges"
    __table_args__ = (
        CheckConstraint(
            "label IN ('observed', 'inferred', 'contradicted', 'not_verified')",
            name="ck_atlas_edges_label",
        ),
        CheckConstraint(
            "source_file <> '' AND line_range <> '' AND extractor <> '' AND revision <> '' AND digest <> ''",
            name="ck_atlas_edges_provenance_nonempty",
        ),
        UniqueConstraint(
            "organization_id",
            "project_id",
            "source_node_id",
            "target_node_id",
            "relation_type",
            "label",
            "source_file",
            "line_range",
            name="uq_atlas_edges_unique_provenance_edge",
        ),
        ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_atlas_edges_project_org",
        ),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    organization_id = Column(String(36), nullable=False, index=True)
    project_id = Column(String(36), nullable=False, index=True)
    repository_id = Column(
        String(36),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    source_node_id = Column(
        String(36),
        ForeignKey("atlas_nodes.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_node_id = Column(
        String(36),
        ForeignKey("atlas_nodes.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    relation_type = Column(String(64), nullable=False, index=True)
    label = Column(String(32), nullable=False, index=True)
    source_file = Column(String(512), nullable=False)
    line_range = Column(String(64), nullable=False)
    extractor = Column(String(64), nullable=False)
    revision = Column(String(64), nullable=False)
    digest = Column(String(64), nullable=False)
    confidence = Column(String(20), nullable=False, default="HIGH")
    metadata_json = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, default=_utc_now_naive, nullable=False)
