"""Add Repository Intelligence & Atlas tables (atlas_nodes, atlas_edges)."""
from alembic import op
import sqlalchemy as sa


revision = "016_repo_intelligence_atlas"
down_revision = "015_universal_evidence_engine"
branch_labels = None
depends_on = None

_NEW_TABLES = (
    "atlas_edges",
    "atlas_nodes",
)


def upgrade():
    op.create_table(
        "atlas_nodes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("repository_id", sa.String(length=36), nullable=True),
        sa.Column("node_key", sa.String(length=255), nullable=False),
        sa.Column("node_type", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=512), nullable=False),
        sa.Column("revision", sa.String(length=64), nullable=False),
        sa.Column("source_file", sa.String(length=512), nullable=True),
        sa.Column("line_range", sa.String(length=64), nullable=True),
        sa.Column("extractor", sa.String(length=64), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "node_key <> '' AND node_type <> '' AND name <> '' AND extractor <> '' AND revision <> '' AND digest <> ''",
            name="ck_atlas_nodes_nonempty",
        ),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_atlas_nodes_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "project_id", "node_key", name="uq_atlas_nodes_tenant_node_key"),
    )
    op.create_index("ix_atlas_nodes_organization_id", "atlas_nodes", ["organization_id"], unique=False)
    op.create_index("ix_atlas_nodes_project_id", "atlas_nodes", ["project_id"], unique=False)
    op.create_index("ix_atlas_nodes_repository_id", "atlas_nodes", ["repository_id"], unique=False)
    op.create_index("ix_atlas_nodes_node_key", "atlas_nodes", ["node_key"], unique=False)
    op.create_index("ix_atlas_nodes_node_type", "atlas_nodes", ["node_type"], unique=False)

    op.create_table(
        "atlas_edges",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("repository_id", sa.String(length=36), nullable=True),
        sa.Column("source_node_id", sa.String(length=36), nullable=False),
        sa.Column("target_node_id", sa.String(length=36), nullable=False),
        sa.Column("relation_type", sa.String(length=64), nullable=False),
        sa.Column("label", sa.String(length=32), nullable=False),
        sa.Column("source_file", sa.String(length=512), nullable=False),
        sa.Column("line_range", sa.String(length=64), nullable=False),
        sa.Column("extractor", sa.String(length=64), nullable=False),
        sa.Column("revision", sa.String(length=64), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("confidence", sa.String(length=20), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "label IN ('observed', 'inferred', 'contradicted', 'not_verified')",
            name="ck_atlas_edges_label",
        ),
        sa.CheckConstraint(
            "source_file <> '' AND line_range <> '' AND extractor <> '' AND revision <> '' AND digest <> ''",
            name="ck_atlas_edges_provenance_nonempty",
        ),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_node_id"], ["atlas_nodes.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_node_id"], ["atlas_nodes.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["project_id", "organization_id"],
            ["projects.id", "projects.organization_id"],
            ondelete="RESTRICT",
            name="fk_atlas_edges_project_org",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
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
    )
    op.create_index("ix_atlas_edges_organization_id", "atlas_edges", ["organization_id"], unique=False)
    op.create_index("ix_atlas_edges_project_id", "atlas_edges", ["project_id"], unique=False)
    op.create_index("ix_atlas_edges_repository_id", "atlas_edges", ["repository_id"], unique=False)
    op.create_index("ix_atlas_edges_source_node_id", "atlas_edges", ["source_node_id"], unique=False)
    op.create_index("ix_atlas_edges_target_node_id", "atlas_edges", ["target_node_id"], unique=False)
    op.create_index("ix_atlas_edges_relation_type", "atlas_edges", ["relation_type"], unique=False)
    op.create_index("ix_atlas_edges_label", "atlas_edges", ["label"], unique=False)


def downgrade():
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        for table in _NEW_TABLES:
            connection.execute(sa.text(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
    for table in _NEW_TABLES:
        if connection.execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first():
            raise RuntimeError(f"Downgrade would discard populated records in {table}")

    op.drop_index("ix_atlas_edges_label", table_name="atlas_edges")
    op.drop_index("ix_atlas_edges_relation_type", table_name="atlas_edges")
    op.drop_index("ix_atlas_edges_target_node_id", table_name="atlas_edges")
    op.drop_index("ix_atlas_edges_source_node_id", table_name="atlas_edges")
    op.drop_index("ix_atlas_edges_repository_id", table_name="atlas_edges")
    op.drop_index("ix_atlas_edges_project_id", table_name="atlas_edges")
    op.drop_index("ix_atlas_edges_organization_id", table_name="atlas_edges")
    op.drop_table("atlas_edges")

    op.drop_index("ix_atlas_nodes_node_type", table_name="atlas_nodes")
    op.drop_index("ix_atlas_nodes_node_key", table_name="atlas_nodes")
    op.drop_index("ix_atlas_nodes_repository_id", table_name="atlas_nodes")
    op.drop_index("ix_atlas_nodes_project_id", table_name="atlas_nodes")
    op.drop_index("ix_atlas_nodes_organization_id", table_name="atlas_nodes")
    op.drop_table("atlas_nodes")
