"""Add centralized authenticated sessions and session audit event tables."""
from alembic import op
import sqlalchemy as sa


revision = "012_authenticated_sessions"
down_revision = "011_oidc_auth_transactions"
branch_labels = None
depends_on = None


_SESSION_TABLES = ("session_audit_events", "authenticated_sessions")


def upgrade():
    op.create_table(
        "authenticated_sessions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("credential_hash", sa.String(length=64), nullable=False),
        sa.Column("csrf_token_hash", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("auth_provider", sa.String(length=64), nullable=False),
        sa.Column("issuer", sa.String(length=512), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("rotation_count", sa.Integer(), nullable=False),
        sa.Column("last_rotated_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("last_activity_at", sa.DateTime(), nullable=False),
        sa.Column("idle_expires_at", sa.DateTime(), nullable=False),
        sa.Column("absolute_expires_at", sa.DateTime(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.Column("revocation_reason", sa.String(length=255), nullable=True),
        sa.CheckConstraint(
            "status IN ('ACTIVE', 'REVOKED', 'EXPIRED')",
            name="ck_authenticated_sessions_status",
        ),
        sa.CheckConstraint(
            "credential_hash <> '' AND csrf_token_hash <> ''",
            name="ck_authenticated_sessions_nonempty",
        ),
        sa.CheckConstraint(
            "rotation_count >= 0",
            name="ck_authenticated_sessions_rotation_count",
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_authenticated_sessions_user_id",
        "authenticated_sessions",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_authenticated_sessions_credential_hash",
        "authenticated_sessions",
        ["credential_hash"],
        unique=True,
    )
    op.create_index(
        "ix_authenticated_sessions_idle_expires_at",
        "authenticated_sessions",
        ["idle_expires_at"],
        unique=False,
    )
    op.create_index(
        "ix_authenticated_sessions_absolute_expires_at",
        "authenticated_sessions",
        ["absolute_expires_at"],
        unique=False,
    )

    op.create_table(
        "session_audit_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("session_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "event_type IN ('ISSUED', 'RENEWED', 'EXPIRED', 'REVOKED', 'LOGOUT', 'REJECTED')",
            name="ck_session_audit_events_type",
        ),
        sa.ForeignKeyConstraint(["session_id"], ["authenticated_sessions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_session_audit_events_session_id",
        "session_audit_events",
        ["session_id"],
        unique=False,
    )
    op.create_index(
        "ix_session_audit_events_user_id",
        "session_audit_events",
        ["user_id"],
        unique=False,
    )


def downgrade():
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        for table_name in _SESSION_TABLES:
            connection.execute(sa.text(f"LOCK TABLE {table_name} IN ACCESS EXCLUSIVE MODE"))
    for table_name in _SESSION_TABLES:
        if connection.execute(sa.text(f"SELECT 1 FROM {table_name} LIMIT 1")).first():
            raise RuntimeError(
                f"Downgrade would discard populated session security records in '{table_name}'"
            )

    op.drop_index("ix_session_audit_events_user_id", table_name="session_audit_events")
    op.drop_index("ix_session_audit_events_session_id", table_name="session_audit_events")
    op.drop_table("session_audit_events")

    op.drop_index("ix_authenticated_sessions_absolute_expires_at", table_name="authenticated_sessions")
    op.drop_index("ix_authenticated_sessions_idle_expires_at", table_name="authenticated_sessions")
    op.drop_index("ix_authenticated_sessions_credential_hash", table_name="authenticated_sessions")
    op.drop_index("ix_authenticated_sessions_user_id", table_name="authenticated_sessions")
    op.drop_table("authenticated_sessions")
