"""Add OIDC authorization transaction persistence table."""
from alembic import op
import sqlalchemy as sa


revision = "011_oidc_auth_transactions"
down_revision = "010_platform_foundation"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "oidc_auth_transactions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("state_hash", sa.String(length=64), nullable=False),
        sa.Column("nonce_hash", sa.String(length=64), nullable=False),
        sa.Column("pkce_verifier", sa.String(length=128), nullable=False),
        sa.Column("client_binding_hash", sa.String(length=64), nullable=False),
        sa.Column("provider_name", sa.String(length=64), nullable=False),
        sa.Column("issuer", sa.String(length=512), nullable=False),
        sa.Column("redirect_uri", sa.String(length=512), nullable=False),
        sa.Column("return_to", sa.String(length=512), nullable=True),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("consumed_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "status IN ('PENDING', 'CONSUMED', 'EXPIRED', 'FAILED')",
            name="ck_oidc_auth_transactions_status",
        ),
        sa.CheckConstraint(
            "state_hash <> '' AND nonce_hash <> '' AND pkce_verifier <> '' AND client_binding_hash <> ''",
            name="ck_oidc_auth_transactions_nonempty",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_oidc_auth_transactions_state_hash",
        "oidc_auth_transactions",
        ["state_hash"],
        unique=True,
    )
    op.create_index(
        "ix_oidc_auth_transactions_expires_at",
        "oidc_auth_transactions",
        ["expires_at"],
        unique=False,
    )


def downgrade():
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(sa.text("LOCK TABLE oidc_auth_transactions IN ACCESS EXCLUSIVE MODE"))
    if connection.execute(sa.text("SELECT 1 FROM oidc_auth_transactions LIMIT 1")).first():
        raise RuntimeError(
            "Downgrade would discard populated OIDC authorization transactions"
        )
    op.drop_index("ix_oidc_auth_transactions_expires_at", table_name="oidc_auth_transactions")
    op.drop_index("ix_oidc_auth_transactions_state_hash", table_name="oidc_auth_transactions")
    op.drop_table("oidc_auth_transactions")
