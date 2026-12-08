"""Extend oidc_auth_transactions for multi-provider login & account-linking (TASK 09/14)."""
from alembic import op
import sqlalchemy as sa


revision = "018_multi_provider_auth"
down_revision = "017_audit1_persistence_tables"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("oidc_auth_transactions") as batch_op:
        batch_op.add_column(sa.Column("intent", sa.String(length=20), nullable=False, server_default="login"))
        batch_op.add_column(sa.Column("linking_user_id", sa.String(length=36), nullable=True))
        batch_op.add_column(
            sa.Column("code_challenge_method", sa.String(length=16), nullable=False, server_default="S256")
        )
        batch_op.create_index("ix_oidc_auth_transactions_linking_user_id", ["linking_user_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_oidc_auth_transactions_linking_user_id",
            "users",
            ["linking_user_id"],
            ["id"],
            ondelete="CASCADE",
        )


def downgrade():
    with op.batch_alter_table("oidc_auth_transactions") as batch_op:
        batch_op.drop_constraint("fk_oidc_auth_transactions_linking_user_id", type_="foreignkey")
        batch_op.drop_index("ix_oidc_auth_transactions_linking_user_id")
        batch_op.drop_column("code_challenge_method")
        batch_op.drop_column("linking_user_id")
        batch_op.drop_column("intent")
