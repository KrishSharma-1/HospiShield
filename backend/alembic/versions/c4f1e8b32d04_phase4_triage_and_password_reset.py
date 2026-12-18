"""Phase 4 alert triage columns and password_reset_tokens table.

Revision ID: c4f1e8b32d04
Revises: a7e4d9c12b03
Create Date: 2026-12-18 20:15:00
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c4f1e8b32d04"
down_revision: Union[str, None] = "a7e4d9c12b03"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("security_events") as batch_op:
        batch_op.add_column(sa.Column("assigned_analyst_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("triage_notes", sa.Text(), nullable=False, server_default=""))
        batch_op.create_foreign_key(
            "fk_security_events_assigned_analyst_id",
            "users",
            ["assigned_analyst_id"],
            ["id"],
            ondelete="SET NULL",
        )

    op.create_table(
        "password_reset_tokens",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index("ix_password_reset_tokens_token_hash", "password_reset_tokens", ["token_hash"], unique=True)
    op.create_index("ix_password_reset_tokens_user_id", "password_reset_tokens", ["user_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_password_reset_tokens_user_id", table_name="password_reset_tokens")
    op.drop_index("ix_password_reset_tokens_token_hash", table_name="password_reset_tokens")
    op.drop_table("password_reset_tokens")

    with op.batch_alter_table("security_events") as batch_op:
        batch_op.drop_constraint("fk_security_events_assigned_analyst_id", type_="foreignkey")
        batch_op.drop_column("triage_notes")
        batch_op.drop_column("assigned_analyst_id")
