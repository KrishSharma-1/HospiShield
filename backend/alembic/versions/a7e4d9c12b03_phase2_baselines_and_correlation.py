"""Phase 2 behavioural baselines, roster exceptions, break-glass, and correlation schema migration.

Revision ID: a7e4d9c12b03
Revises: 9c2b6f1a4d02
Create Date: 2026-12-18 19:45:00
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a7e4d9c12b03"
down_revision: Union[str, None] = "9c2b6f1a4d02"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("security_events") as batch_op:
        batch_op.add_column(sa.Column("risk_factors_json", sa.Text(), nullable=False, server_default="[]"))
        batch_op.add_column(sa.Column("unusual_summary", sa.Text(), nullable=False, server_default=""))
        batch_op.add_column(sa.Column("occurrence_count", sa.Integer(), nullable=False, server_default="1"))
        batch_op.add_column(
            sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True)
        )

    op.execute("UPDATE security_events SET last_seen_at = detected_at WHERE last_seen_at IS NULL")
    with op.batch_alter_table("security_events") as batch_op:
        batch_op.alter_column("last_seen_at", existing_type=sa.DateTime(timezone=True), nullable=False)

    with op.batch_alter_table("security_incidents") as batch_op:
        batch_op.add_column(sa.Column("primary_user_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("timeline_json", sa.Text(), nullable=False, server_default="[]"))
        batch_op.create_index("ix_security_incidents_primary_user_id", ["primary_user_id"], unique=False)
        batch_op.create_foreign_key(
            "fk_security_incidents_primary_user_id",
            "users",
            ["primary_user_id"],
            ["id"],
            ondelete="SET NULL",
        )

    op.create_table(
        "user_baselines",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("usual_hours_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("usual_ips_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("usual_subnets_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("usual_patients_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("usual_departments_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("avg_daily_views", sa.String(length=32), nullable=False, server_default="4.0"),
        sa.Column("std_daily_views", sa.String(length=32), nullable=False, server_default="2.0"),
        sa.Column("avg_daily_downloads", sa.String(length=32), nullable=False, server_default="1.0"),
        sa.Column("std_daily_downloads", sa.String(length=32), nullable=False, server_default="1.0"),
        sa.Column("sample_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id"),
    )
    op.create_index("ix_user_baselines_user_id", "user_baselines", ["user_id"], unique=True)

    op.create_table(
        "roster_exceptions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("exception_type", sa.String(length=32), nullable=False, server_default="on_call"),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("start_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("end_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_roster_user_window", "roster_exceptions", ["user_id", "start_at", "end_at"], unique=False)

    op.create_table(
        "break_glass_sessions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("patient_id", sa.Integer(), nullable=False),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("granted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reviewed_by", sa.Integer(), nullable=True),
        sa.Column("review_notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["patient_id"], ["patients.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["reviewed_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_break_glass_user_patient", "break_glass_sessions", ["user_id", "patient_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_break_glass_user_patient", table_name="break_glass_sessions")
    op.drop_table("break_glass_sessions")
    op.drop_index("ix_roster_user_window", table_name="roster_exceptions")
    op.drop_table("roster_exceptions")
    op.drop_index("ix_user_baselines_user_id", table_name="user_baselines")
    op.drop_table("user_baselines")

    with op.batch_alter_table("security_incidents") as batch_op:
        batch_op.drop_constraint("fk_security_incidents_primary_user_id", type_="foreignkey")
        batch_op.drop_index("ix_security_incidents_primary_user_id")
        batch_op.drop_column("timeline_json")
        batch_op.drop_column("primary_user_id")

    with op.batch_alter_table("security_events") as batch_op:
        batch_op.drop_column("last_seen_at")
        batch_op.drop_column("occurrence_count")
        batch_op.drop_column("unusual_summary")
        batch_op.drop_column("risk_factors_json")
