"""Phase 1 security hardening: login_lockouts table and encrypted PHI columns.

Revision ID: 9c2b6f1a4d02
Revises: 0508728ecf6d
Create Date: 2026-12-18 19:10:00
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.core.security import decrypt_field, encrypt_field

revision: str = "9c2b6f1a4d02"
down_revision: Union[str, None] = "0508728ecf6d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "login_lockouts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("failed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("lockout_level", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("username", "ip_address", name="uq_login_lockout_user_ip"),
    )
    op.create_index("ix_login_lockouts_user_ip", "login_lockouts", ["username", "ip_address"], unique=False)

    with op.batch_alter_table("patients") as batch_op:
        batch_op.alter_column("phone", existing_type=sa.String(length=32), type_=sa.Text(), existing_nullable=False)
        batch_op.alter_column("address", existing_type=sa.String(length=255), type_=sa.Text(), existing_nullable=False)

    # Encrypt any existing plaintext sensitive columns in-place
    conn = op.get_bind()
    for row in conn.execute(sa.text("SELECT id, phone, address FROM patients")).fetchall():
        conn.execute(
            sa.text("UPDATE patients SET phone = :phone, address = :address WHERE id = :id"),
            {"id": row.id, "phone": encrypt_field(row.phone), "address": encrypt_field(row.address)},
        )
    for row in conn.execute(
        sa.text("SELECT id, diagnosis, prescription, treatment_notes FROM patient_records")
    ).fetchall():
        conn.execute(
            sa.text(
                "UPDATE patient_records SET diagnosis = :d, prescription = :p, treatment_notes = :t WHERE id = :id"
            ),
            {
                "id": row.id,
                "d": encrypt_field(row.diagnosis),
                "p": encrypt_field(row.prescription),
                "t": encrypt_field(row.treatment_notes),
            },
        )
    for row in conn.execute(sa.text("SELECT id, snapshot_json FROM record_versions")).fetchall():
        conn.execute(
            sa.text("UPDATE record_versions SET snapshot_json = :s WHERE id = :id"),
            {"id": row.id, "s": encrypt_field(row.snapshot_json)},
        )


def downgrade() -> None:
    conn = op.get_bind()
    for row in conn.execute(sa.text("SELECT id, phone, address FROM patients")).fetchall():
        conn.execute(
            sa.text("UPDATE patients SET phone = :phone, address = :address WHERE id = :id"),
            {"id": row.id, "phone": decrypt_field(row.phone)[:32], "address": decrypt_field(row.address)[:255]},
        )
    for row in conn.execute(
        sa.text("SELECT id, diagnosis, prescription, treatment_notes FROM patient_records")
    ).fetchall():
        conn.execute(
            sa.text(
                "UPDATE patient_records SET diagnosis = :d, prescription = :p, treatment_notes = :t WHERE id = :id"
            ),
            {
                "id": row.id,
                "d": decrypt_field(row.diagnosis),
                "p": decrypt_field(row.prescription),
                "t": decrypt_field(row.treatment_notes),
            },
        )
    for row in conn.execute(sa.text("SELECT id, snapshot_json FROM record_versions")).fetchall():
        conn.execute(
            sa.text("UPDATE record_versions SET snapshot_json = :s WHERE id = :id"),
            {"id": row.id, "s": decrypt_field(row.snapshot_json)},
        )

    with op.batch_alter_table("patients") as batch_op:
        batch_op.alter_column("address", existing_type=sa.Text(), type_=sa.String(length=255), existing_nullable=False)
        batch_op.alter_column("phone", existing_type=sa.Text(), type_=sa.String(length=32), existing_nullable=False)

    op.drop_index("ix_login_lockouts_user_ip", table_name="login_lockouts")
    op.drop_table("login_lockouts")
