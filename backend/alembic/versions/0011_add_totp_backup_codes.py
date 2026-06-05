"""add totp backup codes table

Revision ID: 0011
Revises: 0010
Create Date: 2026-05-11
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "totp_backup_codes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("code", sa.String(16), nullable=False),
        sa.Column("used", sa.Boolean(), server_default="false", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_totp_backup_codes_user_used",
        "totp_backup_codes",
        ["user_id", "used"],
    )


def downgrade() -> None:
    op.drop_index("ix_totp_backup_codes_user_used", table_name="totp_backup_codes")
    op.drop_table("totp_backup_codes")
