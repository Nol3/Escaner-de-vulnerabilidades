"""Add explainable CVE matching and priority columns.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-17
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0014"
down_revision: Union[str, None] = "0013"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "vulnerabilities",
        sa.Column(
            "matched_by",
            sa.String(length=24),
            nullable=False,
            server_default="keyword",
        ),
    )
    op.add_column(
        "vulnerabilities",
        sa.Column(
            "confidence",
            sa.Float(),
            nullable=False,
            server_default="0.5",
        ),
    )
    op.add_column(
        "vulnerabilities",
        sa.Column(
            "priority",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )


def downgrade() -> None:
    op.drop_column("vulnerabilities", "priority")
    op.drop_column("vulnerabilities", "confidence")
    op.drop_column("vulnerabilities", "matched_by")
