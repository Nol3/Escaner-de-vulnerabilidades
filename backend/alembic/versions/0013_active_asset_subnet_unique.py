"""Allow recreating a soft-deleted asset subnet.

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-17
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0013"
down_revision: Union[str, None] = "0012"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 0001 created an unconditional UNIQUE(subnet); soft-delete rows kept
    # occupying the value. Uniqueness must apply only to live assets.
    op.drop_constraint("assets_subnet_key", "assets", type_="unique")
    op.create_index(
        "uq_assets_subnet_active",
        "assets",
        ["subnet"],
        unique=True,
        postgresql_where=sa.text("is_deleted = false"),
    )


def downgrade() -> None:
    op.drop_index("uq_assets_subnet_active", table_name="assets")
    op.create_unique_constraint("assets_subnet_key", "assets", ["subnet"])
