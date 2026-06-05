from __future__ import annotations

from typing import Union

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: Union[str, None] = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scan_schedules",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id"), nullable=False),
        sa.Column("target_ip", sa.String(50), nullable=False),
        sa.Column("port_start", sa.Integer, server_default="1"),
        sa.Column("port_end", sa.Integer, server_default="1024"),
        sa.Column("banner_grab", sa.Boolean, server_default="true"),
        sa.Column("udp", sa.Boolean, server_default="false"),
        sa.Column("interval_hours", sa.Integer, nullable=False),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean, server_default="true", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_scan_schedules_next_run", "scan_schedules", ["next_run_at", "is_active"])
    op.create_index("ix_scan_schedules_asset_id", "scan_schedules", ["asset_id"])


def downgrade() -> None:
    op.drop_table("scan_schedules")
