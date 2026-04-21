"""initial schema

Revision ID: 0001
Revises:
Create Date: 2026-04-21

"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "assets",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("subnet", sa.String(50), unique=True, nullable=False),
        sa.Column("label", sa.String(128), server_default=""),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )

    op.create_table(
        "scans",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id"), nullable=False),
        sa.Column("target_ip", sa.String(50), nullable=False),
        sa.Column(
            "status",
            sa.Enum("PENDING", "RUNNING", "DONE", "FAILED", name="scanstatus"),
            server_default="PENDING",
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer, server_default="0"),
        sa.Column("raw_json", sa.Text, server_default=""),
        sa.Column("celery_task_id", sa.String(128), server_default=""),
    )
    op.create_index("ix_scans_asset_id", "scans", ["asset_id"])

    op.create_table(
        "port_results",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("scan_id", sa.Integer, sa.ForeignKey("scans.id"), nullable=False),
        sa.Column("port", sa.Integer, nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("service", sa.String(64), server_default=""),
        sa.Column("version", sa.String(128), server_default=""),
        sa.Column("banner", sa.Text, server_default=""),
    )
    op.create_index("ix_port_results_scan_id", "port_results", ["scan_id"])

    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column(
            "port_result_id",
            sa.Integer,
            sa.ForeignKey("port_results.id"),
            nullable=False,
        ),
        sa.Column("cve_id", sa.String(32), nullable=False),
        sa.Column("description", sa.Text, server_default=""),
        sa.Column(
            "severity",
            sa.Enum("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", name="severity"),
            server_default="NONE",
            nullable=False,
        ),
        sa.Column("cvss_score", sa.Float, server_default="0.0"),
        sa.Column("published_date", sa.String(32), server_default=""),
    )
    op.create_index(
        "ix_vulnerabilities_port_result_id", "vulnerabilities", ["port_result_id"]
    )


def downgrade() -> None:
    op.drop_table("vulnerabilities")
    op.drop_table("port_results")
    op.drop_table("scans")
    op.drop_table("assets")
    op.execute("DROP TYPE IF EXISTS scanstatus")
    op.execute("DROP TYPE IF EXISTS severity")
