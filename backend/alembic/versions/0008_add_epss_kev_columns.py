from __future__ import annotations

from typing import Union

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: Union[str, None] = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vulnerabilities", sa.Column("epss_score", sa.Float, nullable=True))
    op.add_column("vulnerabilities", sa.Column("is_kev", sa.Boolean, server_default="false", nullable=False))


def downgrade() -> None:
    op.drop_column("vulnerabilities", "is_kev")
    op.drop_column("vulnerabilities", "epss_score")
