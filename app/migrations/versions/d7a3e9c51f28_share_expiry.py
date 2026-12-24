"""Optional expiry for share links.

Additive only: one nullable column on each table that can be shared. NULL means
the link does not expire, which is what every existing link keeps, so no row
changes behaviour when this runs.

Revision ID: d7a3e9c51f28
Revises: c4d1e7a95b30
Create Date: 2026-12-23
"""

import sqlalchemy as sa
from alembic import op

revision = "d7a3e9c51f28"
down_revision = "c4d1e7a95b30"
branch_labels = None
depends_on = None

TABLES = ("locations", "items")


def upgrade() -> None:
    for table in TABLES:
        op.add_column(
            table,
            sa.Column("share_expires_at", sa.DateTime(timezone=True), nullable=True),
        )


def downgrade() -> None:
    for table in TABLES:
        op.drop_column(table, "share_expires_at")
