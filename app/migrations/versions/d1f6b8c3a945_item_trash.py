"""Trash for items: when an item was moved to the trash.

#75 (D-58). One nullable column and a partial index that only covers trashed rows. No
existing row changes; every item stays exactly as visible as it was.

Revision ID: d1f6b8c3a945
Revises: c9e4a2b7d833
Create Date: 2026-12-25
"""

import sqlalchemy as sa
from alembic import op

revision = "d1f6b8c3a945"
down_revision = "c9e4a2b7d833"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("items", sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index(
        "ix_items_trashed", "items", ["workspace_id", "deleted_at"],
        postgresql_where=sa.text("deleted_at IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_items_trashed", table_name="items", postgresql_where=sa.text("deleted_at IS NOT NULL"))
    op.drop_column("items", "deleted_at")
