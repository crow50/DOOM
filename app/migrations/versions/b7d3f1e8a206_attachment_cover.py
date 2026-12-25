"""A photo can be chosen as its item's cover (#47).

Adds attachments.is_cover (default false) and a partial unique index, so an item
has at most one cover. No data moves: an item with no cover keeps using its oldest
photo, exactly as before.
"""

import sqlalchemy as sa
from alembic import op

revision = "b7d3f1e8a206"
down_revision = "a5c2e8d7f391"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "attachments",
        sa.Column("is_cover", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.create_index(
        "uq_attachments_item_cover", "attachments", ["item_id"], unique=True,
        postgresql_where=sa.text("is_cover"),
    )


def downgrade() -> None:
    op.drop_index("uq_attachments_item_cover", table_name="attachments", postgresql_where=sa.text("is_cover"))
    op.drop_column("attachments", "is_cover")
