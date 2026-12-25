"""The workspace owns the data: workspace_id on locations, items, attachments and NFC tags.

Part 2 of #67 (D-55). A member leaving must not take the inventory with them, so
every row now belongs to a workspace and every read is scoped by it. ``owner_id``
stays and means "created by".

Every existing row is put in its creator's personal workspace, so nothing is
visible to anyone who could not see it before. The backfill is a single UPDATE
that writes only cells that are still empty, which the migration guard treats as
additive. Users that have no personal workspace yet get one first, so the new
NOT NULL cannot fail on them.

The per-owner indexes and the NFC uniqueness move to the workspace, which is what
every query filters on now.

Revision ID: f3a9c6b1d204
Revises: e1b4a7c2d905
Create Date: 2026-12-24
"""

import sqlalchemy as sa
from alembic import op

revision = "f3a9c6b1d204"
down_revision = "e1b4a7c2d905"
branch_labels = None
depends_on = None

TABLES = ("locations", "items", "attachments", "nfc_tags")


def upgrade() -> None:
    # A personal workspace for any user that lacks one (none should, but the
    # NOT NULL below must not depend on that).
    op.execute(
        """
        WITH missing AS (
            SELECT gen_random_uuid() AS workspace_id, u.id AS user_id,
                   left(coalesce(u.display_name, u.username::text) || '''s workspace', 80) AS name
            FROM users u
            WHERE NOT EXISTS (
                SELECT 1 FROM workspace_members m
                JOIN workspaces w ON w.id = m.workspace_id
                WHERE m.user_id = u.id AND w.personal
            )
        ), made AS (
            INSERT INTO workspaces (id, name, personal)
            SELECT workspace_id, name, true FROM missing
            RETURNING id
        )
        INSERT INTO workspace_members (id, workspace_id, user_id, role)
        SELECT gen_random_uuid(), workspace_id, user_id, 'owner'::workspace_role FROM missing
        """
    )

    for table in TABLES:
        op.add_column(table, sa.Column("workspace_id", sa.UUID(as_uuid=True), nullable=True))
        op.execute(
            f"""
            UPDATE {table} SET workspace_id = (
                SELECT m.workspace_id FROM workspace_members m
                JOIN workspaces w ON w.id = m.workspace_id
                WHERE m.user_id = {table}.owner_id AND w.personal
                ORDER BY m.created_at LIMIT 1
            ) WHERE workspace_id IS NULL
            """
        )
        op.alter_column(table, "workspace_id", nullable=False)
        op.create_foreign_key(
            f"{table}_workspace_id_fkey", table, "workspaces",
            ["workspace_id"], ["id"], ondelete="CASCADE",
        )

    op.drop_index("ix_locations_owner_parent", table_name="locations")
    op.create_index("ix_locations_workspace_parent", "locations", ["workspace_id", "parent_id"])
    op.drop_index("ix_items_owner_location", table_name="items")
    op.create_index("ix_items_workspace_location", "items", ["workspace_id", "location_id"])
    op.drop_index("ix_attachments_owner_sha", table_name="attachments")
    op.create_index("ix_attachments_workspace_sha", "attachments", ["workspace_id", "sha256"])
    op.drop_constraint("uq_nfc_tags_owner_uid", "nfc_tags", type_="unique")
    op.create_unique_constraint("uq_nfc_tags_workspace_uid", "nfc_tags", ["workspace_id", "tag_uid"])


def downgrade() -> None:
    op.drop_constraint("uq_nfc_tags_workspace_uid", "nfc_tags", type_="unique")
    op.create_unique_constraint("uq_nfc_tags_owner_uid", "nfc_tags", ["owner_id", "tag_uid"])
    op.drop_index("ix_attachments_workspace_sha", table_name="attachments")
    op.create_index("ix_attachments_owner_sha", "attachments", ["owner_id", "sha256"])
    op.drop_index("ix_items_workspace_location", table_name="items")
    op.create_index("ix_items_owner_location", "items", ["owner_id", "location_id"])
    op.drop_index("ix_locations_workspace_parent", table_name="locations")
    op.create_index("ix_locations_owner_parent", "locations", ["owner_id", "parent_id"])
    for table in TABLES:
        op.drop_constraint(f"{table}_workspace_id_fkey", table, type_="foreignkey")
        op.drop_column(table, "workspace_id")
