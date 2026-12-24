"""Workspace invitations: single-use, expiring codes that add a member in a role.

Part 4 of #67 (D-55). A new table only; no existing row changes. Only the hash of a
code is stored.

Revision ID: a7c2e9d4b611
Revises: f3a9c6b1d204
Create Date: 2026-12-24
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "a7c2e9d4b611"
down_revision = "f3a9c6b1d204"
branch_labels = None
depends_on = None

ROLES = ("owner", "manager", "member", "read_only")


def upgrade() -> None:
    op.create_table(
        "workspace_invites",
        sa.Column("id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("workspace_id", sa.UUID(as_uuid=True), nullable=False),
        # The type was made with workspace_members; this table only uses it.
        sa.Column("role", postgresql.ENUM(*ROLES, name="workspace_role", create_type=False), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("created_by_id", sa.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("used_by_id", sa.UUID(as_uuid=True), nullable=True),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["used_by_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("code_hash"),
    )
    op.create_index(
        op.f("ix_workspace_invites_workspace_id"), "workspace_invites", ["workspace_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_workspace_invites_workspace_id"), table_name="workspace_invites")
    op.drop_table("workspace_invites")
