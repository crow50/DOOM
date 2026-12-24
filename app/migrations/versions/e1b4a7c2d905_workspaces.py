"""Workspaces: a workspace entity, members with a role, and a personal workspace for every user.

The first step of #67 (D-55). Additive: two new tables, and one new workspace
per existing user with that user as its owner. No inventory row changes owner or
moves, and nothing reads these tables yet, so behaviour is exactly what it was.

Revision ID: e1b4a7c2d905
Revises: d7a3e9c51f28
Create Date: 2026-12-24
"""

import sqlalchemy as sa
from alembic import op

revision = "e1b4a7c2d905"
down_revision = "d7a3e9c51f28"
branch_labels = None
depends_on = None

ROLES = ("owner", "manager", "member", "read_only")


def upgrade() -> None:
    op.create_table(
        "workspaces",
        sa.Column("id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("personal", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "inactivity_lockout_enabled", sa.Boolean(),
            server_default=sa.text("false"), nullable=False,
        ),
        sa.Column(
            "inactivity_lockout_days", sa.Integer(),
            server_default=sa.text("90"), nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("inactivity_lockout_days >= 1", name="ck_workspaces_lockout_days"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "workspace_members",
        sa.Column("id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("workspace_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("role", sa.Enum(*ROLES, name="workspace_role"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "user_id", name="uq_workspace_members_user"),
    )
    op.create_index(
        op.f("ix_workspace_members_user_id"), "workspace_members", ["user_id"], unique=False
    )

    # Every existing user becomes the owner of a personal workspace. One
    # statement, so each user's workspace id is generated once and used for both
    # rows. Plain inserts: nothing existing is touched.
    op.execute(
        """
        WITH pairs AS (
            SELECT gen_random_uuid() AS workspace_id, u.id AS user_id,
                   left(coalesce(u.display_name, u.username::text) || '''s workspace', 80) AS name
            FROM users u
        ), made AS (
            INSERT INTO workspaces (id, name, personal)
            SELECT workspace_id, name, true FROM pairs
            RETURNING id
        )
        INSERT INTO workspace_members (id, workspace_id, user_id, role)
        SELECT gen_random_uuid(), workspace_id, user_id, 'owner'::workspace_role FROM pairs
        """
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_workspace_members_user_id"), table_name="workspace_members")
    op.drop_table("workspace_members")
    op.drop_table("workspaces")
    op.execute("DROP TYPE IF EXISTS workspace_role")
