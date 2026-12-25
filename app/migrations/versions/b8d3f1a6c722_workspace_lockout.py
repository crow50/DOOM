"""Inactivity lockout: when a member was locked out of a workspace.

Part 5 of #67 (D-55). One nullable column; no existing row changes, and nobody is
locked until an owner turns the lockout on for a workspace.

Revision ID: b8d3f1a6c722
Revises: a7c2e9d4b611
Create Date: 2026-12-24
"""

import sqlalchemy as sa
from alembic import op

revision = "b8d3f1a6c722"
down_revision = "a7c2e9d4b611"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("workspace_members", sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("workspace_members", "locked_at")
