"""Audit events carry the workspace they were acting in.

The last piece of #67 (D-55). One nullable column on audit_log, and an index to read
a workspace's trail. Rows already written keep NULL and keep the hash they have: a
row without a workspace serialises exactly as it did, so the chain still verifies.

Revision ID: c9e4a2b7d833
Revises: b8d3f1a6c722
Create Date: 2026-12-24
"""

import sqlalchemy as sa
from alembic import op

revision = "c9e4a2b7d833"
down_revision = "b8d3f1a6c722"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("audit_log", sa.Column("workspace_id", sa.UUID(as_uuid=True), nullable=True))
    op.create_index("ix_audit_workspace_created", "audit_log", ["workspace_id", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_audit_workspace_created", table_name="audit_log")
    op.drop_column("audit_log", "workspace_id")
