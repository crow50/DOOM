"""A one-time password reset code that only the operator can issue (CONTROL-6.4.3).

Three nullable-or-defaulted columns on users: the Argon2 hash of an issued code, when it
expires, and how many wrong tries it has had. No data moves.
"""

import sqlalchemy as sa
from alembic import op

revision = "c4e8a1d7b930"
down_revision = "b7d3f1e8a206"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("reset_code_hash", sa.String(length=255), nullable=True))
    op.add_column("users", sa.Column("reset_code_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("reset_code_attempts", sa.Integer(), server_default="0", nullable=False))


def downgrade() -> None:
    op.drop_column("users", "reset_code_attempts")
    op.drop_column("users", "reset_code_expires_at")
    op.drop_column("users", "reset_code_hash")
