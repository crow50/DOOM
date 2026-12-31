"""WebAuthn / FIDO2 passkeys bound to user accounts (#372).

Revision ID: b4d8e3f2a190
Revises: a3f9b2c1d847
Create Date: 2026-12-30

Purely additive table ``user_passkeys`` storing WebAuthn credential identifiers,
COSE public keys, clone-detection counters, and user-chosen labels.
"""

import sqlalchemy as sa
from alembic import op

revision = "b4d8e3f2a190"
down_revision = "a3f9b2c1d847"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "user_passkeys",
        sa.Column("id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("credential_id", sa.LargeBinary(), nullable=False),
        sa.Column("public_key", sa.LargeBinary(), nullable=False),
        sa.Column("sign_count", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("transports", sa.String(length=120), nullable=True),
        sa.Column("backup_eligible", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("backup_state", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("char_length(name) BETWEEN 1 AND 80", name="ck_user_passkeys_name_length"),
        sa.CheckConstraint("sign_count >= 0", name="ck_user_passkeys_sign_count"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("credential_id"),
    )
    op.create_index("ix_user_passkeys_user", "user_passkeys", ["user_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_user_passkeys_user", table_name="user_passkeys")
    op.drop_table("user_passkeys")
