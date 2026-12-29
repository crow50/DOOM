"""Verified email addresses and single-use email password-reset tokens (#371).

Revision ID: a3f9b2c1d847
Revises: e7a2c9d41b58
Create Date: 2026-12-29

Purely additive schema changes:
* Five nullable-or-defaulted columns on ``users`` for email verification codes.
* Partial case-insensitive unique index ``uq_users_email_lower`` on ``users`` where
  ``email IS NOT NULL``.
* ``password_reset_tokens`` table storing only SHA-256 digests of single-use reset tokens.
"""

import sqlalchemy as sa
from alembic import op

revision = "a3f9b2c1d847"
down_revision = "e7a2c9d41b58"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("email_verify_code_hash", sa.String(length=255), nullable=True))
    op.add_column("users", sa.Column("email_verify_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("email_verify_sent_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "users",
        sa.Column("email_verify_attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )
    op.create_index(
        "uq_users_email_lower",
        "users",
        [sa.text("lower(email)")],
        unique=True,
        postgresql_where=sa.text("email IS NOT NULL"),
    )

    op.create_table(
        "password_reset_tokens",
        sa.Column("id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index(
        "ix_password_reset_tokens_user",
        "password_reset_tokens",
        ["user_id", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_password_reset_tokens_user", table_name="password_reset_tokens")
    op.drop_table("password_reset_tokens")
    op.drop_index("uq_users_email_lower", table_name="users")
    op.drop_column("users", "email_verify_attempts")
    op.drop_column("users", "email_verify_sent_at")
    op.drop_column("users", "email_verify_expires_at")
    op.drop_column("users", "email_verify_code_hash")
    op.drop_column("users", "email_verified_at")
