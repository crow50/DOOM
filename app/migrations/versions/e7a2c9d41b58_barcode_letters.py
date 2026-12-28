"""Barcodes may carry letters, digits and . _ - (D-76)

Revision ID: e7a2c9d41b58
Revises: c4e8a1d7b930
Create Date: 2026-12-28

Vendors print part numbers with letters, and the scanner refused them. The column grows from 14 to
40 characters and its CHECK from "8 to 14 digits" to the same allowlist the form and the scanner use.
Every value stored today is 8 to 14 digits and so is still valid; nothing is rewritten. (The deploy
guard flags any column type change, a widening included, so the operator accepts this one on purpose
after a backup: make up DOOM_ALLOW_DESTRUCTIVE_MIGRATION=1.)
"""

import sqlalchemy as sa
from alembic import op

revision = "e7a2c9d41b58"
down_revision = "c4e8a1d7b930"
branch_labels = None
depends_on = None


def upgrade():
    op.drop_constraint("ck_items_barcode_format", "items", type_="check")
    op.alter_column("items", "barcode", existing_type=sa.String(length=14),
                    type_=sa.String(length=40), existing_nullable=True)
    op.create_check_constraint(
        "ck_items_barcode_format", "items",
        r"barcode IS NULL OR barcode ~ '^[A-Za-z0-9._-]{4,40}$'",
    )


def downgrade():
    # A barcode with a letter in it cannot go back into a digits-only column: clear those, as the
    # old release would have refused them.
    op.drop_constraint("ck_items_barcode_format", "items", type_="check")
    op.execute("UPDATE items SET barcode = NULL WHERE barcode IS NOT NULL AND barcode !~ '^[0-9]{8,14}$'")
    op.alter_column("items", "barcode", existing_type=sa.String(length=40),
                    type_=sa.String(length=14), existing_nullable=True)
    op.create_check_constraint(
        "ck_items_barcode_format", "items",
        r"barcode IS NULL OR barcode ~ '^[0-9]{8,14}$'",
    )
