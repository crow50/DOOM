"""Search indexes: the full-text and trigram indexes the search code relies on.

``blueprints/search.py`` has long said its query "must match ``ix_items_fts``
exactly, or the index is not used", and D-35 described that index, but no
migration or model ever created it: both searches computed ``to_tsvector`` for
every row the owner has (#128).

Two kinds of index, because there are two ways a term can match:

* ``ix_items_fts`` and ``ix_locations_fts``: GIN on the ``to_tsvector``
  expression, for whole-word and stemmed matches.
* a ``pg_trgm`` GIN index on every column searched with ``ILIKE '%term%'``,
  which a leading wildcard otherwise forces into a sequential scan.

The expressions are written out here rather than imported, so this revision
keeps meaning what it meant when it was written. They must equal the ones in
``doom/searchindex.py``; ``test_migrations_match_models.py`` fails if they drift,
because it compares the index definitions the migrations and the models build.

Additive only: no column or row changes. Building the indexes reads each table
once, which is quick at the size a household inventory reaches.

``CREATE EXTENSION`` needs more than the table owner can usually do, but
``pg_trgm`` is a *trusted* extension (PostgreSQL 13+), so the schema owner this
runs as may create it. ``db/init/01-roles.sh`` and ``flask db-grants`` also
create it, which is harmless.

Revision ID: c4d1e7a95b30
Revises: 8f21c4a9de07
Create Date: 2026-12-15
"""

import sqlalchemy as sa
from alembic import op

revision = "c4d1e7a95b30"
down_revision = "8f21c4a9de07"
branch_labels = None
depends_on = None

ITEM_VECTOR = (
    "to_tsvector('english', "
    "coalesce(name, '') || ' ' || coalesce(description, '') || ' ' "
    "|| coalesce(barcode, ''))"
)
LOCATION_VECTOR = (
    "to_tsvector('english', "
    "coalesce(name, '') || ' ' || coalesce(notes, '') || ' ' "
    "|| coalesce(address, ''))"
)

#: (index name, table, column)
TRIGRAM = [
    ("ix_items_name_trgm", "items", "name"),
    ("ix_items_description_trgm", "items", "description"),
    ("ix_items_barcode_trgm", "items", "barcode"),
    ("ix_locations_name_trgm", "locations", "name"),
    ("ix_locations_notes_trgm", "locations", "notes"),
    ("ix_locations_address_trgm", "locations", "address"),
    ("ix_attachments_original_name_trgm", "attachments", "original_name"),
    ("ix_doc_links_label_trgm", "doc_links", "label"),
]


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")

    op.create_index(
        "ix_items_fts", "items", [sa.text(ITEM_VECTOR)], postgresql_using="gin"
    )
    op.create_index(
        "ix_locations_fts", "locations", [sa.text(LOCATION_VECTOR)],
        postgresql_using="gin",
    )
    for name, table, column in TRIGRAM:
        op.create_index(
            name, table, [column], postgresql_using="gin",
            postgresql_ops={column: "gin_trgm_ops"},
        )


def downgrade() -> None:
    # The extension is left in place: dropping it is not this revision's to do,
    # and other objects may have come to depend on it.
    for name, table, _ in reversed(TRIGRAM):
        op.drop_index(name, table_name=table)
    op.drop_index("ix_locations_fts", table_name="locations")
    op.drop_index("ix_items_fts", table_name="items")
