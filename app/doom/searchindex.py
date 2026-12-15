"""The text of the search indexes, written once.

A PostgreSQL expression index is used only when the query contains the same
expression as the index. The search code and the model/migration that create
the index therefore both take the text from here, rather than each spelling it
out and hoping they agree. A comment saying "must match ix_items_fts" had
nothing behind it until this module (#128).

The column names are deliberately unqualified: the same text is the body of
``CREATE INDEX`` and an operand in a query that selects from the one table.

Two kinds of index back search, one per way a term can match:

* a GIN index on the ``to_tsvector`` expression, for whole-word and stemmed
  matches ("drills" finds "drill");
* a ``pg_trgm`` GIN index on each column that is searched with ``ILIKE``, for
  substring matches ("dri" finds "drill"), which a leading ``%`` otherwise
  forces into a sequential scan.

The expression uses ``||`` rather than ``concat_ws`` because ``concat_ws`` is
not ``IMMUTABLE`` and cannot appear in an index.
"""

from __future__ import annotations

#: The text-search configuration. Spelled as a constant in the SQL on purpose:
#: a bound parameter here would stop the planner matching the index in a
#: generic plan.
FTS_CONFIG = "'english'"

ITEM_VECTOR = (
    f"to_tsvector({FTS_CONFIG}, "
    "coalesce(name, '') || ' ' || coalesce(description, '') || ' ' "
    "|| coalesce(barcode, ''))"
)

LOCATION_VECTOR = (
    f"to_tsvector({FTS_CONFIG}, "
    "coalesce(name, '') || ' ' || coalesce(notes, '') || ' ' "
    "|| coalesce(address, ''))"
)

#: The operator class every trigram index uses.
TRGM_OPS = "gin_trgm_ops"
