"""Global search across items and locations.

Search is the primary way to find things here, not the tree. You cannot
navigate a hierarchy you could not face building — recall is the weak channel,
recognition is the strong one — so the search field lives in the masthead on
every screen rather than on one page.

**Ownership scoping is the load-bearing part (T-44).** Locations carry site
addresses (D-24), so a search that widened scope would be worse than no search.
Both halves start from ``owned_query()`` and ranking never relaxes the filter.
"""

from __future__ import annotations

import logging

from flask import Blueprint, render_template, request
from flask_login import current_user, login_required
from sqlalchemy import func, literal_column, or_, select, union
from sqlalchemy.dialects.postgresql import TSVECTOR

from .. import searchindex as si
from .. import validation as v
from ..capped import fetch_capped
from .. import checkout_ops
from ..extensions import db, limiter
from ..location_tree import LocationTree
from ..models import Attachment, DocLink, Item, Location
from ..security.authz import owned_query

logger = logging.getLogger(__name__)

bp = Blueprint("search", __name__)


#: Both searches use the same text-search configuration and tsvector
#: expressions as the indexes (``searchindex``), spelled as SQL text so the
#: planner sees exactly what the index holds.
_ITEM_VECTOR = literal_column(si.ITEM_VECTOR, type_=TSVECTOR)
_LOCATION_VECTOR = literal_column(si.LOCATION_VECTOR, type_=TSVECTOR)


def _tsquery(term: str):
    return func.websearch_to_tsquery(literal_column(si.FTS_CONFIG), term)


def _like(column, term: str):
    """``column`` contains ``term``, with ``%``, ``_`` and ``\\`` read literally.

    SQLAlchemy does the escaping (``autoescape=True``): it renders
    ``column ILIKE '%' || :param || '%' ESCAPE '/'`` and sends the term with its
    own metacharacters escaped, so there is no pattern to build by hand. It is
    still ``ILIKE``, which is what the ``pg_trgm`` indexes serve (#128).
    """
    return column.icontains(term, autoescape=True)


def search_items(term: str, limit: int = None) -> tuple[list, int]:
    """Find items by text, barcode, attached filename or linked document.

    Returns the best ``limit`` matches and how many there are in all. The
    statement itself is ``items_query``.
    """
    return fetch_capped(items_query(term), limit or v.SEARCH_RESULT_LIMIT)


def items_query(term: str):
    """The statement behind ``search_items``, before any row limit.

    Public so a test can ``EXPLAIN`` the very statement the page runs (#128).

    A term matches an item when it is a **substring** of its name,
    description, barcode, an attached file's name or a linked document's label
    (``ILIKE``, so "dri" finds the drill), or, for terms of
    ``SEARCH_MIN_FTS_LENGTH`` or more characters, when it matches the item's
    text as full-text search (stemming: "drills" finds "drill"). Results are
    ranked by full-text relevance, then by name; a shorter term has no
    relevance score and is ordered by name alone.

    The query is one ``id IN (<union of one query per way to match>)``, and
    that shape is what makes it indexable. Written as a single ``OR``, the two
    arms that look in other tables become subplans PostgreSQL cannot answer
    from an index, which drags every other arm down with them: the whole
    ``WHERE`` is then evaluated against every row the owner has (#128). As a
    union, each arm is a plain indexable predicate: the ``to_tsvector`` GIN
    index ``ix_items_fts`` and the ``pg_trgm`` GIN indexes for each ``ILIKE``.
    Ownership is still applied outside, by ``owned_query()`` (T-44).

    The term is always a bound parameter, and ``websearch_to_tsquery`` lets the
    database parse full-text syntax instead of us escaping it (CWE-89).
    """
    term = term.strip()[: v.SEARCH_QUERY_MAX]

    arms = [
        select(Item.id).where(_like(Item.name, term)),
        select(Item.id).where(_like(Item.description, term)),
        select(Item.id).where(_like(Item.barcode, term)),
        select(Attachment.item_id).where(
            Attachment.item_id.is_not(None),
            _like(Attachment.original_name, term),
        ),
        select(DocLink.item_id).where(
            DocLink.item_id.is_not(None), _like(DocLink.label, term)
        ),
    ]
    order = [Item.name]
    if len(term) >= v.SEARCH_MIN_FTS_LENGTH:
        tsquery = _tsquery(term)
        arms.append(select(Item.id).where(_ITEM_VECTOR.op("@@")(tsquery)))
        order.insert(0, func.ts_rank(_ITEM_VECTOR, tsquery).desc())

    return owned_query(Item).where(Item.id.in_(union(*arms))).order_by(*order)


def search_locations(term: str, limit: int = None) -> tuple[list, int]:
    """Find locations by name, notes or address.

    Returns the best ``limit`` matches and how many there are in all. The
    statement itself is ``locations_query``.
    """
    return fetch_capped(locations_query(term), limit or v.SEARCH_RESULT_LIMIT)


def locations_query(term: str):
    """The statement behind ``search_locations``, before any row limit.

    Matches the same two ways as ``search_items``: a substring of any field, or
    a full-text match for terms of ``SEARCH_MIN_FTS_LENGTH`` or more characters.
    Every arm is on this one table and has its own index (``ix_locations_fts``
    and a ``pg_trgm`` index per field), so a plain ``OR`` is indexable here. At
    the few hundred locations a person has, PostgreSQL will still often prefer
    a sequential scan; that is the right call for a table that small.

    The address is searchable **by its owner only** — it is the most sensitive
    field in the schema (D-24) and never leaves this ownership-filtered query.
    """
    term = term.strip()[: v.SEARCH_QUERY_MAX]

    match = [
        _like(Location.name, term),
        _like(Location.notes, term),
        _like(Location.address, term),
    ]
    order = [Location.name]
    if len(term) >= v.SEARCH_MIN_FTS_LENGTH:
        tsquery = _tsquery(term)
        match.append(_LOCATION_VECTOR.op("@@")(tsquery))
        order.insert(0, func.ts_rank(_LOCATION_VECTOR, tsquery).desc())

    return owned_query(Location).where(or_(*match)).order_by(*order)


@bp.route("/search")
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT)
def index():
    term = (request.args.get("q") or "").strip()[: v.SEARCH_QUERY_MAX]

    if not term:
        return render_template("search.html", term="", items=[], locations=[])

    # A barcode typed or scanned into the search box goes straight to the item.
    # Note what does NOT happen: nothing is fetched, and nothing is navigated
    # to on the strength of a scanned value (T-43).
    items, item_total = search_items(term)
    locations, location_total = search_locations(term)

    # Whole paths, so same-named locations can be told apart (#215). One
    # query for the owner's tree, whatever the number of results.
    tree = LocationTree.load(current_user.id) if items or locations else None

    return render_template(
        "search.html", term=term,
        holders=checkout_ops.recent_holders(),
        items=items, item_total=item_total,
        locations=locations, location_total=location_total,
        location_path=tree.path_label if tree else (lambda location_id: ""),
    )
