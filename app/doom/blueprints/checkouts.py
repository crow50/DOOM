"""Everything that is checked out, by holder (#275, part of #45).

Custody used to be visible only inside each item's own Custody panel, so "what does
Sam have?" meant opening every item. This page answers it in one place: every open
checkout in the workspace, grouped by who has it, with overdue ones first.

It reads and links. **Returning is not done here**: each row's button posts to the
item page's own return route (``items.check_in``), so the ownership check, the
``item_returned`` audit record, the movement that puts the item back and the role
requirement are that route's, not a second copy of them. The only addition there is
a ``next`` field that sends the person back to this page afterwards.

Scoping goes through ``owned_query(Item)``: a Checkout has no owner column of its
own, it belongs to an item, and an item belongs to a workspace (D-55). Holders are
free text (a contractor, a crew, a job number) and are grouped by exactly what was
typed.
"""

from __future__ import annotations

from itertools import groupby

from flask import Blueprint, render_template
from flask_login import login_required
from sqlalchemy import select

from ..extensions import db
from ..forms import ReturnForm
from ..models import Checkout, Item
from ..security.authz import owned_query

bp = Blueprint("checkouts", __name__, url_prefix="/checkouts")

#: Enough for any household or small crew; past it the page says so.
LIST_CAP = 500


def _row_key(row):
    """Overdue first (soonest due first), then the rest by when they went out."""
    _item, checkout = row
    if checkout.is_overdue:
        return (0, checkout.due_back_at, checkout.checked_out_at)
    return (1, checkout.checked_out_at, checkout.checked_out_at)


def group_by_holder(rows) -> list[dict]:
    """Rows of ``(item, checkout)`` as one group per holder, overdue holders first."""
    ordered = sorted(rows, key=lambda r: r[1].holder_name)
    groups = []
    for holder, members in groupby(ordered, key=lambda r: r[1].holder_name):
        members = sorted(members, key=_row_key)
        overdue = [m for m in members if m[1].is_overdue]
        groups.append({
            "holder": holder,
            "rows": members,
            "overdue": len(overdue),
            "quantity": sum(m[1].quantity for m in members),
            "first_overdue": min((m[1].due_back_at for m in overdue), default=None),
        })
    groups.sort(key=lambda g: (
        0 if g["overdue"] else 1,
        g["first_overdue"] or g["rows"][0][1].checked_out_at,
        g["holder"].lower(),
    ))
    return groups


@bp.route("/")
@login_required
def index():
    query = (
        owned_query(Item)
        .join(Checkout, Checkout.item_id == Item.id)
        .where(Checkout.returned_at.is_(None))
        .add_columns(Checkout)
        .order_by(Checkout.checked_out_at)
        .limit(LIST_CAP + 1)
    )
    rows = [(item, checkout) for item, checkout in db.session.execute(query).all()]
    truncated = len(rows) > LIST_CAP
    rows = rows[:LIST_CAP]

    return render_template(
        "checkouts/index.html",
        groups=group_by_holder(rows),
        total=len(rows),
        truncated=truncated,
        cap=LIST_CAP,
        return_form=ReturnForm(),
    )
