"""Signing an item out: the one implementation, and the holder names already used (#276).

The item page's form, the quick action on list rows and (later) a batch all end
here, so the row lock, the availability check and the audit record are written
once. ``check_out`` expects the item row already locked with
``get_owned_for_update`` by the caller: the lock is what stops two people checking
out the last drill at once (T-15), and taking it first keeps the access_denied
audit record that helper emits.
"""

from __future__ import annotations

from datetime import date

from sqlalchemy import func, select

from .audit_labels import AuditAction
from .extensions import db
from .localtime import end_of_local_day
from .models import Checkout, Item
from .security.audit import record_audit
from .security.authz import owned_query

#: How many earlier holder names are offered as suggestions.
HOLDER_SUGGESTIONS = 50


class CheckoutRefused(Exception):
    """Not enough available. The message is safe to show the person."""


def check_out(
    locked: Item, actor, *, holder_name: str, quantity: int,
    due_back_at: date | None = None, note: str | None = None,
) -> Checkout:
    """Add an open checkout for ``locked`` (already row-locked) or refuse.

    Adds to the session and writes the audit record; the caller commits.
    """
    outstanding = db.session.scalar(
        select(func.coalesce(func.sum(Checkout.quantity), 0)).where(
            Checkout.item_id == locked.id, Checkout.returned_at.is_(None)
        )
    )
    available = locked.quantity - int(outstanding or 0)
    if quantity > available:
        raise CheckoutRefused(
            f"Only {available} of {locked.quantity} available - "
            f"{outstanding} already checked out."
        )

    record = Checkout(
        item_id=locked.id,
        actor_id=actor.id,
        holder_name=holder_name,
        quantity=quantity,
        from_location_id=locked.location_id,
        # End of that day where the user is, not 23:59 UTC (#129).
        due_back_at=end_of_local_day(due_back_at, actor.timezone) if due_back_at else None,
        note=note,
    )
    db.session.add(record)
    record_audit(
        action=AuditAction.ITEM_CHECKED_OUT, object_type="item", object_id=str(locked.id),
        detail=f"{quantity} to {holder_name}",
    )
    return record


def recent_holders() -> list[str]:
    """Holder names this workspace has used, most recently used first.

    Scoped through ``owned_query(Item)`` like everything else: a name typed in
    another workspace is never offered.
    """
    latest = func.max(Checkout.checked_out_at)
    rows = db.session.execute(
        owned_query(Item)
        .join(Checkout, Checkout.item_id == Item.id)
        .with_only_columns(Checkout.holder_name)
        .group_by(Checkout.holder_name)
        .order_by(latest.desc())
        .limit(HOLDER_SUGGESTIONS)
    ).scalars().all()
    return list(rows)
