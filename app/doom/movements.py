"""The one place an Item's Location or count changes (D-45).

Every Movement is written here, together with its audit row, so a caller cannot
change where an Item is or how many there are and forget to say so.  Callers
pass an actor id and ids; nothing here reads ``current_user`` or the request,
and nothing here commits - the caller owns the transaction.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from enum import StrEnum

from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session

from .audit_labels import AuditAction
from . import validation as v
from .extensions import db
from .models import Checkout, Item, Location, Movement
from .workspaces import workspace_id_for_user
from .security.audit import record_audit


class Kind(StrEnum):
    """What a Movement was.

    Closed.  The same set as ``validation.MOVEMENT_KINDS``, which the column's
    CHECK reads; a test keeps the two equal.
    """

    CAPTURED = "captured"
    CREATED = "created"
    FILED = "filed"
    MOVED = "moved"
    UNFILED = "unfiled"
    RETURNED = "returned"
    ADJUSTED = "adjusted"
    CORRECTED = "corrected"


class MovementRefused(Exception):
    """A change the module will not make; ``str(exc)`` is fit to show the user.

    Missing and not-yours give the same answer (D-06), so a refusal never
    reveals whether an id exists in someone else's account.
    """


#: The kinds that put an Item into a Location; a count change or an Unfiling
#: does not make a place a destination.
PUTS_INTO_A_LOCATION = frozenset(
    {Kind.CAPTURED, Kind.CREATED, Kind.FILED, Kind.MOVED, Kind.RETURNED}
)


@dataclass(frozen=True)
class Outcome:
    item: Item
    movements: tuple[Movement, ...]


def _owned(model, row_id, actor_id: uuid.UUID, what: str, *, lock: bool = False):
    """The actor's row, or a refusal that is the same whether or not it exists."""
    try:
        parsed = row_id if isinstance(row_id, uuid.UUID) else uuid.UUID(str(row_id))
    except ValueError:
        raise MovementRefused(f"That {what} was not found.") from None

    statement = select(model).where(model.id == parsed, model.workspace_id == workspace_id_for_user(actor_id))
    if lock:
        # populate_existing: values read under the lock must be the locked
        # ones, not whatever this session cached before it got the lock.
        statement = statement.with_for_update().execution_options(populate_existing=True)

    row = db.session.execute(statement).scalar_one_or_none()
    if row is None:
        _record_denial(model, parsed, actor_id)
        raise MovementRefused(f"That {what} was not found.")
    return row


def _record_denial(model, row_id: uuid.UUID, actor_id: uuid.UUID) -> None:
    """The ``access_denied`` row for a refused id (ASVS 1.4.4), kept whatever happens next.

    The caller is about to roll back, which would discard the evidence that
    someone probed for a well-formed id.  Writing it through its own session
    commits it without committing whatever the caller has pending.

    If the caller already holds the audit chain's lock (it wrote an audit row
    earlier in the same transaction) this session cannot get it until the
    caller finishes, and the caller is waiting on us.  The wait is therefore
    bounded; the row is dropped, with a log line, rather than hanging the
    request.
    """
    with Session(db.engine) as own:
        own.execute(text("SET LOCAL lock_timeout = '1500ms'"))
        record_audit(
            action=AuditAction.ACCESS_DENIED,
            object_type=model.__name__.lower(),
            object_id=str(row_id),
            detail="not found or not owned",
            actor_id=actor_id,
            commit=True,
            session=own,
        )


def _note(note: str | None) -> str | None:
    """The free-text note, cut to what the column holds rather than failing the change."""
    return note[: v.MOVEMENT_REASON_MAX] if note else None


def _check_bounds(count: int) -> None:
    if not v.QUANTITY_MIN <= count <= v.QUANTITY_MAX:
        raise MovementRefused(
            f"That change would put the count outside {v.QUANTITY_MIN}-{v.QUANTITY_MAX}."
        )


def _check_count(item: Item, new_count: int) -> None:
    """Refuse a count outside the bounds or below what is signed out.

    Call with the Item row locked: the open-Checkout total is read here, and a
    Checkout is only created under the same lock (D-29), so it cannot change
    between this read and the write that follows.
    """
    _check_bounds(new_count)

    checked_out = db.session.scalar(
        select(func.coalesce(func.sum(Checkout.quantity), 0)).where(
            Checkout.item_id == item.id, Checkout.returned_at.is_(None)
        )
    )
    if new_count < checked_out:
        raise MovementRefused(
            f"{checked_out} are checked out, so the count cannot go below that."
        )


def relocate(
    actor_id: uuid.UUID, item_id, destination_id, *, kind: Kind | None = None,
    note: str | None = None,
) -> Outcome:
    """Give an Item a Location, move it to another, or (``None``) unfile it.

    The kind is derived from the two Locations.  The one thing a caller can
    state is that this is a ``RETURNED``: a return puts an Item back, which the
    Locations alone cannot say.  Anything else is a programming error.
    """
    if kind not in (None, Kind.RETURNED):
        raise ValueError(f"the kind of a relocation is derived, not {kind!s}")
    item = _owned(Item, item_id, actor_id, "item", lock=True)
    destination = None
    if destination_id is not None:
        destination = _owned(Location, destination_id, actor_id, "location")

    if (destination.id if destination else None) == item.location_id:
        return Outcome(item=item, movements=())

    if kind is None:
        if destination is None:
            kind = Kind.UNFILED
        elif item.location_id is None:
            kind = Kind.FILED
        else:
            kind = Kind.MOVED

    movement = Movement(
        item_id=item.id,
        actor_id=actor_id,
        from_location_id=item.location_id,
        to_location_id=destination.id if destination else None,
        reason=_note(note),
        kind=kind,
    )
    item.location = destination       # keeps item.location and location_id in step
    db.session.add(movement)
    db.session.flush()

    record_audit(
        action=AuditAction.ITEM_MOVED,
        object_type="item",
        object_id=str(item.id),
        detail=f"{kind} to {destination.name}" if destination else str(kind),
        actor_id=actor_id,
        strict=True,
    )
    return Outcome(item=item, movements=(movement,))


def adjust(actor_id: uuid.UUID, item_id, delta: int, *, note: str | None = None) -> Outcome:
    """Change the count by ``delta`` (a count taken out, a count brought in)."""
    return _change_count(actor_id, item_id, Kind.ADJUSTED, note, delta=delta)


def set_count(actor_id: uuid.UUID, item_id, count: int, *, note: str | None = None) -> Outcome:
    """Correct the count to ``count``; the difference is worked out under the lock."""
    return _change_count(actor_id, item_id, Kind.CORRECTED, note, target=count)


def _change_count(
    actor_id: uuid.UUID, item_id, kind: Kind, note: str | None,
    *, delta: int | None = None, target: int | None = None,
) -> Outcome:
    item = _owned(Item, item_id, actor_id, "item", lock=True)

    if target is not None:
        delta = target - item.quantity
    if delta == 0:
        return Outcome(item=item, movements=())

    _check_count(item, item.quantity + delta)

    db.session.execute(
        update(Item).where(Item.id == item.id).values(quantity=Item.quantity + delta)
    )
    db.session.refresh(item, ["quantity"])

    movement = Movement(
        item_id=item.id,
        actor_id=actor_id,
        from_location_id=item.location_id,
        to_location_id=item.location_id,
        delta_qty=delta,
        reason=_note(note),
        kind=kind,
    )
    db.session.add(movement)
    db.session.flush()

    record_audit(
        action=AuditAction.ITEM_QUANTITY_ADJUSTED,
        object_type="item",
        object_id=str(item.id),
        detail=f"{kind} {delta:+d} -> {item.quantity}",
        actor_id=actor_id,
        strict=True,
    )
    return Outcome(item=item, movements=(movement,))


def capture(
    actor_id: uuid.UUID, *, name: str | None = None, location_id=None, quantity: int = 1,
    barcode: str | None = None, description: str | None = None,
    kind: Kind = Kind.CAPTURED,
) -> Outcome:
    """Record a new Item and its first Movement, so neither exists without the other.

    ``kind`` is ``CAPTURED`` for the one-action path and ``CREATED`` for the
    full form; anything else is a programming error, not a user's refusal.
    """
    if kind not in (Kind.CAPTURED, Kind.CREATED):
        raise ValueError(f"an Item cannot first appear as {kind!s}")
    _check_bounds(quantity)

    destination = None
    if location_id is not None:
        destination = _owned(Location, location_id, actor_id, "location")

    item = Item(
        owner_id=actor_id,
        workspace_id=workspace_id_for_user(actor_id),
        location_id=destination.id if destination else None,
        name=name,
        barcode=barcode,
        description=description,
        quantity=quantity,
    )
    db.session.add(item)
    db.session.flush()  # the primary key, for the Movement

    movement = Movement(
        item_id=item.id,
        actor_id=actor_id,
        to_location_id=item.location_id,
        delta_qty=quantity,
        kind=kind,
    )
    db.session.add(movement)
    db.session.flush()

    record_audit(
        action=AuditAction.ITEM_CREATED,
        object_type="item",
        object_id=str(item.id),
        actor_id=actor_id,
        strict=True,
    )
    return Outcome(item=item, movements=(movement,))


def unfile_all(actor_id: uuid.UUID, location_ids, *, note: str) -> list[Movement]:
    """Unfile every Item the actor keeps in ``location_ids``, one Movement each.

    For a Location about to be deleted: the foreign keys would otherwise null
    the Items' Location and the Movements' ends with nothing recorded, and the
    path the Items came from would be gone.  The caller supplies the Locations
    (it already knows the subtree) and puts the deleted path in ``note``; call
    this before the delete.
    """
    ids = list(location_ids)
    if not ids:
        return []

    items = db.session.execute(
        select(Item)
        .where(Item.workspace_id == workspace_id_for_user(actor_id), Item.location_id.in_(ids))
        .order_by(Item.id)  # a fixed order, so concurrent batches cannot deadlock
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalars().all()

    made = []
    for item in items:
        made.extend(relocate(actor_id, item.id, None, note=note).movements)
    return made


def recent_destinations(actor_id: uuid.UUID, limit: int) -> list[uuid.UUID]:
    """Locations the actor's Items were last put into, most recent first, each once."""
    newest = func.max(Movement.created_at)
    return list(db.session.execute(
        select(Movement.to_location_id)
        .join(Item, Item.id == Movement.item_id)
        .where(
            Item.workspace_id == workspace_id_for_user(actor_id),
            Movement.to_location_id.is_not(None),
            Movement.kind.in_([k.value for k in PUTS_INTO_A_LOCATION]),
        )
        .group_by(Movement.to_location_id)
        .order_by(newest.desc())
        .limit(limit)
    ).scalars())
