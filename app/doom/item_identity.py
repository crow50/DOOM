"""D-31: an Item has a name or a photo, and keeps one for its whole life.

The rule spans two tables (``items.name`` and ``attachments``), so no ``CHECK``
can state it and it is enforced here, by the paths that can break it: creating
an Item, saving its name, and removing a photo. ``quick`` checks it its own way
because it must create the Item before its photos exist.

Only a *change* is refused. An Item that already has neither (the form used to
let one through) is left alone until it gains one, so a count or a location
change on an old record never fails on a name nobody gave it.

A photo is an attachment of kind ``photo``: a document does not identify an
Item at a glance, and ``Item.primary_photo`` has the same definition.
"""

from __future__ import annotations

import uuid

from sqlalchemy import func, select

from .extensions import db
from .models import Attachment

REFUSE_UNNAMED = "Give it a name, or add a photo first."
REFUSE_LAST_PHOTO = (
    "This is the only photo and the item has no name. Add a name before removing it."
)


def is_identifiable(name: str | None, photos: int) -> bool:
    return bool((name or "").strip()) or photos > 0


def photo_count(item_id: uuid.UUID, *, excluding: uuid.UUID | None = None) -> int:
    """How many photos an Item has, optionally not counting one that is going."""
    statement = (
        select(func.count())
        .select_from(Attachment)
        .where(Attachment.item_id == item_id, Attachment.kind == "photo")
    )
    if excluding is not None:
        statement = statement.where(Attachment.id != excluding)
    return db.session.execute(statement).scalar_one()


def would_unidentify(
    name_before: str | None, name_after: str | None, photos_before: int, photos_after: int
) -> bool:
    """True when a change takes an identifiable Item to one that is not."""
    return is_identifiable(name_before, photos_before) and not is_identifiable(
        name_after, photos_after
    )
