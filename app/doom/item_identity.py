"""D-31: an Item has a name or a file, and keeps one for its whole life.

The rule spans two tables (``items.name`` and ``attachments``), so no ``CHECK``
can state it and it is enforced here, by the paths that can break it: creating
an Item, saving its name, and removing a file. ``quick`` checks it its own way
because it must create the Item before its photos exist.

Only a *change* is refused. An Item that already has neither (the form used to
let one through) is left alone until it gains one, so a count or a location
change on an old record never fails on a name nobody gave it.

A file is any attachment of an Item, photo or document. (D-31 first counted
only photos; the amendment of 10 Dec 2026 widened it so ``quick``, which always
accepted a document, and the other paths agree.) ``Item.primary_photo`` is
unchanged: it is a display choice, not part of this rule.
"""

from __future__ import annotations

import uuid

from sqlalchemy import func, select

from .extensions import db
from .models import Attachment

REFUSE_UNNAMED = "Give it a name, or add a photo or document first."
REFUSE_LAST_FILE = (
    "This is the only file and the item has no name. Add a name before removing it."
)


def is_identifiable(name: str | None, files: int) -> bool:
    return bool((name or "").strip()) or files > 0


def file_count(item_id: uuid.UUID, *, excluding: uuid.UUID | None = None) -> int:
    """How many files (photos or documents) an Item has, optionally not counting one that is going."""
    statement = (
        select(func.count())
        .select_from(Attachment)
        .where(Attachment.item_id == item_id)
    )
    if excluding is not None:
        statement = statement.where(Attachment.id != excluding)
    return db.session.execute(statement).scalar_one()


def would_unidentify(
    name_before: str | None, name_after: str | None, files_before: int, files_after: int
) -> bool:
    """True when a change takes an identifiable Item to one that is not."""
    return is_identifiable(name_before, files_before) and not is_identifiable(
        name_after, files_after
    )
