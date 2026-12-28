"""The trash: forgiving delete for items, with a real purge (#75, D-58).

Deleting an item flags it instead of erasing it. A flagged item is invisible to every
ordinary query (the listener at the end of ``models.py``), so lists, search, labels,
share links and counts all skip it without each having to remember to. Its photos and
files stay where they are and keep counting toward the storage quota, so the trash is
not a way round the quota (T-46). Restoring clears the flag.

Nothing here is silent. Trashing, restoring and purging each write an audit row, and
the audit trail is the one place the item's name survives a purge.

**There is no scheduler in DOOM.** After the retention period (30 days by default) an
item becomes *eligible* to purge, and is purged when someone empties the trash or runs
``flask purge-trash``. An automatic purge would need something to run that command
on a schedule: a cron entry on the host, or a small container beside the stack. That is
deliberately not added here.

Purging is the only real deletion in this module. It removes the row, its history and
its attachments, and unlinks the files nothing else references.
"""

from __future__ import annotations

from datetime import timedelta

from flask import current_app
from sqlalchemy import select

from .audit_labels import AuditAction
from .extensions import db
from .models import Attachment, Item, utcnow
from .security.audit import record_audit
from .security.uploads import blobs_of, delete_orphaned


def retention() -> timedelta:
    return timedelta(days=current_app.config["TRASH_RETENTION_DAYS"])


def eligible_after(item: Item):
    """When a trashed item may be purged."""
    return item.deleted_at + retention()


def is_eligible(item: Item, *, now=None) -> bool:
    return item.deleted_at is not None and (now or utcnow()) >= eligible_after(item)


def trash_item(item: Item) -> None:
    """Flag the item as deleted. Adds an audit row; the caller commits."""
    item.deleted_at = utcnow()
    record_audit(
        action=AuditAction.ITEM_TRASHED, object_type="item", object_id=str(item.id),
        detail=item.display_name,
    )


def restore_item(item: Item) -> None:
    """Put a trashed item back. Adds an audit row; the caller commits."""
    item.deleted_at = None
    record_audit(
        action=AuditAction.ITEM_RESTORED, object_type="item", object_id=str(item.id),
        detail=item.display_name,
    )


def trashed_items(workspace_id, *, only_eligible: bool = False, now=None):
    """The trashed items of a workspace (all workspaces when None), newest first."""
    statement = (
        select(Item)
        .where(Item.deleted_at.is_not(None))
        .order_by(Item.deleted_at.desc())
        .execution_options(include_trashed=True)
    )
    if workspace_id is not None:
        statement = statement.where(Item.workspace_id == workspace_id)
    if only_eligible:
        statement = statement.where(Item.deleted_at <= (now or utcnow()) - retention())
    return db.session.execute(statement).scalars().all()


def purge_eligible(workspace_id=None, *, now=None) -> int:
    """Permanently delete every trashed item past retention. Returns how many.

    Each purge is its own audit row, written in the same transaction as the delete, and
    the files are unlinked only after that commit, so a failed commit leaves the bytes
    where the surviving rows can still find them. An item that is trashed but not yet
    eligible is never touched.
    """
    purged = 0
    for item in trashed_items(workspace_id, only_eligible=True, now=now):
        blobs = blobs_of(Attachment.item_id == item.id)
        record_audit(
            action=AuditAction.ITEM_PURGED, object_type="item", object_id=str(item.id),
            detail=item.display_name, workspace_id=item.workspace_id,
        )
        db.session.delete(item)
        db.session.commit()
        delete_orphaned(current_app.config["UPLOAD_DIR"], blobs)
        purged += 1
    return purged

