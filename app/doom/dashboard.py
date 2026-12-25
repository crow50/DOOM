"""What the signed-in home page shows (#46).

Every query here starts from the workspace the person is acting in (the ordinary
Item query already skips the trash), so a dashboard never counts or lists a row from
anywhere else. It reads only; nothing on it is shared outward, so it carries nothing
a public share link does not already show to its owner.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import func, select

from .extensions import db
from .models import Attachment, Checkout, Item, Location, Movement, utcnow
from .workspaces import current_workspace_id

ATTENTION_LIMIT = 5
ACTIVITY_LIMIT = 8
RECENT_LIMIT = 6


@dataclass
class Activity:
    when: datetime
    text: str
    item_id: object | None = None


@dataclass
class Dashboard:
    location_count: int = 0
    item_count: int = 0
    shared_count: int = 0
    overdue: list = field(default_factory=list)
    unfiled_count: int = 0
    unfiled: list = field(default_factory=list)
    empty_count: int = 0
    empty: list = field(default_factory=list)
    activity: list[Activity] = field(default_factory=list)
    recent: list = field(default_factory=list)       # (item, thumbnail attachment or None)

    @property
    def is_new(self) -> bool:
        return self.location_count == 0 and self.item_count == 0

    @property
    def needs_attention(self) -> bool:
        return bool(self.overdue or self.unfiled_count or self.empty_count)


def build() -> Dashboard:
    ws = current_workspace_id()
    d = Dashboard()

    d.location_count = db.session.scalar(
        select(func.count()).select_from(Location).where(Location.workspace_id == ws)) or 0
    d.item_count = db.session.scalar(
        select(func.count()).select_from(Item).where(Item.workspace_id == ws)) or 0
    shared_items = db.session.scalar(
        select(func.count()).select_from(Item).where(
            Item.workspace_id == ws, Item.visibility == "shared")) or 0
    shared_locations = db.session.scalar(
        select(func.count()).select_from(Location).where(
            Location.workspace_id == ws, Location.visibility == "shared")) or 0
    d.shared_count = shared_items + shared_locations

    now = utcnow()
    d.overdue = db.session.execute(
        select(Checkout, Item)
        .join(Item, Item.id == Checkout.item_id)
        .where(Item.workspace_id == ws, Checkout.returned_at.is_(None),
               Checkout.due_back_at.is_not(None), Checkout.due_back_at < now)
        .order_by(Checkout.due_back_at)
        .limit(ATTENTION_LIMIT)
    ).all()

    unfiled = (Item.workspace_id == ws, Item.location_id.is_(None))
    d.unfiled_count = db.session.scalar(select(func.count()).select_from(Item).where(*unfiled)) or 0
    d.unfiled = db.session.execute(
        select(Item).where(*unfiled).order_by(Item.created_at.desc()).limit(ATTENTION_LIMIT)
    ).scalars().all()

    empty = (Item.workspace_id == ws, Item.quantity == 0)
    d.empty_count = db.session.scalar(select(func.count()).select_from(Item).where(*empty)) or 0
    d.empty = db.session.execute(
        select(Item).where(*empty).order_by(Item.updated_at.desc()).limit(ATTENTION_LIMIT)
    ).scalars().all()

    events: list[Activity] = []
    for movement, item in db.session.execute(
        select(Movement, Item).join(Item, Item.id == Movement.item_id)
        .where(Item.workspace_id == ws).order_by(Movement.created_at.desc()).limit(ACTIVITY_LIMIT)
    ):
        events.append(Activity(movement.created_at, f"{movement.kind}: {item.display_name}", item.id))
    for checkout, item in db.session.execute(
        select(Checkout, Item).join(Item, Item.id == Checkout.item_id)
        .where(Item.workspace_id == ws).order_by(Checkout.checked_out_at.desc()).limit(ACTIVITY_LIMIT)
    ):
        events.append(Activity(
            checkout.checked_out_at, f"checked out to {checkout.holder_name}: {item.display_name}", item.id))
    for attachment, item in db.session.execute(
        select(Attachment, Item).join(Item, Item.id == Attachment.item_id)
        .where(Attachment.workspace_id == ws).order_by(Attachment.created_at.desc()).limit(ACTIVITY_LIMIT)
    ):
        events.append(Activity(attachment.created_at, f"file added: {item.display_name}", item.id))
    d.activity = sorted(events, key=lambda e: e.when, reverse=True)[:ACTIVITY_LIMIT]

    d.recent = []
    items = db.session.execute(
        select(Item).where(Item.workspace_id == ws).order_by(Item.created_at.desc()).limit(RECENT_LIMIT)
    ).scalars().all()
    photos: dict = {}
    if items:
        for photo in db.session.execute(
            select(Attachment).where(
                Attachment.item_id.in_([i.id for i in items]), Attachment.kind == "photo",
                Attachment.thumbnail_name.is_not(None),
            ).order_by(Attachment.created_at)
        ).scalars():
            photos.setdefault(photo.item_id, photo)
    d.recent = [(item, photos.get(item.id)) for item in items]
    return d
