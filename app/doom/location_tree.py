"""The Location tree: the one place that knows its shape.

Four screens need to ask what is above or below a Location (the breadcrumb
trail, the delete note, the roll-up counts on the overview, the "inside"
dropdown, the destination labels on the item forms) and one needs to change it
(moving a Location). Each used to carry its own walker with its own loop guard,
and creating a too-deep Location was refused while moving one silently clamped.

``LocationTree.load`` reads the owner's whole tree in one query, and every
question after that is answered from memory: a handful of Locations per owner
makes one query cheaper than one per hop. Ownership is the ``WHERE`` clause of
that query, so a Location that is not the caller's is not in the tree at all
and every lookup of it behaves exactly like a miss (T-18).

The tree never commits. ``reparent`` mutates the loaded rows and the caller
commits, so it composes with the audit row the view writes.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterable

from sqlalchemy import select

from . import validation as v
from .extensions import db
from .models import Location
from .workspaces import workspace_id_for_user

logger = logging.getLogger(__name__)


class TreeError(ValueError):
    """The tree refuses this change. ``str()`` is safe to show the user."""


def _too_deep() -> TreeError:
    return TreeError(f"Locations can nest at most {v.LOCATION_DEPTH_MAX} deep.")


def child_depth(parent: Location | None) -> int:
    """Depth of a new Location inside ``parent`` (``None`` for top level)."""
    depth = parent.depth + 1 if parent is not None else 0
    if depth > v.LOCATION_DEPTH_MAX:
        raise _too_deep()
    return depth


class LocationTree:
    def __init__(self, rows: Iterable[Location]):
        #: In the order given: ``load`` sorts by depth then name, which is the
        #: order the dropdowns show.
        self._rows = list(rows)
        self._by_id = {row.id: row for row in self._rows}
        self._children: dict[uuid.UUID, list[Location]] = {}
        for row in self._rows:
            if row.parent_id is not None:
                self._children.setdefault(row.parent_id, []).append(row)

    @classmethod
    def load(cls, owner_id: uuid.UUID) -> LocationTree:
        """The whole tree of the workspace ``owner_id`` (a user id) acts in."""
        rows = db.session.execute(
            select(Location)
            .where(Location.workspace_id == workspace_id_for_user(owner_id))
            .order_by(Location.depth, Location.name)
        ).scalars().all()
        return cls(rows)

    # -- lookups ---------------------------------------------------------

    def ordered(self) -> list[Location]:
        """Every Location, shallowest first, then by name."""
        return list(self._rows)

    def get(self, location_id: uuid.UUID) -> Location | None:
        return self._by_id.get(location_id)

    def chain(self, location_id: uuid.UUID) -> list[Location]:
        """``location_id`` and its ancestors, nearest first, root last.

        Bounded by ``LOCATION_DEPTH_MAX`` and cycle-safe, so a malformed tree
        ends a walk instead of looping forever. A cycle is logged: it means a
        bad edit got through, and someone should look.
        """
        walk: list[Location] = []
        seen: set[uuid.UUID] = set()
        node = self._by_id.get(location_id)

        while node is not None and len(walk) <= v.LOCATION_DEPTH_MAX:
            if node.id in seen:
                logger.error(
                    "location_cycle_detected",
                    extra={"extra_fields": {"location_id": str(node.id)}},
                )
                break
            seen.add(node.id)
            walk.append(node)
            node = self._by_id.get(node.parent_id) if node.parent_id else None

        return walk

    def path(self, location_id: uuid.UUID) -> list[Location]:
        """From the root down to ``location_id``; empty if it is not in the tree."""
        return list(reversed(self.chain(location_id)))

    def path_label(self, location_id: uuid.UUID) -> str:
        return " / ".join(node.name for node in self.path(location_id))

    def descendants(self, location_id: uuid.UUID) -> set[uuid.UUID]:
        """``location_id`` and every Location below it."""
        seen: set[uuid.UUID] = set()
        stack = [location_id]
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            stack.extend(child.id for child in self._children.get(current, ()))
        return seen

    def height(self, location_id: uuid.UUID) -> int:
        """How many levels sit below ``location_id`` (0 for a leaf)."""
        deepest = 0
        seen = {location_id}
        level = [location_id]
        while level:
            below = [
                child.id
                for parent in level
                for child in self._children.get(parent, ())
                if child.id not in seen
            ]
            seen.update(below)
            if below:
                deepest += 1
            level = below
        return deepest

    # -- the one change --------------------------------------------------

    def reparent(self, location: Location, parent_id: uuid.UUID | None) -> None:
        """Put ``location`` (and its subtree) inside ``parent_id``, or at the top.

        Raises ``TreeError`` before changing anything if the move would put a
        Location inside itself or push the subtree past ``LOCATION_DEPTH_MAX``.
        Creating refuses over-deep nesting, so moving does too; it used to clamp
        the cached depth and let the real nesting exceed the limit.
        """
        parent = None
        if parent_id is not None:
            parent = self._by_id.get(parent_id)
            if parent is None:
                raise TreeError("That location does not exist.")
            if parent.id in self.descendants(location.id):
                raise TreeError("A location cannot be moved inside itself.")

        depth = parent.depth + 1 if parent is not None else 0
        moved = parent_id != location.parent_id
        # Only a real move can overflow. An edit that leaves the parent alone
        # must not start failing because older data was already clamped.
        if moved and depth + self.height(location.id) > v.LOCATION_DEPTH_MAX:
            raise _too_deep()

        if moved:
            if location.parent_id in self._children:
                self._children[location.parent_id] = [
                    row for row in self._children[location.parent_id] if row.id != location.id
                ]
            if parent is not None:
                self._children.setdefault(parent.id, []).append(location)

        location.parent_id = parent.id if parent is not None else None
        location.depth = depth
        self._reindex(location)

    def _reindex(self, root: Location) -> None:
        """Recompute the cached depth below ``root``."""
        stack = [root]
        seen = {root.id}
        while stack:
            node = stack.pop()
            for child in self._children.get(node.id, ()):
                if child.id in seen:
                    continue
                seen.add(child.id)
                # Defensive: a subtree stored deeper than the limit is clamped
                # rather than made worse. ``reparent`` refuses to create one.
                child.depth = min(node.depth + 1, v.LOCATION_DEPTH_MAX)
                stack.append(child)
