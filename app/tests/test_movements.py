"""The Movement module: the one place an Item's Location or count changes.

These tests call ``doom.movements`` directly - an actor id and the application
context, no request - because that is its interface (D-45).  Route-level tests
elsewhere only check that each view is wired to it.
"""

from __future__ import annotations

import uuid

import pytest

from doom import movements
from doom.audit_labels import AuditAction
from doom.extensions import db
from doom.models import AuditLog, Checkout, Item, Location, Movement, utcnow


def make_bin(owner, name="Spare bin") -> Location:
    node = Location(owner_id=owner.id, kind="bin", name=name, depth=0)
    db.session.add(node)
    db.session.commit()
    return node


def unfiled_item(owner, name="Loose screws", quantity=1) -> Item:
    item = Item(owner_id=owner.id, name=name, quantity=quantity)
    db.session.add(item)
    db.session.commit()
    return item


def audit_actions_for(item) -> list[str]:
    rows = db.session.execute(
        db.select(AuditLog).where(AuditLog.object_id == str(item.id)).order_by(AuditLog.seq)
    ).scalars().all()
    return [row.action for row in rows]


class TestFiling:
    def test_filing_an_unfiled_item_records_a_filed_movement(self, alice, alice_bin):
        item = unfiled_item(alice)

        outcome = movements.relocate(alice.id, item.id, alice_bin.id)
        db.session.commit()

        db.session.refresh(item)
        assert item.location_id == alice_bin.id

        (movement,) = outcome.movements
        assert movement.kind == "filed"
        assert movement.from_location_id is None
        assert movement.to_location_id == alice_bin.id
        assert movement.actor_id == alice.id
        assert audit_actions_for(item) == ["item_moved"]

    def test_moving_between_locations_records_a_moved_movement(self, alice, alice_item, alice_bin):
        shelf = make_bin(alice, "Garage shelf")

        outcome = movements.relocate(alice.id, alice_item.id, shelf.id)
        db.session.commit()

        db.session.refresh(alice_item)
        assert alice_item.location_id == shelf.id

        (movement,) = outcome.movements
        assert movement.kind == "moved"
        assert movement.from_location_id == alice_bin.id
        assert movement.to_location_id == shelf.id


class TestUnfiling:
    def test_relocating_to_nowhere_unfiles_the_item(self, alice, alice_item, alice_bin):
        outcome = movements.relocate(alice.id, alice_item.id, None)
        db.session.commit()

        db.session.refresh(alice_item)
        assert alice_item.location_id is None

        (movement,) = outcome.movements
        assert movement.kind == "unfiled"
        assert movement.from_location_id == alice_bin.id
        assert movement.to_location_id is None


class TestNoOp:
    def test_relocating_to_the_current_location_records_nothing(self, alice, alice_item, alice_bin):
        outcome = movements.relocate(alice.id, alice_item.id, alice_bin.id)
        db.session.commit()

        assert outcome.movements == ()
        assert audit_actions_for(alice_item) == []

    def test_unfiling_an_unfiled_item_records_nothing(self, alice):
        item = unfiled_item(alice)

        outcome = movements.relocate(alice.id, item.id, None)

        assert outcome.movements == ()


class TestOwnership:
    """Both ends are checked, and "not yours" is indistinguishable from "not there" (D-06, T-18)."""

    def test_a_destination_that_is_not_the_actors_is_refused(self, alice, alice_item, alice_bin, bob):
        elsewhere = make_bin(bob, "Bob's tote")

        with pytest.raises(movements.MovementRefused):
            movements.relocate(alice.id, alice_item.id, elsewhere.id)
        db.session.rollback()

        db.session.refresh(alice_item)
        assert alice_item.location_id == alice_bin.id
        assert db.session.execute(db.select(Movement)).scalars().all() == []

    def test_an_item_that_is_not_the_actors_is_refused(self, alice, alice_bin, bob):
        theirs = unfiled_item(bob, "Bob's saw")

        with pytest.raises(movements.MovementRefused):
            movements.relocate(alice.id, theirs.id, alice_bin.id)
        db.session.rollback()

        db.session.refresh(theirs)
        assert theirs.location_id is None

    def test_an_id_that_does_not_exist_is_refused_the_same_way(self, alice, alice_item):
        with pytest.raises(movements.MovementRefused) as missing:
            movements.relocate(alice.id, alice_item.id, uuid.uuid4())

        db.session.rollback()
        with pytest.raises(movements.MovementRefused) as malformed:
            movements.relocate(alice.id, alice_item.id, "not-a-uuid")

        assert str(missing.value) == str(malformed.value)

    def test_a_refusal_leaves_a_denial_row_that_survives_the_rollback(self, alice, alice_item, bob):
        elsewhere = make_bin(bob, "Bob's tote")

        with pytest.raises(movements.MovementRefused):
            movements.relocate(alice.id, alice_item.id, elsewhere.id)
        db.session.rollback()  # what a view does with a refusal

        denied = db.session.execute(
            db.select(AuditLog).where(AuditLog.action == "access_denied")
        ).scalars().all()
        assert [(r.object_type, r.object_id, r.actor_user_id) for r in denied] == [
            ("location", str(elsewhere.id), alice.id)
        ]

    def test_a_denial_does_not_commit_the_callers_pending_work(self, alice, alice_item, bob):
        elsewhere = make_bin(bob, "Bob's tote")
        alice_item.name = "half-finished edit"  # pending in the caller's transaction

        with pytest.raises(movements.MovementRefused):
            movements.relocate(alice.id, alice_item.id, elsewhere.id)
        db.session.rollback()

        db.session.refresh(alice_item)
        assert alice_item.name == "Cordless drill"

    def test_a_malformed_id_is_refused_without_a_denial_row(self, alice, alice_item):
        with pytest.raises(movements.MovementRefused):
            movements.relocate(alice.id, alice_item.id, "not-a-uuid")
        db.session.rollback()

        assert db.session.execute(
            db.select(AuditLog).where(AuditLog.action == "access_denied")
        ).scalars().all() == []

    def test_a_denial_does_not_wait_forever_on_the_callers_own_audit_write(self, alice, alice_item, bob):
        from doom.security.audit import record_audit

        elsewhere = make_bin(bob, "Bob's tote")
        # The caller has already appended to the chain in this transaction, so
        # it holds the chain lock the denial row's own session would need.
        record_audit(action=AuditAction.ITEM_UPDATED, object_type="item",
                     object_id=str(alice_item.id), actor_id=alice.id)

        with pytest.raises(movements.MovementRefused):
            movements.relocate(alice.id, alice_item.id, elsewhere.id)


class TestAuditPairing:
    def test_a_failed_audit_write_fails_the_change_instead_of_passing_silently(
        self, alice, alice_item, alice_bin, monkeypatch
    ):
        from doom.security.audit import AuditFailed

        shelf = make_bin(alice, "Garage shelf")

        def broken(self):
            raise RuntimeError("audit chain unavailable")

        monkeypatch.setattr(AuditLog, "compute_hash", broken)

        with pytest.raises(AuditFailed):
            movements.relocate(alice.id, alice_item.id, shelf.id)
        db.session.rollback()  # what the request does with a failure

        db.session.refresh(alice_item)
        assert alice_item.location_id == alice_bin.id
        assert db.session.execute(db.select(Movement)).scalars().all() == []


class TestAdjusting:
    def test_adjusting_changes_the_count_and_records_an_adjusted_movement(
        self, alice, alice_item, alice_bin
    ):
        outcome = movements.adjust(alice.id, alice_item.id, -2, note="used on site")
        db.session.commit()

        db.session.refresh(alice_item)
        assert alice_item.quantity == 1
        assert outcome.item.quantity == 1

        (movement,) = outcome.movements
        assert movement.kind == "adjusted"
        assert movement.delta_qty == -2
        assert movement.reason == "used on site"
        # A count change names the Item's current Location on both ends, so it
        # shows on that Location's timeline.
        assert movement.from_location_id == alice_bin.id
        assert movement.to_location_id == alice_bin.id
        assert audit_actions_for(alice_item) == ["item_quantity_adjusted"]

    def test_a_count_below_zero_is_refused(self, alice, alice_item):
        with pytest.raises(movements.MovementRefused):
            movements.adjust(alice.id, alice_item.id, -4)  # holds 3
        db.session.rollback()

        db.session.refresh(alice_item)
        assert alice_item.quantity == 3
        assert db.session.execute(db.select(Movement)).scalars().all() == []

    def test_a_count_above_the_maximum_is_refused(self, alice, alice_item):
        from doom import validation as v

        with pytest.raises(movements.MovementRefused):
            movements.adjust(alice.id, alice_item.id, v.QUANTITY_MAX)  # 3 + max overshoots
        db.session.rollback()

        db.session.refresh(alice_item)
        assert alice_item.quantity == 3


class TestCheckoutFloor:
    """What is signed out cannot be removed from the count (D-29)."""

    def check_out(self, user, item, quantity, *, returned=False):
        db.session.add(Checkout(
            item_id=item.id, actor_id=user.id, holder_name="Roofing crew",
            quantity=quantity, returned_at=utcnow() if returned else None,
        ))
        db.session.commit()

    def test_adjusting_below_the_open_checkouts_is_refused(self, alice, alice_item):
        self.check_out(alice, alice_item, 2)  # 3 owned, 2 out

        with pytest.raises(movements.MovementRefused):
            movements.adjust(alice.id, alice_item.id, -2)  # would leave 1 < 2 out
        db.session.rollback()

        db.session.refresh(alice_item)
        assert alice_item.quantity == 3

    def test_adjusting_down_to_exactly_the_open_checkouts_is_allowed(self, alice, alice_item):
        self.check_out(alice, alice_item, 2)

        outcome = movements.adjust(alice.id, alice_item.id, -1)

        assert outcome.item.quantity == 2

    def test_a_returned_checkout_no_longer_holds_the_count_up(self, alice, alice_item):
        self.check_out(alice, alice_item, 2, returned=True)

        outcome = movements.adjust(alice.id, alice_item.id, -3)

        assert outcome.item.quantity == 0


class TestCorrecting:
    """The edit form states a count; the delta is worked out under the lock (D-18, D-45)."""

    def test_setting_a_count_records_the_difference_as_a_corrected_movement(
        self, alice, alice_item, alice_bin
    ):
        outcome = movements.set_count(alice.id, alice_item.id, 5, note="recounted")
        db.session.commit()

        db.session.refresh(alice_item)
        assert alice_item.quantity == 5

        (movement,) = outcome.movements
        assert movement.kind == "corrected"
        assert movement.delta_qty == 2
        assert movement.reason == "recounted"
        assert movement.from_location_id == alice_bin.id
        assert movement.to_location_id == alice_bin.id

    def test_setting_the_count_it_already_has_records_nothing(self, alice, alice_item):
        outcome = movements.set_count(alice.id, alice_item.id, 3)

        assert outcome.movements == ()

    def test_the_difference_comes_from_the_current_count_not_a_stale_read(self, alice, alice_item):
        # alice_item was loaded holding 3.  Another request changes it to 10
        # before this one takes the lock.
        from sqlalchemy.orm import Session

        with Session(db.engine) as other:
            other.execute(db.update(Item).where(Item.id == alice_item.id).values(quantity=10))
            other.commit()

        outcome = movements.set_count(alice.id, alice_item.id, 4)

        (movement,) = outcome.movements
        assert movement.delta_qty == -6      # 10 -> 4, not 3 -> 4
        assert outcome.item.quantity == 4

    def test_setting_a_count_below_the_open_checkouts_is_refused(self, alice, alice_item):
        db.session.add(Checkout(item_id=alice_item.id, actor_id=alice.id,
                                holder_name="Roofing crew", quantity=2))
        db.session.commit()

        with pytest.raises(movements.MovementRefused):
            movements.set_count(alice.id, alice_item.id, 1)


class TestCapture:
    def test_capturing_into_a_location_creates_the_item_and_its_first_movement(self, alice, alice_bin):
        outcome = movements.capture(alice.id, name="Wood screws", location_id=alice_bin.id, quantity=40)
        db.session.commit()

        item = outcome.item
        db.session.refresh(item)
        assert (item.owner_id, item.name, item.quantity) == (alice.id, "Wood screws", 40)
        assert item.location_id == alice_bin.id

        (movement,) = outcome.movements
        assert movement.kind == "captured"
        assert movement.item_id == item.id
        assert movement.from_location_id is None
        assert movement.to_location_id == alice_bin.id
        assert movement.delta_qty == 40
        assert audit_actions_for(item) == ["item_created"]

    def test_capturing_with_no_location_makes_an_unfiled_item(self, alice):
        outcome = movements.capture(alice.id, name="Mystery cable")

        (movement,) = outcome.movements
        assert outcome.item.location_id is None
        assert movement.to_location_id is None
        assert outcome.item.quantity == 1 and movement.delta_qty == 1

    def test_the_full_form_is_recorded_as_created_not_captured(self, alice, alice_bin):
        outcome = movements.capture(
            alice.id, name="Impact driver", location_id=alice_bin.id,
            description="18V", kind=movements.Kind.CREATED,
        )

        assert outcome.movements[0].kind == "created"
        assert outcome.item.description == "18V"

    def test_capturing_into_someone_elses_location_creates_nothing(self, alice, bob):
        theirs = make_bin(bob, "Bob's tote")

        with pytest.raises(movements.MovementRefused):
            movements.capture(alice.id, name="Sneaky", location_id=theirs.id)
        db.session.rollback()

        assert db.session.execute(db.select(Item)).scalars().all() == []

    def test_a_starting_count_outside_the_bounds_is_refused(self, alice):
        from doom import validation as v

        with pytest.raises(movements.MovementRefused):
            movements.capture(alice.id, name="Too many", quantity=v.QUANTITY_MAX + 1)
        db.session.rollback()

        assert db.session.execute(db.select(Item)).scalars().all() == []


class TestReturning:
    def test_putting_an_item_back_where_it_came_from_is_a_returned_movement(
        self, alice, alice_item, alice_bin
    ):
        shelf = make_bin(alice, "Garage shelf")
        movements.relocate(alice.id, alice_item.id, shelf.id)  # it was moved while out

        outcome = movements.relocate(
            alice.id, alice_item.id, alice_bin.id, kind=movements.Kind.RETURNED
        )

        (movement,) = outcome.movements
        assert movement.kind == "returned"
        assert movement.from_location_id == shelf.id
        assert movement.to_location_id == alice_bin.id
        assert outcome.item.location_id == alice_bin.id

    def test_a_return_to_where_it_already_is_records_nothing(self, alice, alice_item, alice_bin):
        outcome = movements.relocate(
            alice.id, alice_item.id, alice_bin.id, kind=movements.Kind.RETURNED
        )

        assert outcome.movements == ()

    def test_only_a_return_may_override_the_derived_kind(self, alice, alice_item):
        shelf = make_bin(alice, "Garage shelf")

        with pytest.raises(ValueError):
            movements.relocate(alice.id, alice_item.id, shelf.id, kind=movements.Kind.FILED)


class TestNotes:
    def test_a_note_longer_than_the_column_is_cut_not_a_database_error(self, alice, alice_item):
        from doom import validation as v

        shelf = make_bin(alice, "Garage shelf")

        outcome = movements.relocate(alice.id, alice_item.id, shelf.id, note="x" * 500)
        db.session.commit()

        assert outcome.movements[0].reason == "x" * v.MOVEMENT_REASON_MAX

    def test_the_note_is_kept_with_the_movement(self, alice, alice_item):
        shelf = make_bin(alice, "Garage shelf")

        outcome = movements.relocate(alice.id, alice_item.id, shelf.id, note="out of the rain")

        assert outcome.movements[0].reason == "out of the rain"


class TestUnfilingContents:
    """Deleting a Location makes everything in it an Unfiled Item - and says so."""

    def test_every_item_in_the_given_locations_is_unfiled_with_a_movement(self, alice, alice_bin):
        drill = Item(owner_id=alice.id, location_id=alice_bin.id, name="Drill", quantity=1)
        child = make_bin(alice, "Lid pocket")
        saw = Item(owner_id=alice.id, location_id=child.id, name="Saw", quantity=1)
        elsewhere = make_bin(alice, "Untouched shelf")
        kept = Item(owner_id=alice.id, location_id=elsewhere.id, name="Level", quantity=1)
        db.session.add_all([drill, saw, kept])
        db.session.commit()

        made = movements.unfile_all(
            alice.id, [alice_bin.id, child.id], note="location deleted: Alice's tote"
        )
        db.session.commit()

        assert sorted((m.kind, m.reason) for m in made) == [
            ("unfiled", "location deleted: Alice's tote")
        ] * 2
        assert {m.from_location_id for m in made} == {alice_bin.id, child.id}
        assert all(m.to_location_id is None for m in made)
        for item in (drill, saw, kept):
            db.session.refresh(item)
        assert (drill.location_id, saw.location_id) == (None, None)
        assert kept.location_id == elsewhere.id

    def test_another_accounts_items_are_never_touched(self, alice, bob):
        theirs = make_bin(bob, "Bob's tote")
        saw = Item(owner_id=bob.id, location_id=theirs.id, name="Bob's saw", quantity=1)
        db.session.add(saw)
        db.session.commit()

        made = movements.unfile_all(alice.id, [theirs.id], note="location deleted: x")
        db.session.commit()

        assert made == []
        db.session.refresh(saw)
        assert saw.location_id == theirs.id


class TestRecentDestinations:
    """Where Items were last put, newest first - not where a count was last changed."""

    def file_into(self, user, item, location):
        movements.relocate(user.id, item.id, location.id)
        db.session.commit()  # separate transactions, so created_at differs

    def test_lists_distinct_locations_most_recent_first(self, alice):
        a, b, c = make_bin(alice, "A"), make_bin(alice, "B"), make_bin(alice, "C")
        first, second = unfiled_item(alice, "one"), unfiled_item(alice, "two")

        self.file_into(alice, first, a)
        self.file_into(alice, second, b)
        self.file_into(alice, first, c)
        self.file_into(alice, second, a)  # A again: moves to the front, appears once

        assert movements.recent_destinations(alice.id, 10) == [a.id, c.id, b.id]

    def test_respects_the_limit(self, alice):
        a, b = make_bin(alice, "A"), make_bin(alice, "B")
        item = unfiled_item(alice)
        self.file_into(alice, item, a)
        self.file_into(alice, item, b)

        assert movements.recent_destinations(alice.id, 1) == [b.id]

    def test_a_count_change_does_not_make_a_location_recent(self, alice, alice_item, alice_bin):
        other = make_bin(alice, "Other")
        self.file_into(alice, unfiled_item(alice), other)

        movements.adjust(alice.id, alice_item.id, -1)  # stamps alice_bin on both ends
        db.session.commit()
        movements.set_count(alice.id, alice_item.id, 1)
        db.session.commit()

        assert movements.recent_destinations(alice.id, 10) == [other.id]

    def test_unfiling_is_not_a_destination(self, alice, alice_item):
        movements.relocate(alice.id, alice_item.id, None)
        db.session.commit()

        assert movements.recent_destinations(alice.id, 10) == []

    def test_only_the_actors_own_items_count(self, alice, bob):
        theirs = make_bin(bob, "Bob's tote")
        self.file_into(bob, unfiled_item(bob, "Bob's saw"), theirs)

        assert movements.recent_destinations(alice.id, 10) == []

    def test_a_location_that_has_since_been_deleted_is_not_listed(self, alice):
        gone, kept = make_bin(alice, "Gone"), make_bin(alice, "Kept")
        item = unfiled_item(alice)
        self.file_into(alice, item, gone)
        self.file_into(alice, item, kept)
        db.session.delete(gone)
        db.session.commit()

        assert movements.recent_destinations(alice.id, 10) == [kept.id]


class TestConcurrency:
    """The row lock is what makes the floor real when two requests race (D-18, D-29, D-45)."""

    def test_two_simultaneous_adjustments_cannot_both_spend_the_same_units(self, app, alice, alice_item):
        import threading

        actor_id, item_id = alice.id, alice_item.id   # plain values: the threads use their own sessions
        ready = threading.Barrier(2)
        results: list[str] = []

        def take_two():
            with app.app_context():
                try:
                    ready.wait(timeout=10)
                    movements.adjust(actor_id, item_id, -2)   # holds 3: only one can succeed
                    db.session.commit()
                    results.append("ok")
                except movements.MovementRefused:
                    db.session.rollback()
                    results.append("refused")
                finally:
                    db.session.remove()

        threads = [threading.Thread(target=take_two) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        assert sorted(results) == ["ok", "refused"]
        db.session.expire_all()
        assert db.session.get(Item, item_id).quantity == 1


class TestKindIsAClosedSet:
    """The database refuses what the module would never write (D-01: every bound in one place)."""

    @pytest.mark.parametrize("bad", [None, "teleported", ""])
    def test_a_movement_needs_one_of_the_known_kinds(self, alice, alice_item, bad):
        from sqlalchemy.exc import IntegrityError

        db.session.add(Movement(item_id=alice_item.id, actor_id=alice.id, kind=bad))

        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()

    def test_the_enum_and_the_database_agree_on_the_set(self):
        from doom import validation as v

        assert {kind.value for kind in movements.Kind} == set(v.MOVEMENT_KINDS)
