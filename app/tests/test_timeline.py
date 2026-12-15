"""The unified history shown on items and locations."""

from __future__ import annotations

from conftest import audit, login, open_share
from doom import movements
from doom.extensions import db
from doom.models import Checkout, Location, new_share_token
from doom.timeline import item_timeline, location_timeline


class TestItemTimeline:
    def test_merges_movements_checkouts_and_audit(self, client, alice, alice_item):
        movements.adjust(alice.id, alice_item.id, 2, note="restocked")
        db.session.add(Checkout(item_id=alice_item.id, actor_id=alice.id,
                                holder_name="Sam Baker", quantity=1))
        db.session.commit()
        audit("upload_stored", actor=alice, object_type="item",
              object_id=str(alice_item.id), detail="1 file(s)")

        events = item_timeline(alice_item, alice.id)
        kinds = {e.kind for e in events}
        assert kinds == {"movement", "checkout", "audit"}

        summaries = " ".join(e.summary for e in events)
        assert "Sam Baker" in summaries
        assert "Uploaded a file" in summaries

    def test_newest_first(self, alice, alice_item):
        audit("item_created", actor=alice, object_type="item",
              object_id=str(alice_item.id))
        audit("item_updated", actor=alice, object_type="item",
              object_id=str(alice_item.id))

        events = item_timeline(alice_item, alice.id)
        assert [e.at for e in events] == sorted(
            (e.at for e in events), reverse=True
        )

    def test_anonymous_share_view_is_flagged_and_keeps_its_ip(self, alice, alice_item):
        """The event an owner most needs to see.

        A shared link being opened has no signed-in actor, so it would be
        invisible if the timeline only showed events with one.
        """
        audit("share_viewed", object_type="item",
              object_id=str(alice_item.id), ip="203.0.113.9")

        events = item_timeline(alice_item, alice.id)
        anon = [e for e in events if e.anonymous]
        assert len(anon) == 1
        assert anon[0].ip == "203.0.113.9"
        assert "A shared link was opened" in anon[0].summary

    def test_does_not_double_count_movement_backed_audit_rows(self, alice, alice_item):
        # The module writes the Movement and its audit row; only the richer one shows.
        movements.adjust(alice.id, alice_item.id, 1)
        db.session.commit()

        events = item_timeline(alice_item, alice.id)
        assert len(events) == 1

    def test_only_this_object(self, alice, alice_item):
        audit("item_updated", actor=alice, object_type="item",
              object_id="00000000-0000-0000-0000-000000000000",
              detail="a different item")

        events = item_timeline(alice_item, alice.id)
        assert all("different item" != e.detail for e in events)


class TestLocationTimeline:
    def test_shows_what_moved_through(self, alice, alice_bin, alice_item):
        item = movements.capture(
            alice.id, name="Hand saw", location_id=alice_bin.id
        ).item
        db.session.commit()

        events = location_timeline(alice_bin, alice.id)
        assert any("captured here" in e.summary for e in events)
        assert any(item.name in e.summary for e in events)

    def test_shows_checkouts_taken_from_here(self, alice, alice_bin, alice_item):
        db.session.add(Checkout(
            item_id=alice_item.id, actor_id=alice.id, holder_name="Crew 2",
            quantity=1, from_location_id=alice_bin.id,
        ))
        db.session.commit()

        events = location_timeline(alice_bin, alice.id)
        assert any("Crew 2" in e.summary for e in events)

    def test_shows_its_own_audit_events(self, alice, alice_bin):
        audit("share_updated", actor=alice, object_type="location",
              object_id=str(alice_bin.id), detail="shared")

        events = location_timeline(alice_bin, alice.id)
        assert any("Changed sharing settings" in e.summary for e in events)


class TestRendered:
    def test_item_page_renders_history(self, client, alice):
        item = movements.capture(alice.id, name="Drill").item
        db.session.commit()

        login(client, "alice")
        body = client.get(f"/items/{item.id}").data
        assert b"Captured" in body

    def test_location_page_renders_history(self, client, alice, alice_bin):
        audit("location_created", actor=alice, object_type="location",
              object_id=str(alice_bin.id))

        login(client, "alice")
        body = client.get(f"/locations/{alice_bin.id}").data
        assert b"Created a location" in body

    def test_history_is_not_exposed_on_a_shared_page(self, client, alice, alice_bin):
        """Timestamps of visits describe when a place is occupied.

        The public serializer omits history entirely (T-20).
        """
        audit("location_updated", actor=alice, object_type="location",
              object_id=str(alice_bin.id), detail="renamed-marker")
        alice_bin.visibility = "shared"
        alice_bin.share_token = new_share_token()
        db.session.commit()

        response = open_share(client, alice_bin.share_token)
        assert response.status_code == 200
        assert b"renamed-marker" not in response.data
        assert b"History" not in response.data


def _later(call, *args, **kwargs):
    """One change per transaction, so each Movement gets its own timestamp."""
    outcome = call(*args, **kwargs)
    db.session.commit()
    return outcome


class TestMovementsReadFromKind:
    """The timeline says what a Movement was because the module recorded it (D-45)."""

    def test_an_items_history_names_each_kind(self, alice, alice_bin):
        shelf = Location(owner_id=alice.id, kind="bin", name="Garage shelf", depth=0)
        db.session.add(shelf)
        db.session.commit()

        item = _later(movements.capture, alice.id, name="Drill").item
        _later(movements.relocate, alice.id, item.id, alice_bin.id)
        _later(movements.relocate, alice.id, item.id, shelf.id)
        _later(movements.adjust, alice.id, item.id, 2)
        _later(movements.set_count, alice.id, item.id, 9)
        _later(movements.relocate, alice.id, item.id, alice_bin.id, kind=movements.Kind.RETURNED)
        _later(movements.relocate, alice.id, item.id, None)

        events = [e for e in item_timeline(item, alice.id) if e.kind == "movement"]

        assert [e.summary for e in reversed(events)] == [
            "Captured", "Filed", "Moved", "Count adjusted", "Count corrected",
            "Returned", "Unfiled",
        ]

    def test_the_users_note_is_shown_as_the_detail(self, alice, alice_item):
        _later(movements.adjust, alice.id, alice_item.id, -1, note="used one")

        (event,) = [e for e in item_timeline(alice_item, alice.id) if e.kind == "movement"]

        assert (event.summary, event.detail) == ("Count adjusted", "used one")

    def test_a_locations_history_says_what_happened_here(self, alice, alice_bin):
        shelf = Location(owner_id=alice.id, kind="bin", name="Garage shelf", depth=0)
        db.session.add(shelf)
        db.session.commit()

        item = _later(movements.capture, alice.id, name="Drill", location_id=alice_bin.id).item
        _later(movements.adjust, alice.id, item.id, 1)
        _later(movements.relocate, alice.id, item.id, shelf.id)       # out of the bin
        _later(movements.relocate, alice.id, item.id, alice_bin.id)   # back in

        events = [e for e in location_timeline(alice_bin, alice.id) if e.kind == "movement"]

        assert [e.summary for e in reversed(events)] == [
            "Drill captured here", "Drill - count adjusted", "Drill moved out", "Drill moved in",
        ]

    def test_a_capture_is_shown_once(self, alice):
        item = movements.capture(alice.id, name="Drill").item
        db.session.commit()

        events = item_timeline(item, alice.id)

        assert [e.summary for e in events] == ["Captured"]
