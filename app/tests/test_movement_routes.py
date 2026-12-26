"""Each view that changes an Item's place or count is wired to ``doom.movements``.

The rules themselves (kinds, bounds, ownership, audit pairing) are tested
against the module in ``test_movements.py``.  These check only that a request
reaches it and the user is told what happened.
"""

from __future__ import annotations

from conftest import login, sync
from doom.extensions import db
from doom.models import Checkout, Item, Location, Movement


def only_movement(item) -> Movement:
    sync()
    return db.session.execute(
        db.select(Movement).where(Movement.item_id == item.id).order_by(Movement.created_at.desc())
    ).scalars().first()


def an_unfiled_item(owner, name="Loose screws") -> Item:
    item = Item(owner_id=owner.id, name=name, quantity=1)
    db.session.add(item)
    db.session.commit()
    return item


class TestFilingRoute:
    def test_filing_records_a_filed_movement_and_says_where(self, client, alice, alice_bin):
        item = an_unfiled_item(alice)
        login(client, "alice")

        response = client.post(
            f"/items/{item.id}/move", data={"location_id": str(alice_bin.id)},
            follow_redirects=True,
        )

        sync()
        db.session.refresh(item)
        assert item.location_id == alice_bin.id
        assert only_movement(item).kind == "filed"
        assert b"Moved to Alice" in response.data


class TestTheOrphanFilingRouteIsGone:
    """POST /items/<id>/file had no caller; the item page files through /move (#111)."""

    def test_the_endpoint_does_not_exist(self, app, client, alice, alice_bin):
        item = an_unfiled_item(alice)
        login(client, "alice")

        response = client.post(f"/items/{item.id}/file", data={"location_id": str(alice_bin.id)})

        assert response.status_code == 404
        assert "items.file_item" not in {rule.endpoint for rule in app.url_map.iter_rules()}
        db.session.refresh(item)
        assert item.location_id is None

    def test_no_view_redirects_to_a_raw_referrer(self):
        """The acceptance line: only security/redirects.py touches request.referrer."""
        import pathlib

        import doom

        root = pathlib.Path(doom.__file__).parent
        users = sorted(
            str(path.relative_to(root)) for path in root.rglob("*.py")
            if "request.referrer" in path.read_text()
        )
        assert users == ["security/redirects.py"]


class TestMoveRoute:
    def test_moving_records_a_moved_movement_with_the_users_reason(self, client, alice, alice_item):
        shelf = Location(owner_id=alice.id, kind="bin", name="Garage shelf", depth=0)
        db.session.add(shelf)
        db.session.commit()
        login(client, "alice")

        response = client.post(
            f"/items/{alice_item.id}/move",
            data={"location_id": str(shelf.id), "reason": "tidying"},
            follow_redirects=True,
        )

        movement = only_movement(alice_item)
        assert (movement.kind, movement.reason) == ("moved", "tidying")
        assert b"Moved to Garage shelf" in response.data


class TestAdjustRoute:
    def test_adjusting_records_an_adjusted_movement_and_reports_the_count(self, client, alice, alice_item):
        login(client, "alice")

        response = client.post(
            f"/items/{alice_item.id}/adjust", data={"delta": "-1", "reason": "used one"},
            follow_redirects=True,
        )

        movement = only_movement(alice_item)
        assert (movement.kind, movement.delta_qty, movement.reason) == ("adjusted", -1, "used one")
        assert b"Count is now 2" in response.data

    def test_adjusting_below_what_is_checked_out_is_refused_and_says_so(self, client, alice, alice_item):
        db.session.add(Checkout(item_id=alice_item.id, actor_id=alice.id,
                                holder_name="Roofing crew", quantity=2))
        db.session.commit()
        login(client, "alice")

        response = client.post(
            f"/items/{alice_item.id}/adjust", data={"delta": "-2"}, follow_redirects=True
        )

        sync()
        db.session.refresh(alice_item)
        assert alice_item.quantity == 3
        assert b"2 are checked out" in response.data


def movements_of(item) -> list[Movement]:
    sync()
    return db.session.execute(
        db.select(Movement).where(Movement.item_id == item.id).order_by(Movement.created_at, Movement.kind)
    ).scalars().all()


class TestEditRoute:
    def edit(self, client, item, **fields):
        data = {"name": item.name, "quantity": str(item.quantity),
                "location_id": str(item.location_id or ""), **fields}
        return client.post(f"/items/{item.id}/edit", data=data, follow_redirects=True)

    def test_changing_both_location_and_count_records_two_movements(self, client, alice, alice_item):
        shelf = Location(owner_id=alice.id, kind="bin", name="Garage shelf", depth=0)
        db.session.add(shelf)
        db.session.commit()
        login(client, "alice")

        self.edit(client, alice_item, quantity="5", location_id=str(shelf.id))

        assert sorted(m.kind for m in movements_of(alice_item)) == ["corrected", "moved"]
        sync()
        db.session.refresh(alice_item)
        assert (alice_item.quantity, alice_item.location_id) == (5, shelf.id)

    def test_blanking_the_location_unfiles_the_item(self, client, alice, alice_item):
        login(client, "alice")

        self.edit(client, alice_item, location_id="")

        assert [m.kind for m in movements_of(alice_item)] == ["unfiled"]

    def test_editing_only_the_name_records_no_movement(self, client, alice, alice_item):
        login(client, "alice")

        self.edit(client, alice_item, name="Impact driver")

        assert movements_of(alice_item) == []
        sync()
        db.session.refresh(alice_item)
        assert alice_item.name == "Impact driver"

    def test_a_count_below_what_is_checked_out_is_refused_and_nothing_is_saved(
        self, client, alice, alice_item
    ):
        db.session.add(Checkout(item_id=alice_item.id, actor_id=alice.id,
                                holder_name="Roofing crew", quantity=2))
        db.session.commit()
        login(client, "alice")

        response = self.edit(client, alice_item, name="Renamed", quantity="1")

        sync()
        db.session.refresh(alice_item)
        assert (alice_item.name, alice_item.quantity) == ("Cordless drill", 3)
        assert b"2 are checked out" in response.data


class TestCaptureRoutes:
    def test_quick_capture_records_a_captured_movement(self, client, alice, alice_bin):
        login(client, "alice")

        client.post("/items/quick", data={"name": "Wood screws", "location_id": str(alice_bin.id)},
                    follow_redirects=True)

        sync()
        item = db.session.execute(db.select(Item)).scalar_one()
        movement = only_movement(item)
        assert (movement.kind, movement.to_location_id) == ("captured", alice_bin.id)

    def test_the_full_form_records_a_created_movement(self, client, alice):
        login(client, "alice")

        client.post("/items/new", data={"name": "Impact driver", "quantity": "2", "location_id": ""},
                    follow_redirects=True)

        sync()
        item = db.session.execute(db.select(Item)).scalar_one()
        movement = only_movement(item)
        assert (movement.kind, movement.delta_qty) == ("created", 2)


class TestLocationDeleteRoute:
    def test_deleting_a_location_leaves_its_items_unfiled_with_a_trace(self, client, alice):
        site = Location(owner_id=alice.id, kind="site", name="Depot", depth=0)
        db.session.add(site)
        db.session.flush()
        shelf = Location(owner_id=alice.id, parent_id=site.id, kind="shelf", name="Shelf 2", depth=1)
        db.session.add(shelf)
        db.session.flush()
        bin_ = Location(owner_id=alice.id, parent_id=shelf.id, kind="bin", name="Red tote", depth=2)
        db.session.add(bin_)
        db.session.flush()
        on_shelf = Item(owner_id=alice.id, location_id=shelf.id, name="Level", quantity=1)
        in_bin = Item(owner_id=alice.id, location_id=bin_.id, name="Tape", quantity=1)
        db.session.add_all([on_shelf, in_bin])
        db.session.commit()
        login(client, "alice")

        client.post(f"/locations/{shelf.id}/delete", data={"current_password": "a-long-enough-passphrase"}, follow_redirects=True)

        sync()
        for item in (on_shelf, in_bin):
            db.session.refresh(item)
            assert item.location_id is None            # still here, now Unfiled
        # The foreign keys null the old Location on the Movement; the path in
        # the note is what remembers where it was.
        for item in (on_shelf, in_bin):
            assert [(m.kind, m.reason) for m in movements_of(item)] == [
                ("unfiled", "location deleted: Depot / Shelf 2")
            ]


class TestSeed:
    def test_every_demo_item_starts_with_a_created_movement(self, app):
        result = app.test_cli_runner().invoke(args=["seed"])
        assert result.exit_code == 0, result.output

        sync()
        items = db.session.execute(db.select(Item)).scalars().all()
        assert items
        for item in items:
            assert [m.kind for m in movements_of(item)] == ["created"]


class TestRecentGroupInTheLocationPicker:
    """The picker leads with where Items were last put (D-31) - not where a count last changed."""

    def picker(self, client):
        return client.get("/items/quick").data

    def test_filing_into_a_location_makes_it_a_recent_choice(self, client, alice, alice_bin):
        item = an_unfiled_item(alice)
        login(client, "alice")
        client.post(f"/items/{item.id}/move", data={"location_id": str(alice_bin.id)})

        assert b"- all locations -" in self.picker(client)

    def test_adjusting_a_count_does_not(self, client, alice, alice_item):
        login(client, "alice")
        client.post(f"/items/{alice_item.id}/adjust", data={"delta": "-1"})

        assert b"- all locations -" not in self.picker(client)


class TestFilingEndsOnTheItem:
    """Filing ends on the Item's own page, like move and adjust, whatever the Referer says."""

    def fail_to_file(self, client, item, referer):
        return client.post(
            f"/items/{item.id}/move",
            data={"location_id": "not-one-of-my-locations"},   # fails the form's own choices
            headers={"Referer": referer},
        )

    def test_a_foreign_referrer_is_not_followed(self, client, alice):
        item = an_unfiled_item(alice)
        login(client, "alice")

        response = self.fail_to_file(client, item, "https://evil.example/phish")

        assert response.status_code == 302
        assert response.headers["Location"] == f"/items/{item.id}"

    def test_our_own_referrer_is_not_followed_either(self, app, client, alice):
        item = an_unfiled_item(alice)
        login(client, "alice")
        # "Ours" is whatever PUBLIC_BASE_URL says: it differs between a local run and CI.
        origin = app.config["PUBLIC_BASE_URL"].rstrip("/")

        response = self.fail_to_file(client, item, f"{origin}/items/?q=screws")

        assert response.headers["Location"] == f"/items/{item.id}"

    def test_a_successful_filing_ends_on_the_item(self, client, alice, alice_bin):
        item = an_unfiled_item(alice)
        login(client, "alice")

        response = client.post(
            f"/items/{item.id}/move", data={"location_id": str(alice_bin.id)},
            headers={"Referer": "https://evil.example/phish"},
        )

        assert response.status_code == 302
        assert response.headers["Location"] == f"/items/{item.id}"
