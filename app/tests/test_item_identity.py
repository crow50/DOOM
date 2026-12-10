"""D-31: an Item has a name or a file (photo or document), and keeps one for its whole life.

``quick`` was the only path that checked it. ``/items/new`` accepted a blank
name, ``edit`` could blank one, and deleting the last photo of a nameless Item
left it with neither. The rule is application-level (no CHECK sees both
tables), so these tests are what holds it in place.
"""

from __future__ import annotations

import inspect
import threading
import time
from types import SimpleNamespace

import pytest
from conftest import login, open_share
from sqlalchemy import func, select, text

from doom import item_identity
from doom.extensions import db
from doom.models import Attachment, Item, Movement


def add_photo(owner, item, n=0, kind="photo"):
    photo = Attachment(
        owner_id=owner.id, item_id=item.id, kind=kind,
        stored_name=f"photo{n}.jpg", thumbnail_name=f"photo{n}-thumb.jpg",
        original_name=f"photo{n}.jpg", content_type="image/jpeg",
        byte_size=10, sha256=f"{n:064d}",
    )
    db.session.add(photo)
    db.session.commit()
    # Only the id: the test session's copy goes stale once a request deletes it.
    return SimpleNamespace(id=photo.id)


def nameless(owner, location=None):
    item = Item(owner_id=owner.id, location_id=location.id if location else None,
                name=None, quantity=2)
    db.session.add(item)
    db.session.commit()
    return item


def present(photo):
    """Is the row still in the database? (Not the test session's cached copy.)"""
    db.session.expire_all()
    return db.session.get(Attachment, photo.id) is not None


def count(model):
    return db.session.execute(select(func.count()).select_from(model)).scalar_one()


def form(**overrides):
    data = {"name": "", "quantity": "1", "location_id": ""}
    data.update(overrides)
    return data


class TestTheCheck:
    def test_a_name_is_enough(self):
        assert item_identity.is_identifiable("Drill", 0)

    def test_a_file_is_enough(self):
        assert item_identity.is_identifiable(None, 1)

    def test_neither_is_not_enough(self):
        assert not item_identity.is_identifiable(None, 0)
        assert not item_identity.is_identifiable("", 0)

    def test_a_name_of_only_spaces_is_no_name(self):
        assert not item_identity.is_identifiable("   ", 0)
        assert item_identity.is_identifiable("   ", 2)

    def test_the_file_count_counts_photos_and_documents(self, alice, alice_item):
        add_photo(alice, alice_item, 1)
        add_photo(alice, alice_item, 2, kind="document")

        assert item_identity.file_count(alice_item.id) == 2

    def test_the_file_count_can_leave_one_out(self, alice, alice_item):
        first = add_photo(alice, alice_item, 1)
        add_photo(alice, alice_item, 2, kind="document")

        assert item_identity.file_count(alice_item.id, excluding=first.id) == 1


class TestCreate:
    def test_a_blank_name_is_refused_and_writes_nothing(self, client, alice):
        login(client, "alice")
        items, moves = count(Item), count(Movement)

        response = client.post("/items/new", data=form(name="   "))

        assert response.status_code == 200
        assert item_identity.REFUSE_UNNAMED.encode() in response.data.replace(b"&#39;", b"'")
        assert (count(Item), count(Movement)) == (items, moves)

    def test_a_name_is_accepted(self, client, alice):
        login(client, "alice")

        response = client.post("/items/new", data=form(name="Drill"))

        assert response.status_code == 302
        assert db.session.execute(select(Item.name)).scalar_one() == "Drill"


class TestEdit:
    def test_blanking_the_name_of_a_photoless_item_is_refused(self, client, alice, alice_item):
        login(client, "alice")

        response = client.post(f"/items/{alice_item.id}/edit", data=form(name="", quantity="3"))

        assert response.status_code == 200
        assert item_identity.REFUSE_UNNAMED.encode() in response.data.replace(b"&#39;", b"'")
        db.session.refresh(alice_item)
        assert (alice_item.name, alice_item.quantity) == ("Cordless drill", 3)  # unchanged: quantity 3 is what the fixture already had

    def test_blanking_the_name_is_allowed_when_the_item_has_only_a_document(
        self, client, alice, alice_item
    ):
        add_photo(alice, alice_item, kind="document")
        login(client, "alice")

        response = client.post(f"/items/{alice_item.id}/edit", data=form(name="", quantity="3"))

        assert response.status_code == 302
        db.session.refresh(alice_item)
        assert alice_item.name is None

    def test_blanking_the_name_is_allowed_when_the_item_has_a_photo(self, client, alice, alice_item):
        add_photo(alice, alice_item)
        login(client, "alice")

        response = client.post(f"/items/{alice_item.id}/edit", data=form(name="", quantity="3"))

        assert response.status_code == 302
        db.session.refresh(alice_item)
        assert alice_item.name is None

    def test_renaming_is_allowed(self, client, alice, alice_item):
        login(client, "alice")

        response = client.post(f"/items/{alice_item.id}/edit", data=form(name="Impact driver", quantity="3"))

        assert response.status_code == 302
        db.session.refresh(alice_item)
        assert alice_item.name == "Impact driver"


class TestLegacyItems:
    """Items that already have neither are left alone (no backfill)."""

    def test_a_legacy_item_can_still_be_adjusted(self, client, alice, alice_bin):
        legacy = nameless(alice, alice_bin)
        login(client, "alice")

        response = client.post(f"/items/{legacy.id}/adjust", data={"delta": "1", "reason": ""})

        assert response.status_code == 302
        db.session.refresh(legacy)
        assert legacy.quantity == 3

    def test_a_legacy_item_can_be_moved(self, client, alice, alice_bin):
        legacy = nameless(alice)
        login(client, "alice")

        client.post(f"/items/{legacy.id}/move", data={"location_id": str(alice_bin.id)})

        db.session.refresh(legacy)
        assert legacy.location_id == alice_bin.id

    def test_a_legacy_item_can_be_saved_with_its_name_still_blank(self, client, alice, alice_bin):
        legacy = nameless(alice, alice_bin)
        login(client, "alice")

        response = client.post(
            f"/items/{legacy.id}/edit",
            data=form(name="", quantity="5", location_id=str(alice_bin.id)),
        )

        assert response.status_code == 302
        db.session.refresh(legacy)
        assert (legacy.name, legacy.quantity) == (None, 5)


class TestDeletingPhotos:
    def delete(self, client, photo):
        return client.post(f"/files/{photo.id}/delete")

    def test_the_last_photo_of_a_nameless_item_is_refused(self, client, alice):
        item = nameless(alice)
        photo = add_photo(alice, item)
        login(client, "alice")

        response = self.delete(client, photo)

        assert response.status_code == 302
        assert present(photo)
        page = client.get(f"/items/{item.id}").data.replace(b"&#39;", b"'")
        assert item_identity.REFUSE_LAST_FILE.encode() in page

    def test_the_last_photo_of_a_named_item_may_go(self, client, alice, alice_item):
        photo = add_photo(alice, alice_item)
        login(client, "alice")

        self.delete(client, photo)

        assert not present(photo)

    def test_one_of_two_photos_of_a_nameless_item_may_go(self, client, alice):
        item = nameless(alice)
        first, second = add_photo(alice, item, 1), add_photo(alice, item, 2)
        login(client, "alice")

        self.delete(client, first)

        assert not present(first)
        assert present(second)

    def test_a_document_of_a_nameless_item_may_go_while_another_file_remains(self, client, alice):
        item = nameless(alice)
        add_photo(alice, item, 1)
        document = add_photo(alice, item, 2, kind="document")
        login(client, "alice")

        self.delete(client, document)

        assert not present(document)

    def test_the_last_file_being_a_document_is_refused_for_a_nameless_item(self, client, alice):
        item = nameless(alice)
        document = add_photo(alice, item, 1, kind="document")
        login(client, "alice")

        self.delete(client, document)

        assert present(document)
        page = client.get(f"/items/{item.id}").data.replace(b"&#39;", b"'")
        assert item_identity.REFUSE_LAST_FILE.encode() in page

    def test_a_photo_may_go_when_a_document_remains(self, client, alice):
        item = nameless(alice)
        photo = add_photo(alice, item, 1)
        document = add_photo(alice, item, 2, kind="document")
        login(client, "alice")

        self.delete(client, photo)

        assert not present(photo)
        assert present(document)

    def test_a_locations_photo_is_not_affected(self, client, alice, alice_bin):
        photo = Attachment(
            owner_id=alice.id, location_id=alice_bin.id, kind="photo",
            stored_name="loc.jpg", original_name="loc.jpg", content_type="image/jpeg",
            byte_size=10, sha256="9" * 64,
        )
        db.session.add(photo)
        db.session.commit()
        photo = SimpleNamespace(id=photo.id)
        login(client, "alice")

        self.delete(client, photo)

        assert not present(photo)

    def test_another_owners_photo_is_still_a_404(self, client, alice, bob):
        item = nameless(alice)
        photo = add_photo(alice, item)
        login(client, "bob")

        assert self.delete(client, photo).status_code == 404
        assert present(photo)

    def test_deleting_takes_the_items_row_lock(self, app, client, alice):
        """Two deletes of an Item's last two photos must not both pass the check.

        Holding the Item's row lock on another connection must make the request
        wait; a request that never takes the lock sails straight through.
        """
        item = nameless(alice)
        first, second = add_photo(alice, item, 1), add_photo(alice, item, 2)
        login(client, "alice")
        hold_seconds = 0.8
        held = threading.Event()

        engine, item_id = db.engine, item.id

        def hold_the_lock():
            with engine.connect() as other:
                other.execute(
                    text("SELECT id FROM items WHERE id = :id FOR UPDATE"), {"id": item_id}
                )
                held.set()
                time.sleep(hold_seconds)
                other.rollback()

        holder = threading.Thread(target=hold_the_lock)
        holder.start()
        assert held.wait(5)
        started = time.monotonic()
        self.delete(client, first)
        waited = time.monotonic() - started
        holder.join()

        assert waited >= hold_seconds * 0.8
        assert not present(first)
        assert present(second)


class TestEveryPathCallsTheCheck:
    """Like ``test_authz_coverage``: a path that stops calling it fails here."""

    @pytest.mark.parametrize("endpoint", ["items.create", "items.edit", "files.delete"])
    def test_the_view_still_goes_through_item_identity(self, app, endpoint):
        source = inspect.getsource(app.view_functions[endpoint])

        assert "item_identity." in source, (
            f"{endpoint} creates an Item, saves its name or removes a photo; "
            "it must call doom.item_identity (D-31)"
        )


class TestANamelessItemIsNeverCalledNone:
    """An Item with a photo and no name is legitimate (D-31). Every page that
    shows a name has to cope, and none may print Python's ``None`` (#113)."""

    @pytest.fixture
    def photo_only(self, alice, alice_bin):
        item = nameless(alice, alice_bin)
        add_photo(alice, item)
        return item

    def test_the_item_page_title(self, client, alice, photo_only):
        login(client, "alice")

        page = client.get(f"/items/{photo_only.id}").data.decode()

        assert "None" not in page.split("</title>")[0]
        assert "Unnamed" in page.split("</title>")[0]

    def test_the_label_page(self, client, alice, photo_only):
        login(client, "alice")

        page = client.get(f"/labels/item/{photo_only.id}").data.decode()

        assert "None" not in page
        assert "Unnamed" in page

    def test_the_label_sheet(self, client, alice, photo_only):
        login(client, "alice")

        page = client.get(f"/labels/sheet?item={photo_only.id}").data.decode()

        assert "None" not in page

    def test_the_public_share_page_says_unnamed_and_not_when_it_was_added(
        self, client, alice, photo_only
    ):
        from doom.models import new_share_token

        photo_only.share_token = new_share_token()
        photo_only.visibility = "shared"
        db.session.commit()

        page = open_share(client, photo_only.share_token).data.decode()

        assert "None" not in page
        assert "Unnamed item" in page
        assert "added" not in page     # the date is the owner's business, not the public's

    def test_a_shared_locations_listing_of_it(self, client, alice, alice_bin, photo_only):
        from doom.models import new_share_token

        photo_only.share_token = new_share_token()
        photo_only.visibility = "shared"
        alice_bin.share_token = new_share_token()
        alice_bin.visibility = "shared"
        db.session.commit()

        page = open_share(client, alice_bin.share_token).data.decode()

        assert "None" not in page
        assert "Unnamed item" in page
