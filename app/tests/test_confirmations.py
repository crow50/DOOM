"""Deletes and link rotation take a second, deliberate step (#211)."""

from __future__ import annotations

from conftest import login
from markupsafe import escape
from doom.extensions import db
from doom.models import Item, Location


def _inside(parent, name="Inner bin") -> Location:
    node = Location(owner_id=parent.owner_id, parent_id=parent.id, kind="bin", name=name, depth=1)
    db.session.add(node)
    db.session.commit()
    return node


class TestDeleteItem:
    def test_the_page_links_to_a_confirmation_not_a_delete(self, client, alice, alice_item):
        login(client, "alice")
        html = client.get(f"/items/{alice_item.id}").get_data(as_text=True)
        assert f'href="/items/{alice_item.id}/delete"' in html

    def test_the_confirmation_names_the_item_and_deletes_nothing(self, client, alice, alice_item):
        login(client, "alice")
        html = client.get(f"/items/{alice_item.id}/delete").get_data(as_text=True)
        # Deleting an item moves it to the trash (#75): the page says so, and offers no
        # "cannot be undone" because it can be.
        assert "Trash Cordless drill?" in html
        assert "restore it for 30 days" in html
        assert "cannot be undone" not in html
        assert db.session.get(Item, alice_item.id) is not None

    def test_confirming_moves_it_to_the_trash(self, client, alice, alice_item):
        item_id = alice_item.id
        login(client, "alice")
        client.post(f"/items/{item_id}/delete")
        db.session.expunge_all()
        assert db.session.get(Item, item_id) is None          # gone from every ordinary query
        row = db.session.execute(
            db.select(Item).where(Item.id == item_id).execution_options(include_trashed=True)
        ).scalar_one()
        assert row.deleted_at is not None                     # but kept, and restorable

    def test_another_accounts_item_has_no_confirmation(self, client, alice, bob, alice_item):
        login(client, "bob")
        assert client.get(f"/items/{alice_item.id}/delete").status_code == 404


class TestDeleteLocation:
    def test_the_confirmation_says_what_goes_and_what_stays(
        self, client, alice, alice_bin, alice_item
    ):
        _inside(alice_bin)
        login(client, "alice")
        html = client.get(f"/locations/{alice_bin.id}/delete").get_data(as_text=True)
        assert f"Delete {escape(alice_bin.name)}?" in html
        assert f">Delete {escape(alice_bin.name)}</button>" in html
        assert "The 1 location(s) inside it are deleted too." in html
        assert "The 1 item(s) stored there are kept" in html
        assert db.session.get(Location, alice_bin.id) is not None

    def test_the_page_links_to_a_confirmation_not_a_delete(self, client, alice, alice_bin):
        login(client, "alice")
        html = client.get(f"/locations/{alice_bin.id}").get_data(as_text=True)
        assert f'href="/locations/{alice_bin.id}/delete"' in html

    def test_another_accounts_location_has_no_confirmation(self, client, alice, bob, alice_bin):
        login(client, "bob")
        assert client.get(f"/locations/{alice_bin.id}/delete").status_code == 404


class TestRotateLink:
    def test_the_confirmation_warns_and_changes_nothing(self, client, alice, alice_bin):
        login(client, "alice")
        before = alice_bin.share_token
        html = client.get(f"/labels/location/{alice_bin.id}/rotate").get_data(as_text=True)
        assert f"Issue a new link for {escape(alice_bin.name)}?" in html
        assert ">Issue a new link</button>" in html
        assert "Every label already printed or NFC tag already written" in html
        db.session.refresh(alice_bin)
        assert alice_bin.share_token == before
