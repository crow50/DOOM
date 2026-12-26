"""The password is asked again before the few actions that cannot be undone (CONTROL-7.5.3)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from conftest import login
from doom.extensions import db
from doom.models import AuditLog, Item, Location, new_share_token, utcnow

GOOD = "a-long-enough-passphrase"
BAD = "not-the-password-at-all-1"


def _trashed_old(alice_item):
    alice_item.deleted_at = utcnow() - timedelta(days=90)
    db.session.commit()


def _exists(model, ident):
    db.session.expire_all()
    return db.session.get(model, ident) is not None


# --- emptying the trash -------------------------------------------------------------------

def test_emptying_the_trash_needs_the_password(client, alice, alice_item):
    _trashed_old(alice_item)
    item_id = alice_item.id
    login(client, "alice")
    assert client.post("/items/trash/empty", data={}).status_code == 302
    assert _exists(Item, item_id)
    client.post("/items/trash/empty", data={"current_password": BAD})
    assert _exists(Item, item_id)
    assert AuditLog.query.filter_by(action="trash_empty_denied").count() == 1
    client.post("/items/trash/empty", data={"current_password": GOOD})
    assert not _exists(Item, item_id)


def test_the_trash_page_asks_for_it(client, alice, alice_item):
    _trashed_old(alice_item)
    login(client, "alice")
    assert 'name="current_password"' in client.get("/items/trash").get_data(as_text=True)


# --- share links --------------------------------------------------------------------------

def test_turning_sharing_on_needs_the_password(client, alice, alice_item):
    item_id = alice_item.id
    login(client, "alice")
    client.post(f"/labels/item/{item_id}", data={"enabled": "y"})
    db.session.expire_all()
    assert db.session.get(Item, item_id).is_shared is False
    client.post(f"/labels/item/{item_id}", data={"enabled": "y", "current_password": BAD})
    assert db.session.get(Item, item_id).is_shared is False
    # Once with no password and once with a wrong one: both are refusals worth a record.
    assert AuditLog.query.filter_by(action="share_enable_denied").count() == 2
    client.post(f"/labels/item/{item_id}", data={"enabled": "y", "current_password": GOOD})
    db.session.expire_all()
    assert db.session.get(Item, item_id).is_shared is True


def test_editing_a_link_that_is_already_on_does_not_ask_again(client, alice, alice_item):
    item_id = alice_item.id
    login(client, "alice")
    client.post(f"/labels/item/{item_id}", data={"enabled": "y", "current_password": GOOD})
    client.post(f"/labels/item/{item_id}", data={"enabled": "y", "pin": "654321"})
    db.session.expire_all()
    item = db.session.get(Item, item_id)
    assert item.is_shared and item.share_pin_hash


def test_switching_sharing_off_never_needs_it(client, alice, alice_item):
    item_id = alice_item.id
    login(client, "alice")
    client.post(f"/labels/item/{item_id}", data={"enabled": "y", "current_password": GOOD})
    client.post(f"/labels/item/{item_id}", data={})
    db.session.expire_all()
    assert db.session.get(Item, item_id).is_shared is False


def test_issuing_a_new_link_needs_the_password(client, alice, alice_item):
    alice_item.visibility = "shared"
    alice_item.share_token = old = new_share_token()
    db.session.commit()
    item_id = alice_item.id
    login(client, "alice")
    client.post(f"/labels/item/{item_id}/rotate", data={})
    client.post(f"/labels/item/{item_id}/rotate", data={"current_password": BAD})
    db.session.expire_all()
    assert db.session.get(Item, item_id).share_token == old
    assert AuditLog.query.filter_by(action="share_rotate_denied").count() == 1
    client.post(f"/labels/item/{item_id}/rotate", data={"current_password": GOOD})
    db.session.expire_all()
    assert db.session.get(Item, item_id).share_token != old


def test_the_rotate_page_asks_for_it(client, alice, alice_item):
    login(client, "alice")
    assert 'name="current_password"' in client.get(f"/labels/item/{alice_item.id}/rotate").get_data(as_text=True)


# --- deleting a location -----------------------------------------------------------------

def test_deleting_a_location_that_holds_items_needs_the_password(client, alice, alice_item, alice_bin):
    bin_id = alice_bin.id
    login(client, "alice")
    page = client.get(f"/locations/{bin_id}/delete").get_data(as_text=True)
    assert 'name="current_password"' in page
    client.post(f"/locations/{bin_id}/delete", data={})
    client.post(f"/locations/{bin_id}/delete", data={"current_password": BAD})
    assert _exists(Location, bin_id)
    assert AuditLog.query.filter_by(action="location_delete_denied").count() == 1
    client.post(f"/locations/{bin_id}/delete", data={"current_password": GOOD})
    assert not _exists(Location, bin_id)


def test_an_empty_location_keeps_the_plain_confirmation(client, alice):
    empty = Location(owner_id=alice.id, kind="bin", name="Empty", depth=0)
    db.session.add(empty)
    db.session.commit()
    empty_id = empty.id
    login(client, "alice")
    assert 'name="current_password"' not in client.get(f"/locations/{empty_id}/delete").get_data(as_text=True)
    client.post(f"/locations/{empty_id}/delete", data={})
    assert not _exists(Location, empty_id)
