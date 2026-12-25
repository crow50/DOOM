"""Deleting an Item, a Location or a single file removes the bytes too (#117).

Attachment rows go with their parent through ``ON DELETE CASCADE``; the blobs
on the uploads volume do not, unless the view says so. A blob that outlives its
row is invisible to the owner, still in every backup, and no longer counted
against their quota. These tests look at the directory, not at the response.

Uploads go through the real route. The scanner is stubbed because the test
fixture has no clamd; ``test_uploads.py`` covers the scan gate itself.
"""

from __future__ import annotations

import io
import os

import pytest
from PIL import Image

from conftest import login, sync
from doom.extensions import db
from doom.models import Attachment, Item, Location
from doom.security import av


@pytest.fixture(autouse=True)
def uploads(app, tmp_path, monkeypatch):
    monkeypatch.setitem(app.config, "UPLOAD_DIR", str(tmp_path))
    monkeypatch.setattr(av, "scan", lambda *a, **k: None)
    return tmp_path


def _png(colour: str = "red") -> io.BytesIO:
    buf = io.BytesIO()
    Image.new("RGB", (20, 20), colour).save(buf, "PNG")
    buf.seek(0)
    return buf


def _upload(client, node_type, node_id, colour="red"):
    client.post(
        f"/files/upload/{node_type}/{node_id}",
        data={"file": (_png(colour), f"{colour}.png")},
        content_type="multipart/form-data",
    )


def _files(directory) -> list[str]:
    return sorted(os.listdir(directory))


def _child(alice, parent, name):
    node = Location(owner_id=alice.id, kind="shelf", name=name, parent_id=parent.id,
                    depth=parent.depth + 1)
    db.session.add(node)
    db.session.commit()
    return node


def _second_item(alice, location):
    item = Item(owner_id=alice.id, location_id=location.id, name="Hammer", quantity=1)
    db.session.add(item)
    db.session.commit()
    return item


def test_setup_actually_stores_files(client, alice, alice_item, uploads):
    """Guards the fixtures: every test below is vacuous if uploads write nothing."""
    item_id = alice_item.id
    login(client, "alice")
    _upload(client, "item", item_id)
    assert _files(uploads)


def _purge_everything_trashed(app_client):
    """Make every trashed item eligible, then purge: what emptying the trash does after 30 days."""
    from datetime import timedelta

    from doom import trash
    from doom.models import Item, utcnow

    db.session.expire_all()
    for row in db.session.execute(
        db.select(Item).where(Item.deleted_at.is_not(None)).execution_options(include_trashed=True)
    ).scalars():
        row.deleted_at = utcnow() - timedelta(days=45)
    db.session.commit()
    return trash.purge_eligible(None)


def test_deleting_an_item_keeps_its_files_until_it_is_purged(client, alice, alice_item, uploads):
    item_id = alice_item.id          # read first: the instance expires with the row
    login(client, "alice")
    _upload(client, "item", item_id)
    assert _files(uploads)

    client.post(f"/items/{item_id}/delete")
    assert _files(uploads), "a trashed item's files must stay so that undo works"

    _purge_everything_trashed(client)
    assert _files(uploads) == []


def test_a_blob_shared_by_two_items_survives_until_the_last(
    client, alice, alice_bin, alice_item, uploads
):
    other = _second_item(alice, alice_bin)
    first_id, second_id = alice_item.id, other.id
    login(client, "alice")
    _upload(client, "item", first_id)
    _upload(client, "item", second_id)       # same bytes: deduplicated to one blob
    stored = _files(uploads)
    assert stored

    client.post(f"/items/{first_id}/delete")
    _purge_everything_trashed(client)
    assert _files(uploads) == stored         # the other item still points at it

    client.post(f"/items/{second_id}/delete")
    _purge_everything_trashed(client)
    assert _files(uploads) == []


def test_deleting_a_location_removes_files_on_it_and_its_descendants(
    client, alice, alice_bin, uploads
):
    child = _child(alice, alice_bin, "Top shelf")
    bin_id, child_id = alice_bin.id, child.id
    login(client, "alice")
    _upload(client, "location", bin_id, colour="red")
    _upload(client, "location", child_id, colour="blue")
    assert len(_files(uploads)) >= 2

    client.post(f"/locations/{bin_id}/delete")

    assert _files(uploads) == []


def test_deleting_a_location_keeps_the_files_of_the_items_it_held(
    client, alice, alice_bin, alice_item, uploads
):
    """Items are unfiled, not deleted, when their Location goes."""
    bin_id, item_id = alice_bin.id, alice_item.id
    login(client, "alice")
    _upload(client, "item", item_id)
    stored = _files(uploads)

    client.post(f"/locations/{bin_id}/delete")

    assert _files(uploads) == stored
    sync()
    assert db.session.get(Item, item_id) is not None


def test_a_blob_shared_with_an_item_survives_the_location_delete(
    client, alice, alice_bin, alice_item, uploads
):
    bin_id, item_id = alice_bin.id, alice_item.id
    login(client, "alice")
    _upload(client, "location", bin_id)
    _upload(client, "item", item_id)         # same bytes: one blob, two rows
    stored = _files(uploads)

    client.post(f"/locations/{bin_id}/delete")

    assert _files(uploads) == stored


def test_a_failed_commit_leaves_the_blob_in_place(
    client, alice, alice_item, uploads, monkeypatch
):
    item_id = alice_item.id
    login(client, "alice")
    _upload(client, "item", item_id)
    stored = _files(uploads)

    def boom(*a, **k):
        raise RuntimeError("commit failed")

    with monkeypatch.context() as m:
        m.setattr(db.session, "commit", boom)
        client.post(f"/items/{item_id}/delete")     # answered with a 500, not raised

    assert _files(uploads) == stored


def test_the_single_file_route_unlinks_only_after_the_commit(
    client, alice, alice_item, uploads, monkeypatch
):
    item_id = alice_item.id
    login(client, "alice")
    _upload(client, "item", item_id)
    _upload(client, "item", item_id, colour="blue")   # a second photo: the first may go
    sync()
    attachment = db.session.execute(
        db.select(Attachment).where(Attachment.item_id == item_id)
    ).scalars().first()
    attachment_id = attachment.id
    stored = _files(uploads)

    def boom(*a, **k):
        raise RuntimeError("commit failed")

    with monkeypatch.context() as m:
        m.setattr(db.session, "commit", boom)
        client.post(f"/files/{attachment_id}/delete")

    assert _files(uploads) == stored


def test_the_single_file_route_still_removes_the_blob(
    client, alice, alice_item, uploads
):
    item_id = alice_item.id
    login(client, "alice")
    _upload(client, "item", item_id)
    _upload(client, "item", item_id, colour="blue")
    sync()
    attachment = db.session.execute(
        db.select(Attachment).where(Attachment.item_id == item_id)
    ).scalars().first()
    before = _files(uploads)

    client.post(f"/files/{attachment.id}/delete")

    assert len(_files(uploads)) < len(before)
