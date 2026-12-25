"""Choosing a photo as its item's cover (#47)."""

from __future__ import annotations

import io

import pytest
from PIL import Image
from sqlalchemy.exc import IntegrityError

from conftest import login
from doom.extensions import db
from doom.models import Attachment, AuditLog, Item
from doom.security import av


@pytest.fixture(autouse=True)
def uploads(app, tmp_path, monkeypatch):
    monkeypatch.setitem(app.config, "UPLOAD_DIR", str(tmp_path))
    monkeypatch.setattr(av, "scan", lambda *a, **k: None)


def _photo(client, item_id, colour):
    buf = io.BytesIO()
    Image.new("RGB", (8, 8), colour).save(buf, "PNG")
    buf.seek(0)
    client.post(f"/files/upload/item/{item_id}", data={"file": (buf, f"{colour}.png")},
                content_type="multipart/form-data")


def _two_photos(client, item):
    _photo(client, item.id, "red")
    _photo(client, item.id, "blue")
    db.session.expire_all()
    first, second = sorted(Attachment.query.filter_by(item_id=item.id), key=lambda a: a.created_at)
    return first, second


def test_the_oldest_photo_is_the_cover_until_one_is_chosen(client, alice, alice_item):
    login(client, "alice")
    first, second = _two_photos(client, alice_item)
    assert db.session.get(Item, alice_item.id).primary_photo.id == first.id


def test_choosing_a_cover_changes_what_the_item_and_lists_show(client, alice, alice_item):
    login(client, "alice")
    first, second = _two_photos(client, alice_item)
    second_id, first_id, item_id = second.id, first.id, alice_item.id
    response = client.post(f"/files/{second_id}/cover")
    assert response.status_code == 302
    db.session.expire_all()
    assert db.session.get(Item, item_id).primary_photo.id == second_id
    listing = client.get("/items/").get_data(as_text=True)
    assert f"/files/{second_id}/thumb" in listing and f"/files/{first_id}/thumb" not in listing
    page = client.get(f"/items/{item_id}").get_data(as_text=True)
    assert page.count(">cover<") == 1 and f"/files/{first_id}/cover" in page
    assert AuditLog.query.filter_by(action="photo_cover_set").count() == 1


def test_choosing_another_moves_the_cover_there_is_only_ever_one(client, alice, alice_item):
    login(client, "alice")
    first, second = _two_photos(client, alice_item)
    ids = (first.id, second.id, alice_item.id)
    client.post(f"/files/{ids[1]}/cover")
    client.post(f"/files/{ids[0]}/cover")
    db.session.expire_all()
    covers = Attachment.query.filter_by(item_id=ids[2], is_cover=True).all()
    assert [c.id for c in covers] == [ids[0]]


def test_the_database_refuses_two_covers_on_one_item(client, alice, alice_item):
    login(client, "alice")
    first, second = _two_photos(client, alice_item)
    first.is_cover = True
    second.is_cover = True
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_removing_the_cover_falls_back_to_the_oldest(client, alice, alice_item):
    login(client, "alice")
    first, second = _two_photos(client, alice_item)
    ids = (first.id, second.id, alice_item.id)
    client.post(f"/files/{ids[1]}/cover")
    client.post(f"/files/{ids[1]}/delete")
    db.session.expire_all()
    assert db.session.get(Item, ids[2]).primary_photo.id == ids[0]


def test_another_account_cannot_choose_your_cover(client, alice, bob, alice_item):
    login(client, "alice")
    first, second = _two_photos(client, alice_item)
    sid = second.id
    login(client, "bob")
    assert client.post(f"/files/{sid}/cover").status_code == 404
    db.session.expire_all()
    assert db.session.get(Attachment, sid).is_cover is False


def test_a_document_or_a_location_photo_cannot_be_a_cover(client, alice, alice_item, alice_bin):
    login(client, "alice")
    client.post(f"/files/upload/item/{alice_item.id}",
                data={"file": (io.BytesIO(b"plain text"), "notes.txt")},
                content_type="multipart/form-data")
    buf = io.BytesIO()
    Image.new("RGB", (8, 8), "green").save(buf, "PNG")
    buf.seek(0)
    client.post(f"/files/upload/location/{alice_bin.id}", data={"file": (buf, "bin.png")},
                content_type="multipart/form-data")
    db.session.expire_all()
    for attachment in Attachment.query.all():
        assert client.post(f"/files/{attachment.id}/cover").status_code == 404
