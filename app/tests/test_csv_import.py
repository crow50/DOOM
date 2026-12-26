"""Bulk import from CSV (#76): the same checks as one item typed in, all or nothing."""

from __future__ import annotations

import io

import pytest
from PIL import Image

from conftest import login
from doom import importer, validation as v
from doom.blueprints.account import _csv_safe
from doom.extensions import db
from doom.models import AuditLog, Item, Location, Movement
from doom.security import av

HEADER = "name,quantity,description,barcode,location\r\n"


def _preview(client, csv_text, filename="items.csv"):
    return client.post("/import/preview", data={"file": (io.BytesIO(csv_text.encode()), filename)},
                       content_type="multipart/form-data")


def _commit(client, csv_text):
    return client.post("/import/commit", data={"csv_text": csv_text})


def _count():
    db.session.expire_all()
    return Item.query.count()


def test_a_good_file_previews_then_imports_every_row(client, alice, alice_bin):
    login(client, "alice")
    text = HEADER + "Drill,2,18 V,,\r\nSaw,1,,12345678,\r\nTape,5,,,\r\n"
    page = _preview(client, text)
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "3 rows read" in html and "Import 3 items" in html
    assert _count() == 0                                   # the preview wrote nothing
    response = _commit(client, text)
    assert response.status_code == 302
    assert _count() == 3
    assert Item.query.filter_by(name="Drill").one().quantity == 2
    assert AuditLog.query.filter_by(action="items_imported").count() == 1


def test_imported_items_are_in_the_movement_ledger_like_typed_ones(client, alice):
    login(client, "alice")
    _commit(client, HEADER + "Drill,1,,,\r\n")
    item = Item.query.filter_by(name="Drill").one()
    assert Movement.query.filter_by(item_id=item.id).count() == 1


def test_a_location_is_matched_by_its_path_and_never_created(client, alice, alice_bin):
    login(client, "alice")
    ok = HEADER + "Drill,1,,,Alice's tote\r\n"
    _commit(client, ok)
    assert Item.query.filter_by(name="Drill").one().location_id == alice_bin.id
    before = Location.query.count()
    page = _preview(client, HEADER + "Saw,1,,,Nowhere / Shelf\r\n").get_data(as_text=True)
    assert "No location called" in page and "Import does not create locations" in page
    assert Location.query.count() == before


@pytest.mark.parametrize("row,fragment", [
    ("x" * (v.ITEM_NAME_MAX + 1) + ",1,,,", "name"),
    ("Drill,-1,,,", "quantity"),
    (f"Drill,{v.QUANTITY_MAX + 1},,,", "quantity"),
    ("Drill,abc,,,", "quantity"),
    ("Drill,1,," + "12", "barcode"),
    ("Drill,1," + "d" * (v.DESCRIPTION_MAX + 1) + ",,", "description"),
    (",1,,,", "name"),
])
def test_a_row_is_refused_exactly_as_the_item_form_refuses_it(client, alice, row, fragment):
    login(client, "alice")
    text = HEADER + row + "\r\n"
    html = _preview(client, text).get_data(as_text=True)
    assert "nothing will be imported" in html and fragment in html
    assert _commit(client, text).status_code == 302 and _count() == 0


def test_one_bad_row_imports_none_of_the_good_ones(client, alice):
    login(client, "alice")
    text = HEADER + "Good,1,,,\r\nBad,-1,,,\r\nAlsoGood,1,,,\r\n"
    html = _preview(client, text).get_data(as_text=True)
    assert "Line 3" in html and "Import 3" not in html
    _commit(client, text)
    assert _count() == 0


def test_the_commit_checks_again_whatever_the_preview_said(client, alice):
    login(client, "alice")
    _commit(client, HEADER + "Bad,-1,,,\r\n")
    assert _count() == 0


def test_an_over_quota_import_is_refused_with_the_uploads_own_message(client, alice, monkeypatch, tmp_path, app):
    from doom.security.uploads import UploadRejected, check_quota
    monkeypatch.setattr(v, "STORAGE_QUOTA_BYTES", 10)
    login(client, "alice")
    text = HEADER + "Drill,1,,,\r\n"
    response = _commit(client, text)
    assert response.status_code == 302 and _count() == 0
    with pytest.raises(UploadRejected) as upload_message:
        check_quota(alice.id, len(text.encode()))
    page = client.get("/import/").get_data(as_text=True)
    assert "exceed your 0 MB storage limit" in page
    assert "exceed your 0 MB storage limit" in str(upload_message.value)


def test_an_item_that_would_exceed_the_quota_through_the_form_is_the_same_check():
    # One function, one message: the importer calls security.uploads.check_quota.
    import inspect
    from doom.blueprints import imports
    assert "check_quota(" in inspect.getsource(imports.commit)


@pytest.mark.parametrize("payload,reason", [
    (b"", "empty"),
    (b"name\r\n", "no rows"),
    (b"a,b\r\n1,2\r\n", "name"),
    (b"name\x00\r\nx\r\n", "CSV text"),
    (b"name\r\n\xff\xfe\r\n", "UTF-8"),
    (b"name,name\r\nx,y\r\n", "same name"),
    (b"name\r\n" + b"x\r\n" * (importer.MAX_ROWS + 1), "more than"),
    (b"name\r\n" + b"x" * (importer.MAX_BYTES + 10), "larger than"),
    (b'name\r\n"' + b"x" * 200_000, "could not be read"),
])
def test_hostile_or_broken_files_are_refused_without_a_crash(client, alice, payload, reason):
    login(client, "alice")
    response = client.post("/import/preview", data={"file": (io.BytesIO(payload), "evil.csv")},
                           content_type="multipart/form-data", follow_redirects=True)
    assert response.status_code == 200
    assert _count() == 0


def test_a_filename_with_path_tricks_is_never_used(client, alice, tmp_path, app):
    login(client, "alice")
    page = _preview(client, HEADER + "Drill,1,,,\r\n", filename="../../etc/passwd.csv")
    assert page.status_code == 200
    assert "passwd" not in page.get_data(as_text=True)


def test_formula_cells_are_stored_as_typed_and_neutralised_on_export(client, alice):
    login(client, "alice")
    _commit(client, HEADER + '"=HYPERLINK(""http://evil"")",1,"@SUM(A1)",,\r\n')
    item = Item.query.one()
    assert item.name.startswith("=") and item.description.startswith("@")
    assert _csv_safe(item.name).startswith("'=") and _csv_safe(item.description).startswith("'@")


def test_a_cell_with_a_link_is_text_and_nothing_is_fetched(client, alice, monkeypatch):
    import requests, socket
    def refuse(*a, **k): raise AssertionError("the import made a network request")
    monkeypatch.setattr(requests.sessions.Session, "request", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    login(client, "alice")
    text = "name,quantity,image\r\nDrill,1,http://169.254.169.254/latest/meta-data\r\n"
    html = _preview(client, text).get_data(as_text=True)
    assert "Ignored columns: image" in html
    _commit(client, text)
    assert Item.query.filter_by(name="Drill").count() == 1


def test_another_accounts_locations_are_not_matchable(client, alice, bob):
    from doom.models import Location as L
    db.session.add(L(owner_id=bob.id, kind="bin", name="Bobs bin", depth=0)); db.session.commit()
    login(client, "alice")
    html = _preview(client, HEADER + "Drill,1,,,Bobs bin\r\n").get_data(as_text=True)
    assert "No location called" in html


def test_the_template_downloads_and_round_trips(client, alice):
    login(client, "alice")
    response = client.get("/import/template.csv")
    assert response.mimetype == "text/csv" and b"name,quantity" in response.data
    preview = _preview(client, response.get_data(as_text=True)).get_data(as_text=True)
    assert "1 row read" in preview


def test_it_is_a_plain_form_with_the_token(client, alice):
    login(client, "alice")
    html = client.get("/import/").get_data(as_text=True)
    assert 'enctype="multipart/form-data"' in html and "csrf_token" in html
