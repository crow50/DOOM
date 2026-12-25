"""The photo adder (#47): one upload route, a plain post and a JSON reply.

The browser script posts one file at a time with ``Accept: application/json``
and shows the result next to the file. The plain form post must keep working
without it. The scanner is stubbed because the fixture has no clamd; the scan
gate itself is covered in ``test_uploads.py``.
"""

from __future__ import annotations

import io
import os

import pytest
from PIL import Image

from conftest import login
from doom.extensions import db
from doom.models import AuditLog, Attachment
from doom.security import av


@pytest.fixture(autouse=True)
def uploads(app, tmp_path, monkeypatch):
    monkeypatch.setitem(app.config, "UPLOAD_DIR", str(tmp_path))
    monkeypatch.setattr(av, "scan", lambda *a, **k: None)
    return tmp_path


def _png(colour="red") -> io.BytesIO:
    buf = io.BytesIO()
    Image.new("RGB", (20, 20), colour).save(buf, "PNG")
    buf.seek(0)
    return buf


def _post(client, item_id, *files, accept="application/json"):
    data = {"file": [(f, name) for f, name in files]}
    return client.post(
        f"/files/upload/item/{item_id}", data=data,
        content_type="multipart/form-data", headers={"Accept": accept},
    )


def test_json_reply_has_one_result_per_file(client, alice, alice_item):
    item_id = alice_item.id
    login(client, "alice")
    response = _post(client, item_id, (_png(), "front.png"))
    assert response.status_code == 200
    body = response.get_json()
    (result,) = body["results"]
    assert result["ok"] is True
    assert result["name"] == "front.png"
    assert result["thumbnail_url"].startswith("/files/")
    assert Attachment.query.filter_by(item_id=item_id).count() == 1


def test_a_rejected_file_is_named_next_to_itself(client, alice, alice_item, uploads):
    item_id = alice_item.id
    login(client, "alice")
    response = _post(
        client, item_id,
        (io.BytesIO(b"not an image at all"), "notes.png"),
        (_png(), "good.png"),
    )
    assert response.status_code == 200  # one file was stored
    results = {r["name"]: r for r in response.get_json()["results"]}
    assert results["good.png"]["ok"] is True
    assert results["notes.png"]["ok"] is False
    assert results["notes.png"]["error"]
    assert Attachment.query.filter_by(item_id=item_id).count() == 1
    actions = {a.action for a in AuditLog.query.all()}
    assert {"upload_stored", "upload_rejected"} <= actions


def test_all_rejected_is_a_client_error_with_the_reason(client, alice, alice_item):
    item_id = alice_item.id
    login(client, "alice")
    response = _post(client, item_id, (io.BytesIO(b"<svg/>"), "x.svg"))
    assert response.status_code == 422
    (result,) = response.get_json()["results"]
    assert result["ok"] is False and result["error"]


def test_json_upload_leaves_no_flash_behind(client, alice, alice_item):
    """A flash queued for a reply nobody renders would show on the next page."""
    item_id = alice_item.id
    login(client, "alice")
    _post(client, item_id, (_png(), "front.png"))
    page = client.get(f"/items/{item_id}")
    assert b"Uploaded 1 file" not in page.data


def test_plain_post_still_redirects_with_a_flash(client, alice, alice_item):
    item_id = alice_item.id
    login(client, "alice")
    response = _post(client, item_id, (_png(), "front.png"), accept="text/html")
    assert response.status_code == 302
    page = client.get(f"/items/{item_id}")
    assert b"Uploaded 1 file" in page.data


def test_json_upload_needs_the_csrf_token(app, alice, alice_item):
    """The default test client sends the token for us; a raw one does not."""
    item_id = alice_item.id
    app.config["WTF_CSRF_ENABLED"] = True
    try:
        raw = app.test_client()
        login(raw, "alice")
        response = raw.post(
            f"/files/upload/item/{item_id}",
            data={"file": (_png(), "front.png")},
            content_type="multipart/form-data",
            headers={"Accept": "application/json"},
        )
    finally:
        app.config["WTF_CSRF_ENABLED"] = False
    assert response.status_code in (400, 403)
    assert Attachment.query.filter_by(item_id=item_id).count() == 0


def test_someone_elses_item_is_a_404_in_json_too(client, alice, bob, alice_item):
    item_id = alice_item.id
    login(client, "bob")
    response = _post(client, item_id, (_png(), "front.png"))
    assert response.status_code == 404
    assert Attachment.query.filter_by(item_id=item_id).count() == 0


@pytest.mark.parametrize("path", ["/items/{item}", "/items/", "/search?q={name}"])
def test_pages_offer_the_photo_adder_and_load_its_script(client, alice, alice_item, path):
    item_id, name = alice_item.id, alice_item.name
    login(client, "alice")
    page = client.get(path.format(item=item_id, name=name))
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "data-photo-add" in html
    assert "js/photo-add.js" in html
    assert f"/files/upload/item/{item_id}" in html
    # Camera first on a phone, and a separate picker for the library.
    assert 'capture="environment"' in html


def test_item_page_offers_both_camera_and_library(client, alice, alice_item):
    item_id = alice_item.id
    login(client, "alice")
    html = client.get(f"/items/{item_id}").get_data(as_text=True)
    assert "Choose from library" in html
    # Documents keep their own control, and it does not take images.
    assert 'aria-label="Choose documents to upload"' in html
    assert "application/pdf,text/plain,.md" in html
    # The size limit the script uses is real, not an empty import.
    assert 'data-max-bytes="10485760"' in html


def test_the_page_still_works_without_javascript(client, alice, alice_item):
    """The form is a real multipart post with a visible Upload button."""
    item_id = alice_item.id
    login(client, "alice")
    html = client.get(f"/items/{item_id}").get_data(as_text=True)
    assert 'enctype="multipart/form-data"' in html
    assert "<noscript><button" in html


def test_the_item_page_button_reloads_the_page_but_list_rows_do_not(client, alice, alice_item):
    """The script reloads after a "page" adder and updates in place for a "row" one."""
    item_id = alice_item.id
    login(client, "alice")
    page = client.get(f"/items/{item_id}").get_data(as_text=True)
    assert 'data-photo-add="page"' in page and 'data-photo-add="row"' not in page
    listing = client.get("/items/").get_data(as_text=True)
    assert 'data-photo-add="row"' in listing and 'data-photo-add="page"' not in listing
