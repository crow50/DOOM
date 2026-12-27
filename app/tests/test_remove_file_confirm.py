"""Removing a photo or document asks first (#302), and a short window gets a slimmer masthead (#310)."""

from __future__ import annotations

import pathlib
import re

import doom
from conftest import login
from doom.extensions import db
from doom.models import Attachment
from test_roles import sign_in_as, world  # noqa: F401  (fixture)


def _document(owner, item) -> Attachment:
    row = Attachment(
        owner_id=owner.id, item_id=item.id, kind="document", stored_name="x.bin",
        original_name="manual.pdf", content_type="application/pdf", byte_size=3, sha256="2" * 64,
    )
    db.session.add(row)
    db.session.commit()
    return row


class TestRemovingAFile:
    def test_the_item_page_links_to_a_question_not_to_the_deletion(self, client, alice, alice_item):
        row = _document(alice, alice_item)
        login(client, "alice")

        page = client.get(f"/items/{alice_item.id}").get_data(as_text=True)

        assert re.search(rf'<a class="linkish danger" href="/files/{row.id}/delete">remove</a>', page)
        assert f'action="/files/{row.id}/delete"' not in page       # no one-tap form any more

    def test_reading_the_question_removes_nothing(self, client, alice, alice_item):
        row = _document(alice, alice_item)
        login(client, "alice")

        response = client.get(f"/files/{row.id}/delete")

        assert response.status_code == 200
        text = response.get_data(as_text=True)
        assert "Remove manual.pdf?" in text and "cannot be undone" in text
        assert f'href="/items/{alice_item.id}"' in text             # Cancel goes back
        db.session.expire_all()
        assert db.session.get(Attachment, row.id) is not None

    def test_confirming_removes_it(self, client, alice, alice_item):
        row_id = _document(alice, alice_item).id
        login(client, "alice")

        response = client.post(f"/files/{row_id}/delete", follow_redirects=True)

        assert "File removed." in response.get_data(as_text=True)
        db.session.expire_all()
        assert db.session.scalar(db.select(Attachment).where(Attachment.id == row_id)) is None

    def test_someone_elses_file_is_not_found(self, client, alice, bob, alice_item):
        row = _document(alice, alice_item)
        login(client, "bob")
        assert client.get(f"/files/{row.id}/delete").status_code == 404

    def test_a_member_without_the_right_is_refused_the_question_too(self, app, client, world):  # noqa: F811
        sign_in_as(client, world, "member")
        assert client.get(f"/files/{world['attachment'].id}/delete").status_code == 403


class TestShortWindows:
    def test_a_window_under_about_500px_tall_gets_a_slimmer_masthead(self):
        css = (pathlib.Path(doom.__file__).parent / "static" / "css" / "doom.css").read_text()
        block = re.search(
            r"@media \(max-height: 31rem\) and \(orientation: landscape\) \{(.*?)\n\}", css, re.S,
        )
        assert block, "no landscape rule"
        for needle in (".masthead {", ".brand-sub { display: none; }", ".shell {", ".flash {"):
            assert needle in block.group(1), needle
