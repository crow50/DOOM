"""Capture, barcode scan and NFC gaps from the 25 Dec hands-on test (#305 to #308).

The scripts themselves (capture.js, scan.js, nfc.js) run in the browser smoke
test and were driven in Chromium for this change; what a Flask test can pin is
the markup they rely on and the server's half.
"""

from __future__ import annotations

import pathlib
import re

import doom
from conftest import login
from doom.extensions import db
from doom.models import Item, Location, NfcTag

STATIC = pathlib.Path(doom.__file__).parent / "static"


class TestAfterAdding:
    def test_the_next_page_links_to_the_new_item(self, client, alice):
        login(client, "alice")

        response = client.post("/items/quick", data={"name": "Cordless drill"})
        assert response.status_code == 302
        assert "added=" in response.headers["Location"]
        page = client.get(response.headers["Location"]).get_data(as_text=True)

        item = db.session.scalar(db.select(Item).where(Item.name == "Cordless drill"))
        assert f'href="/items/{item.id}"' in page
        assert 'Last added: <a href="/items/' in page
        assert f'>Cordless drill</a>' in page            # the link is the name alone
        assert "Open Cordless drill" not in page
        assert "Added Cordless drill." in page          # the flash is still there

    def test_a_filed_item_also_links_to_where_it_went(self, client, alice, alice_bin):
        login(client, "alice")

        response = client.post(
            "/items/quick", data={"name": "Tape", "location_id": str(alice_bin.id)},
        )
        page = client.get(response.headers["Location"]).get_data(as_text=True)

        assert f'href="/locations/{alice_bin.id}"' in page
        assert "filed in" in page

    def test_someone_elses_item_or_junk_shows_no_link(self, client, alice, bob):
        theirs = Item(owner_id=bob.id, name="Bob's secret", quantity=1)
        db.session.add(theirs)
        db.session.commit()
        login(client, "alice")

        for added in (str(theirs.id), "not-an-id", ""):
            page = client.get(f"/items/quick?added={added}")
            assert page.status_code == 200
            text = page.get_data(as_text=True)
            assert "Bob&#39;s secret" not in text and "secret" not in text
            assert "added-links" not in text


class TestEmptyLocationsPage:
    def test_it_offers_adding_an_item_without_a_place(self, client, alice):
        login(client, "alice")

        text = client.get("/locations/").get_data(as_text=True)

        assert "Create your first location" in text
        assert 'href="/items/quick"' in text


class TestPickedPhotosAreShown:
    def test_the_form_has_the_list_the_script_fills(self, client, alice):
        login(client, "alice")

        text = client.get("/items/quick").get_data(as_text=True)

        assert 'id="capture-picked"' in text
        assert re.search(r'id="capture-picked"[^>]*\bhidden\b', text)    # empty until chosen
        assert "js/capture.js" in text

    def test_the_script_keeps_to_the_csp(self):
        script = (STATIC / "js" / "capture.js").read_text()
        assert "createObjectURL" not in script        # blob: images are not allowed (img-src)
        assert "toDataURL" in script


class TestScanStatus:
    def test_a_known_item_becomes_a_link_to_it(self):
        script = (STATIC / "js" / "scan.js").read_text()
        assert "item_url" in script and "Open it" in script
        # only a path on this site becomes a link
        assert r"/^\/[^\/\\]/" in script

    def test_the_message_has_room_before_it_appears(self):
        css = (STATIC / "css" / "doom.css").read_text()
        assert re.search(r"\.scan-status \{[^}]*min-height", css)

    def test_the_scanner_has_a_cancel_button_while_it_is_open(self):
        # It was a Stop button in the page; it is now a full-screen camera view with Cancel (D-76).
        script = (STATIC / "js" / "scan.js").read_text()
        assert 'getElementById("scan-cancel")' in script and "showModal" in script


class TestNfcPage:
    def test_the_tag_list_names_what_each_tag_opens(self, client, alice, alice_bin, alice_item):
        db.session.add_all([
            NfcTag(owner_id=alice.id, item_id=alice_item.id, tag_uid="04:AA:BB:CC"),
            NfcTag(owner_id=alice.id, location_id=alice_bin.id, tag_uid="04:11:22:33"),
        ])
        db.session.commit()
        login(client, "alice")

        text = client.get("/nfc/").get_data(as_text=True)

        assert f'href="/items/{alice_item.id}">Cordless drill</a>' in text
        assert f'href="/locations/{alice_bin.id}"' in text
        assert "Alice&#39;s tote" in text or "Alice's tote" in text

    def test_another_workspaces_tags_are_not_listed(self, client, alice, bob):
        theirs = Location(owner_id=bob.id, kind="bin", name="Bob's crate", depth=0)
        db.session.add(theirs)
        db.session.commit()
        db.session.add(NfcTag(owner_id=bob.id, location_id=theirs.id, tag_uid="04:DE:AD:00"))
        db.session.commit()
        login(client, "alice")

        text = client.get("/nfc/").get_data(as_text=True)

        assert "04:DE:AD:00" not in text and "crate" not in text

    def test_the_label_page_has_stop_and_an_in_page_lock_confirmation(self, client, alice, alice_bin):
        login(client, "alice")

        text = client.get(f"/labels/location/{alice_bin.id}").get_data(as_text=True)

        assert re.search(r'id="nfc-stop"[^>]*\bhidden\b', text)
        assert re.search(r'id="nfc-lock-confirm"[^>]*\bhidden\b', text)
        assert "Write and lock the tag" in text

    def test_the_script_no_longer_uses_a_browser_dialog(self):
        script = (STATIC / "js" / "nfc.js").read_text()
        assert "window.confirm" not in script
        assert "AbortController" in script and "signal" in script
