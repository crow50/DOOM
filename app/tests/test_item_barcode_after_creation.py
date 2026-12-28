"""A barcode can be scanned or typed after an item exists, and an edit never loses it.

Before, there was nowhere to scan or type one later: the scanner only existed on Add item, so an item made
without a barcode could never get one, and the item page did not even show it. The tests on saving an edit
are not a bug being fixed (the old save kept the barcode too); they hold that rule in place now that the
edit page carries the field.
"""

from __future__ import annotations

import re

from conftest import login
from doom.extensions import db
from doom.models import Item


def _edit(client, item, **fields):
    data = {"name": item.name, "quantity": str(item.quantity), "location_id": str(item.location_id or ""),
            "description": ""}
    data.update(fields)
    return client.post(f"/items/{item.id}/edit", data=data)


def _barcoded(alice, alice_item, code="4006381333931"):
    alice_item.barcode = code
    db.session.commit()
    return alice_item


class TestTheEditPage:
    def test_it_offers_the_barcode_and_the_scanner(self, client, alice, alice_item):
        login(client, "alice")
        html = client.get(f"/items/{alice_item.id}/edit").get_data(as_text=True)
        assert 'id="scan-panel"' in html and 'name="barcode"' in html and 'id="scan-start"' in html
        assert "js/scan.js" in html
        assert f'data-self="/items/{alice_item.id}"' in html

    def test_it_shows_the_barcode_the_item_has(self, client, alice, alice_item):
        _barcoded(alice, alice_item)
        login(client, "alice")
        html = client.get(f"/items/{alice_item.id}/edit").get_data(as_text=True)
        assert re.search(r'name="barcode"[^>]*value="4006381333931"', html)

    def test_the_new_item_form_is_unchanged(self, client, alice):
        login(client, "alice")
        html = client.get("/items/new", follow_redirects=True).get_data(as_text=True)
        assert html.count('id="scan-panel"') == 1          # Add item's own panel, not a second one


class TestSavingAnEdit:
    def test_a_barcode_can_be_added_later(self, client, alice, alice_item):
        login(client, "alice")
        response = _edit(client, alice_item, barcode="4006381333931")
        assert response.status_code == 302
        db.session.refresh(alice_item)
        assert alice_item.barcode == "4006381333931"

    def test_a_barcode_can_be_changed_and_cleared(self, client, alice, alice_item):
        _barcoded(alice, alice_item)
        login(client, "alice")
        _edit(client, alice_item, barcode="96385074")
        db.session.refresh(alice_item)
        assert alice_item.barcode == "96385074"
        _edit(client, alice_item, barcode="")
        db.session.refresh(alice_item)
        assert alice_item.barcode is None

    def test_saving_with_the_barcode_unchanged_keeps_it(self, client, alice, alice_item):
        _barcoded(alice, alice_item)
        login(client, "alice")
        _edit(client, alice_item, barcode="4006381333931", name="Renamed drill")
        db.session.refresh(alice_item)
        assert alice_item.barcode == "4006381333931" and alice_item.name == "Renamed drill"

    def test_a_form_that_does_not_mention_the_barcode_leaves_it_alone(self, client, alice, alice_item):
        """The old edit page, a cached tab, a script: none of them should wipe it."""
        _barcoded(alice, alice_item)
        login(client, "alice")
        response = _edit(client, alice_item, name="Renamed drill")        # no barcode key at all
        assert response.status_code == 302
        db.session.refresh(alice_item)
        assert alice_item.barcode == "4006381333931"

    def test_a_bad_barcode_is_refused_and_nothing_changes(self, client, alice, alice_item):
        _barcoded(alice, alice_item)
        login(client, "alice")
        response = _edit(client, alice_item, barcode="not a barcode;", name="Changed")
        assert response.status_code == 200
        db.session.refresh(alice_item)
        assert alice_item.barcode == "4006381333931" and alice_item.name == "Cordless drill"


class TestTheItemPage:
    def test_it_shows_the_barcode_with_a_way_to_change_it(self, client, alice, alice_item):
        _barcoded(alice, alice_item)
        login(client, "alice")
        html = client.get(f"/items/{alice_item.id}").get_data(as_text=True)
        assert "<code>4006381333931</code>" in html
        assert f'href="/items/{alice_item.id}/edit#scan-panel"' in html

    def test_without_one_it_says_how_to_add_it(self, client, alice, alice_item):
        login(client, "alice")
        html = client.get(f"/items/{alice_item.id}").get_data(as_text=True)
        assert "No barcode." in html and "Scan or type one" in html
        assert f'href="/items/{alice_item.id}/edit#scan-panel"' in html


class TestItemRowsLineUp:
    """Every item row is the name and its facts, then its buttons as one group, so the buttons stay in
    the same place whatever the name (the CSS then puts them beside or under it for every row alike)."""

    def test_the_lists_use_the_same_row(self, client, alice, alice_bin, alice_item):
        login(client, "alice")
        for path in ("/items/", f"/locations/{alice_bin.id}", "/search?q=drill"):
            html = client.get(path).get_data(as_text=True)
            row = re.search(r'<li class="item-row">.*?</li>', html, re.S)
            assert row, path
            text = row.group(0)
            assert text.index("item-row-main") < text.index("item-row-text") < text.index("item-row-actions"), path
            assert text.index("item-row-actions") < text.index("quick-out"), path
            assert text.index("item-row-actions") < text.index("photo-add"), path
