"""The one Add item button and form (#342, D-71)."""

from __future__ import annotations

import re

import pytest

from conftest import login
from doom import validation as v
from doom.extensions import db
from doom.models import Item, Location, Movement
from doom.movements import Kind


def _movement(item):
    return db.session.query(Movement).filter_by(item_id=item.id).one()


class TestOneForm:
    def test_a_bare_name_is_captured(self, client, alice):
        login(client, "alice")
        client.post("/items/quick", data={"name": "Blue tote"})
        item = db.session.query(Item).one()
        assert item.quantity == 1
        assert _movement(item).kind == Kind.CAPTURED

    def test_an_empty_quantity_means_one(self, client, alice):
        login(client, "alice")
        client.post("/items/quick", data={"name": "Tape", "quantity": ""})
        assert db.session.query(Item).one().quantity == 1

    def test_a_quantity_makes_it_a_created_item_so_the_history_stays_accurate(self, client, alice):
        login(client, "alice")
        client.post("/items/quick", data={"name": "Screws", "quantity": "40"})
        item = db.session.query(Item).one()
        assert item.quantity == 40
        assert _movement(item).kind == Kind.CREATED

    def test_a_description_makes_it_a_created_item(self, client, alice):
        login(client, "alice")
        client.post("/items/quick", data={"name": "Drill", "description": "18 V, two batteries"})
        item = db.session.query(Item).one()
        assert item.description == "18 V, two batteries"
        assert _movement(item).kind == Kind.CREATED

    def test_location_and_barcode_are_kept(self, client, alice):
        shelf = Location(owner_id=alice.id, kind="shelf", name="Shelf 2", depth=0)
        db.session.add(shelf)
        db.session.commit()
        login(client, "alice")
        client.post("/items/quick", data={
            "name": "Glue", "location_id": str(shelf.id), "barcode": "4006381333931",
        })
        item = db.session.query(Item).one()
        assert item.location_id == shelf.id
        assert item.barcode == "4006381333931"

    @pytest.mark.parametrize("quantity", [str(v.QUANTITY_MIN - 1), str(v.QUANTITY_MAX + 1), "lots"])
    def test_a_quantity_out_of_bounds_is_refused(self, client, alice, quantity):
        login(client, "alice")
        client.post("/items/quick", data={"name": "Bolts", "quantity": quantity})
        assert db.session.query(Item).count() == 0

    def test_a_refused_save_shows_the_details_open(self, client, alice):
        login(client, "alice")
        page = client.post("/items/quick", data={"name": "Bolts", "quantity": "lots"}).get_data(as_text=True)
        assert re.search(r'<details class="capture-more" open>', page)

    def test_the_form_starts_with_the_details_closed(self, client, alice):
        login(client, "alice")
        page = client.get("/items/quick").get_data(as_text=True)
        assert '<details class="capture-more">' in page
        assert "More details" in page
        for label in ("Quantity", "Description", "Location", "Barcode"):
            assert f">{label}</label>" in page

    def test_a_nameless_photoless_add_is_still_refused(self, client, alice):
        login(client, "alice")
        response = client.post("/items/quick", data={"name": "", "quantity": "5"})
        assert db.session.query(Item).count() == 0
        assert b"photo or a name" in response.data


class TestOneButton:
    def test_the_old_new_item_page_goes_to_the_one_form(self, client, alice):
        login(client, "alice")
        response = client.get("/items/new")
        assert response.status_code == 302
        assert response.headers["Location"] == "/items/quick"

    def test_the_old_page_keeps_its_location_as_into(self, client, alice, alice_bin):
        login(client, "alice")
        response = client.get(f"/items/new?location={alice_bin.id}")
        assert response.headers["Location"] == f"/items/quick?into={alice_bin.id}"

    @pytest.mark.parametrize("path", ["/", "/items/", "/locations/"])
    def test_no_page_offers_capture_or_new_item(self, client, alice, path):
        login(client, "alice")
        page = client.get(path).get_data(as_text=True)
        assert "Capture" not in page
        assert "New item" not in page
        assert "Add item" in page

    def test_a_location_page_has_one_add_item_button(self, client, alice, alice_bin):
        login(client, "alice")
        page = client.get(f"/locations/{alice_bin.id}").get_data(as_text=True)
        assert page.count(">Add item</a>") == 1
        assert "Capture" not in page
        assert f'href="/items/quick?into={alice_bin.id}">Add item</a>' in page

    def test_the_old_post_still_works_for_old_forms(self, client, alice):
        login(client, "alice")
        client.post("/items/new", data={"name": "Drill", "quantity": "2"})
        assert db.session.query(Item).one().quantity == 2
