"""Whole location paths on the owner's pages, never on a share page (#215, T-20)."""

from __future__ import annotations

import pytest
from sqlalchemy import event

from conftest import login, open_share
from doom.extensions import db
from doom.models import Item, Location, new_share_token


@pytest.fixture
def two_totes(alice):
    """Two bins called Blue tote, in different buildings."""
    made = {}
    for n, site in enumerate(("Garage", "Workshop")):
        top = Location(owner_id=alice.id, kind="site", name=site, depth=0)
        db.session.add(top)
        db.session.flush()
        shelf = Location(owner_id=alice.id, parent_id=top.id, kind="shelf",
                         name="Shelf 2", depth=1)
        db.session.add(shelf)
        db.session.flush()
        tote = Location(owner_id=alice.id, parent_id=shelf.id, kind="bin",
                        name="Blue tote", depth=2)
        db.session.add(tote)
        db.session.flush()
        item = Item(owner_id=alice.id, location_id=tote.id, name=f"Cordless drill {n + 1}")
        db.session.add(item)
        made[site] = (top, shelf, tote, item)
    db.session.commit()
    return made


class TestItemPage:
    def test_every_part_of_the_path_is_linked(self, client, two_totes):
        top, shelf, tote, item = two_totes["Garage"]
        login(client, "alice")
        html = client.get(f"/items/{item.id}").get_data(as_text=True)
        for node in (top, shelf, tote):
            assert f'href="/locations/{node.id}">{node.name}</a>' in html


class TestLists:
    @pytest.mark.parametrize("path", ["/items/", "/search?q=drill"])
    def test_same_named_totes_can_be_told_apart(self, client, two_totes, path):
        login(client, "alice")
        html = client.get(path).get_data(as_text=True)
        assert "in Garage / Shelf 2 / Blue tote" in html
        assert "in Workshop / Shelf 2 / Blue tote" in html

    def test_location_results_show_the_path(self, client, two_totes):
        login(client, "alice")
        html = client.get("/search?q=blue").get_data(as_text=True)
        assert "Garage / Shelf 2 / Blue tote" in html

    def test_the_items_list_does_not_query_per_row(self, client, alice, two_totes):
        login(client, "alice")
        tote = two_totes["Garage"][2]
        for n in range(15):
            db.session.add(Item(owner_id=alice.id, location_id=tote.id, name=f"bolt {n}"))
        db.session.commit()

        statements = []

        def record(conn, cursor, statement, *args):
            statements.append(statement)

        event.listen(db.engine, "before_cursor_execute", record)
        try:
            assert client.get("/items/").status_code == 200
        finally:
            event.remove(db.engine, "before_cursor_execute", record)

        # One for the tree, however many of the 17 rows are filed.
        assert len([s for s in statements if "FROM locations" in s]) == 1


class TestSharePages:
    def test_a_shared_item_still_shows_no_ancestor(self, client, two_totes):
        top, shelf, tote, item = two_totes["Garage"]
        item.share_token = new_share_token()
        item.visibility = "shared"
        db.session.commit()

        html = open_share(client, item.share_token).get_data(as_text=True)

        assert "Cordless drill 1" in html
        assert top.name not in html
        assert "Shelf 2" not in html
