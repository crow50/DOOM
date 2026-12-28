""""Shared" is said the same way on every page that shows an item or a place (D-72).

It used to appear on the Locations and Items lists only, so the same bin was marked shared in one
place and unmarked on its parent's page, in search, on its own page and on the dashboard.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from conftest import login
from doom.blueprints.labels import ensure_label
from doom.extensions import db
from doom.models import Item, Location, utcnow

SHARED = '<span class="badge badge-shared">shared</span>'
EXPIRED = '<span class="badge">expired</span>'


@pytest.fixture
def world(alice, alice_bin):
    """alice's tote holds a shared item and a shared small box; she has one private of each."""
    box = Location(owner_id=alice.id, kind="bin", name="Shared box", depth=1, parent_id=alice_bin.id)
    plain_box = Location(owner_id=alice.id, kind="bin", name="Plain box", depth=1, parent_id=alice_bin.id)
    drill = Item(owner_id=alice.id, location_id=alice_bin.id, name="Shared drill", quantity=1)
    saw = Item(owner_id=alice.id, location_id=alice_bin.id, name="Plain saw", quantity=1)
    db.session.add_all([box, plain_box, drill, saw])
    db.session.commit()
    for node in (box, drill):
        ensure_label(node)
        node.visibility = "shared"
    db.session.commit()
    return {"box": box, "plain_box": plain_box, "drill": drill, "saw": saw, "tote": alice_bin}


def _row(html: str, name: str) -> str:
    """The list row or heading that names ``name``, up to its closing tag."""
    start = html.index(name)
    return html[start: start + 400]


class TestEveryPageSaysShared:
    def test_the_locations_list(self, client, alice, world):
        login(client, "alice")
        html = client.get("/locations/").get_data(as_text=True)
        assert SHARED in _row(html, "Shared box")
        assert SHARED not in _row(html, "Plain box").split("</li>")[0]

    def test_the_items_list(self, client, alice, world):
        login(client, "alice")
        html = client.get("/items/").get_data(as_text=True)
        assert SHARED in _row(html, "Shared drill")
        assert SHARED not in _row(html, "Plain saw").split("</li>")[0]

    def test_the_inside_panel_of_a_place(self, client, alice, world):
        login(client, "alice")
        html = client.get(f"/locations/{world['tote'].id}").get_data(as_text=True)
        assert SHARED in _row(html, ">Shared box</a>")           # a place inside
        assert SHARED in _row(html, ">Shared drill</a>")         # an item inside
        assert SHARED not in _row(html, ">Plain box</a>").split("</li>")[0]
        assert SHARED not in _row(html, ">Plain saw</a>").split("</li>")[0]

    def test_a_place_and_an_item_say_it_in_their_own_heading(self, client, alice, world):
        login(client, "alice")
        place = client.get(f"/locations/{world['box'].id}").get_data(as_text=True)
        assert SHARED in place.split("</h1>")[0]
        item = client.get(f"/items/{world['drill'].id}").get_data(as_text=True)
        assert SHARED in item.split("</h1>")[0]
        private = client.get(f"/items/{world['saw'].id}").get_data(as_text=True)
        assert SHARED not in private.split("</h1>")[0]

    def test_search_results(self, client, alice, world):
        login(client, "alice")
        html = client.get("/search?q=box").get_data(as_text=True)
        assert SHARED in _row(html, "Shared box")
        html = client.get("/search?q=drill").get_data(as_text=True)
        assert SHARED in _row(html, "Shared drill")
        html = client.get("/search?q=saw").get_data(as_text=True)
        assert SHARED not in html

    def test_the_dashboard_recently_added(self, client, alice, world):
        login(client, "alice")
        html = client.get("/").get_data(as_text=True)
        assert SHARED in _row(html, "Shared drill")

    def test_the_checked_out_page(self, client, alice, world):
        from doom.checkout_ops import check_out
        check_out(world["drill"], alice, holder_name="Sam", quantity=1)
        db.session.commit()
        login(client, "alice")
        html = client.get("/checkouts/").get_data(as_text=True)
        assert SHARED in _row(html, "Shared drill")


class TestExpiredIsSaidToo:
    def test_a_link_that_has_run_out_is_marked_expired_everywhere_it_is_listed(
        self, client, alice, world,
    ):
        world["box"].share_expires_at = utcnow() - timedelta(days=1)
        world["drill"].share_expires_at = utcnow() - timedelta(days=1)
        db.session.commit()
        login(client, "alice")
        for path, name in (
            ("/locations/", "Shared box"), ("/items/", "Shared drill"),
            (f"/locations/{world['tote'].id}", ">Shared box</a>"),
            (f"/locations/{world['tote'].id}", ">Shared drill</a>"),
            ("/search?q=box", "Shared box"),
        ):
            html = client.get(path).get_data(as_text=True)
            assert EXPIRED in _row(html, name) and SHARED not in _row(html, name), (path, name)
