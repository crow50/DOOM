"""Put-away: choose the place once, then capture into it (#212)."""

from __future__ import annotations

import re

from sqlalchemy import select

from conftest import login
from doom.extensions import db
from doom.models import Item, Location


def _bin(owner, name="Blue tote") -> Location:
    node = Location(owner_id=owner.id, kind="bin", name=name, depth=0)
    db.session.add(node)
    db.session.commit()
    return node


def _items(owner):
    return db.session.execute(
        select(Item).where(Item.owner_id == owner.id).order_by(Item.created_at)
    ).scalars().all()


def _target(location: str):
    """Path and query of a redirect, without ``added``: the pointer to the item just made (#305)."""
    from urllib.parse import parse_qsl, urlsplit

    parts = urlsplit(location)
    query = dict(parse_qsl(parts.query))
    assert query.pop("added", None), "the redirect should say which item was added"
    return parts.path, query


class TestFromALocation:
    def test_the_location_page_offers_add_item_into_it(self, client, alice, alice_bin):
        login(client, "alice")
        html = client.get(f"/locations/{alice_bin.id}").get_data(as_text=True)
        assert f'href="/items/quick?into={alice_bin.id}">Add item</a>' in html

    def test_several_captures_go_into_the_bin_without_choosing_again(self, client, alice):
        tote = _bin(alice)
        login(client, "alice")

        page = client.get(f"/items/quick?into={tote.id}").get_data(as_text=True)
        assert "Putting away into <strong>Blue tote</strong>" in page

        url = f"/items/quick?into={tote.id}"
        for name in ("Drill", "Saw", "Level"):
            # Only what the page itself sends: the hidden location and a name.
            response = client.post(url, data={"name": name, "location_id": str(tote.id)})
            assert response.status_code == 302
            url = response.headers["Location"]
            assert _target(url) == ("/items/quick", {"into": str(tote.id)})
            assert "Putting away into" in client.get(url).get_data(as_text=True)

        assert {i.name: i.location_id for i in _items(alice)} == {
            "Drill": tote.id, "Saw": tote.id, "Level": tote.id,
        }


class TestKeepingTheChoice:
    def test_a_location_chosen_on_capture_is_kept_for_the_next(self, client, alice):
        tote = _bin(alice)
        login(client, "alice")
        response = client.post("/items/quick", data={"name": "Drill", "location_id": str(tote.id)})
        assert _target(response.headers["Location"]) == ("/items/quick", {"into": str(tote.id)})

    def test_an_unfiled_capture_stays_unfiled(self, client, alice):
        login(client, "alice")
        response = client.post("/items/quick", data={"name": "Drill"})
        assert _target(response.headers["Location"]) == ("/items/quick", {})

    def test_stop_goes_back_to_plain_capture(self, client, alice):
        tote = _bin(alice)
        login(client, "alice")
        html = client.get(f"/items/quick?into={tote.id}").get_data(as_text=True)
        assert re.search(r'href="/items/quick">Stop</a>', html)
        assert "Putting away into" not in client.get("/items/quick").get_data(as_text=True)


class TestOnlyYourOwnPlaces:
    def test_someone_elses_location_is_ignored(self, client, alice, bob):
        theirs = _bin(bob, "Bob's tote")
        login(client, "alice")
        html = client.get(f"/items/quick?into={theirs.id}").get_data(as_text=True)
        assert "Putting away into" not in html
        assert "Bob's tote" not in html

    def test_nonsense_is_ignored(self, client, alice):
        login(client, "alice")
        for value in ("not-a-uuid", "", "00000000-0000-0000-0000-000000000000"):
            response = client.get(f"/items/quick?into={value}")
            assert response.status_code == 200
            assert "Putting away into" not in response.get_data(as_text=True)

    def test_posting_someone_elses_location_is_refused(self, client, alice, bob):
        theirs = _bin(bob, "Bob's tote")
        login(client, "alice")
        client.post(f"/items/quick?into={theirs.id}",
                    data={"name": "Drill", "location_id": str(theirs.id)})
        assert all(i.location_id != theirs.id for i in _items(alice))
