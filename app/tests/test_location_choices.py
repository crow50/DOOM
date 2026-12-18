"""The location dropdowns offer only real places, and start from the right one."""

from __future__ import annotations

import re

from conftest import login
from doom.extensions import db
from doom.models import Location


def _shelf(owner, name="Garage shelf") -> Location:
    node = Location(owner_id=owner.id, kind="shelf", name=name, depth=0)
    db.session.add(node)
    db.session.commit()
    return node


def _form(html: str, action_ends: str) -> str:
    match = re.search(
        rf'<form[^>]*action="[^"]*{re.escape(action_ends)}"[^>]*>(.*?)</form>', html, re.S
    )
    assert match, f"no form posting to ...{action_ends}"
    return match.group(1)


class TestAllLocationsDivider:
    def test_the_divider_cannot_be_chosen(self, client, alice, alice_item):
        """It had an empty value, so choosing it unfiled the item (#210)."""
        shelf = _shelf(alice)
        login(client, "alice")
        client.post(f"/items/{alice_item.id}/move", data={"location_id": str(shelf.id)})

        html = client.get(f"/items/{alice_item.id}/edit").get_data(as_text=True)

        assert re.search(r'<option disabled value="">- all locations -</option>', html)


class TestMoveDoesNotStartAtTheCurrentPlace:
    def test_the_items_own_location_is_not_offered(self, client, alice, alice_item, alice_bin):
        shelf = _shelf(alice)
        login(client, "alice")
        client.post(f"/items/{alice_item.id}/move", data={"location_id": str(shelf.id)})

        html = client.get(f"/items/{alice_item.id}").get_data(as_text=True)
        move = _form(html, f"/items/{alice_item.id}/move")

        assert f'value="{shelf.id}"' not in move
        assert f'value="{alice_bin.id}"' in move


class TestAddSublocation:
    def test_the_link_carries_the_current_location(self, client, alice, alice_bin):
        login(client, "alice")
        html = client.get(f"/locations/{alice_bin.id}").get_data(as_text=True)
        assert f"/locations/new?parent={alice_bin.id}" in html

    def test_the_parent_is_preselected(self, client, alice, alice_bin):
        login(client, "alice")
        html = client.get(f"/locations/new?parent={alice_bin.id}").get_data(as_text=True)
        assert re.search(rf'<option selected value="{alice_bin.id}">', html)

    def test_another_accounts_location_is_ignored(self, client, alice, bob):
        theirs = _shelf(bob, "Bob's shelf")
        login(client, "alice")
        response = client.get(f"/locations/new?parent={theirs.id}")
        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert str(theirs.id) not in html
