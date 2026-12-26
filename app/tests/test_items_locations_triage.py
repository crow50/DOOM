"""Small interaction and layout gaps on items and locations (#296, #302)."""

from __future__ import annotations

import re
from datetime import timedelta

import pytest
from conftest import login
from test_roles import sign_in_as, world  # noqa: F401  (fixture)

from doom import localtime
from doom.extensions import db
from doom.models import Item, Location, Movement, utcnow


def options_of(html: str, select_id_or_name: str) -> list[tuple[str, str]]:
    match = re.search(
        rf'<select[^>]*(?:id|name)="{select_id_or_name}"[^>]*>(.*?)</select>', html, re.S
    )
    assert match, select_id_or_name
    return re.findall(r'<option[^>]*value="([^"]*)"[^>]*>(.*?)</option>', match.group(1), re.S)


class TestMoveDoesNotChooseForYou:
    def test_the_menu_opens_on_an_empty_choice(self, client, alice, alice_item):
        elsewhere = Location(owner_id=alice.id, kind="shelf", name="Garage shelf", depth=0)
        db.session.add(elsewhere)
        db.session.commit()
        login(client, "alice")

        html = client.get(f"/items/{alice_item.id}").get_data(as_text=True)

        first = options_of(html, "location_id")[0]
        assert first[0] == "" and "Choose where it goes" in first[1]

    def test_pressing_move_with_nothing_chosen_says_so_and_moves_nothing(
        self, client, alice, alice_item, alice_bin,
    ):
        login(client, "alice")

        page = client.post(
            f"/items/{alice_item.id}/move", data={"location_id": ""}, follow_redirects=True,
        ).get_data(as_text=True)

        assert "Choose where to move it" in page
        db.session.expire_all()
        assert db.session.get(Item, alice_item.id).location_id == alice_bin.id


class TestNumbersAreExplained:
    def test_text_for_a_quantity_gets_one_message(self, client, alice):
        login(client, "alice")

        page = client.post(
            "/items/quick", data={"name": "Bolts", "quantity": "abc"},
        ).get_data(as_text=True)

        assert page.count("Enter a whole number") == 1
        assert "Not a valid integer" not in page
        assert "must be between" not in page

    def test_a_decimal_is_not_a_whole_number(self, client, alice):
        login(client, "alice")
        page = client.post(
            "/items/quick", data={"name": "Bolts", "quantity": "1.5"},
        ).get_data(as_text=True)
        assert page.count("Enter a whole number") == 1

    @pytest.mark.parametrize("typed, expected", [
        ("abc", "Enter a whole number"),
        ("0", "not zero"),
        ("", "Enter how much"),
    ])
    def test_a_bad_adjustment_says_what_to_fix(self, client, alice, alice_item, typed, expected):
        login(client, "alice")

        page = client.post(
            f"/items/{alice_item.id}/adjust", data={"delta": typed}, follow_redirects=True,
        ).get_data(as_text=True)

        assert expected in page
        assert "That adjustment was not valid" not in page


class TestDueDates:
    def test_a_past_due_date_is_refused(self, client, alice, alice_item):
        login(client, "alice")
        yesterday = (localtime.to_local(utcnow(), None).date() - timedelta(days=1)).isoformat()

        page = client.post(
            f"/items/{alice_item.id}/checkout",
            data={"holder_name": "Sam", "quantity": 1, "due_back_at": yesterday},
            follow_redirects=True,
        ).get_data(as_text=True)

        assert "already passed" in page
        db.session.expire_all()
        assert alice_item.quantity_out == 0

    def test_today_is_fine(self, client, alice, alice_item):
        login(client, "alice")
        today = localtime.to_local(utcnow(), None).date().isoformat()

        client.post(
            f"/items/{alice_item.id}/checkout",
            data={"holder_name": "Sam", "quantity": 1, "due_back_at": today},
            follow_redirects=True,
        )

        db.session.expire_all()
        assert alice_item.quantity_out == 1


class TestUploadLimitsAreFilledIn:
    """The macro printed "Up to MB each" because an imported macro has no context (#297)."""

    def test_item_and_location_pages_say_the_limit(self, client, alice, alice_item, alice_bin):
        login(client, "alice")
        for path in (f"/items/{alice_item.id}", f"/locations/{alice_bin.id}"):
            page = client.get(path).get_data(as_text=True)
            assert re.search(r"[Uu]p to \d+ MB each", page), path
            assert not re.search(r"[Uu]p to\s+MB", page), path


class TestPanelsKeepTheirGap:
    def test_nothing_sits_between_two_panels_on_the_item_page(self, client, alice, alice_item):
        """A datalist between Photos and Custody took the second panel out of ``.panel ~ .panel`` reach."""
        login(client, "alice")
        page = client.get(f"/items/{alice_item.id}").get_data(as_text=True)
        assert not re.search(r"</section>\s*<datalist", page)


class TestHistory:
    def test_a_checkout_does_not_read_as_a_name_with_a_minus(self, client, alice, alice_item):
        login(client, "alice")
        client.post(
            f"/items/{alice_item.id}/checkout", data={"holder_name": "Pat", "quantity": 1},
        )

        page = client.get(f"/items/{alice_item.id}").get_data(as_text=True)

        assert "Checked out to Pat" in page
        assert "count -1" in page
        assert not re.search(r"Checked out to Pat</span>\s*<span class=\"tl-delta\">-1", page)

    def test_a_long_history_shows_the_latest_and_folds_the_rest(self, client, alice, alice_item):
        for n in range(15):
            db.session.add(Movement(
                item_id=alice_item.id, actor_id=alice.id, kind="adjusted", delta_qty=1,
                reason=f"batch {n}",
            ))
        db.session.commit()
        login(client, "alice")

        page = client.get(f"/items/{alice_item.id}").get_data(as_text=True)

        assert "timeline-more" in page
        assert re.search(r"Show \d+ earlier events", page)

    def test_a_short_history_has_nothing_folded(self, client, alice, alice_item):
        login(client, "alice")
        page = client.get(f"/items/{alice_item.id}").get_data(as_text=True)
        assert "timeline-more" not in page


class TestLocationsPage:
    def test_notes_have_a_heading(self, client, alice, alice_bin):
        alice_bin.notes = "Top shelf only"
        db.session.commit()
        login(client, "alice")

        page = client.get(f"/locations/{alice_bin.id}").get_data(as_text=True)

        assert re.search(r"<h2>Notes</h2>\s*<p class=\"notes\">Top shelf only", page)

    def test_the_inside_menu_shows_ancestry(self, client, alice):
        site = Location(owner_id=alice.id, kind="site", name="Depot", depth=0)
        db.session.add(site)
        db.session.flush()
        bay = Location(owner_id=alice.id, kind="zone", name="Bay 1", depth=1, parent_id=site.id)
        db.session.add(bay)
        db.session.commit()
        login(client, "alice")

        page = client.get("/locations/new").get_data(as_text=True)

        labels = [text for _, text in options_of(page, "parent_id")]
        assert any("Depot / Bay 1" in text for text in labels)


class TestWorkspaceAndRegisterPages:
    def test_the_lockout_checkbox_sits_beside_its_label(self, client, alice):
        login(client, "alice")
        page = client.get("/workspaces/").get_data(as_text=True)
        assert re.search(r'<div class="field checkbox">\s*<input[^>]*inactivity_lockout_enabled', page)

    def test_register_does_not_grab_focus(self, client):
        page = client.get("/register").get_data(as_text=True)
        assert "autofocus" not in page

    def test_the_empty_meter_line_takes_no_room(self):
        import pathlib, doom
        css = (pathlib.Path(doom.__file__).parent / "static" / "css" / "doom.css").read_text()
        assert ".pw-meter-text:empty { display: none; }" in css


class TestReadOnlyRole:
    def test_the_page_says_why_nothing_can_be_changed(self, app, client, world):  # noqa: F811
        sign_in_as(client, world, "read_only")
        page = client.get(f"/items/{world['item'].id}").get_data(as_text=True)
        assert "your role in this workspace is read-only" in page

        sign_in_as(client, world, "member")
        page = client.get(f"/items/{world['item'].id}").get_data(as_text=True)
        assert "read-only" not in page

    def test_the_refusal_page_goes_back_to_where_the_person_was(self, app, client, world):  # noqa: F811
        sign_in_as(client, world, "read_only")
        here = f"/items/{world['item'].id}"

        response = client.post(
            f"{here}/adjust", data={"delta": "1"},
            headers={"Referer": app.config["PUBLIC_BASE_URL"].rstrip("/") + here},
        )

        assert response.status_code == 403
        page = response.get_data(as_text=True)
        assert f'href="{here}">Go back</a>' in page
