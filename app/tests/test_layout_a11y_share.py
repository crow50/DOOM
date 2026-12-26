"""Layout, accessibility and share-page gaps from the 25 Dec hands-on test (#298, #299, #300)."""

from __future__ import annotations

import pathlib
import re
from datetime import timedelta

import doom
from conftest import login, open_share
from doom.extensions import db
from doom.models import Checkout, new_share_token, utcnow

CSS = re.sub(
    r"/\*.*?\*/", "",
    (pathlib.Path(doom.__file__).parent / "static" / "css" / "doom.css").read_text(),
    flags=re.S,
)


def rule(selector: str) -> str:
    """The declarations of every rule whose selector list contains ``selector``, joined."""
    found = [
        match.group(2)
        for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", CSS)
        if selector in [s.strip() for s in match.group(1).split(",")]
    ]
    assert found, f"no rule for {selector}"
    return " ".join(found)


class TestSkipLink:
    def test_it_is_the_first_link_and_points_at_main(self, client, alice):
        login(client, "alice")
        text = client.get("/locations/").get_data(as_text=True)

        first_link = re.search(r"<a [^>]*href=\"([^\"]+)\"", text)
        assert first_link.group(1) == "#main"
        assert 'class="skip-link"' in text
        assert re.search(r"<main [^>]*id=\"main\"", text)

    def test_it_is_off_screen_until_focused(self):
        assert "top: -4rem" in rule(".skip-link")
        assert "top: 0.5rem" in rule(".skip-link:focus")


class TestSearchButtonContrast:
    def test_the_icon_button_sets_its_own_colour(self):
        """No colour left it black on the dark surface, 1.4:1 (#299)."""
        assert "color: var(--ink)" in rule(".icon-button")


class TestSharedPinField:
    def test_the_pin_input_has_a_label(self, client, alice_item):
        alice_item.share_token = new_share_token()
        alice_item.visibility = "shared"
        from doom.security.passwords import hash_share_pin
        alice_item.share_pin_hash = hash_share_pin("4821")
        db.session.commit()

        text = open_share(client, alice_item.share_token).get_data(as_text=True)

        assert re.search(r"<label[^>]*for=\"pin\"[^>]*>PIN</label>", text)
        assert 'inputmode="numeric"' not in text      # a PIN may carry letters


class TestOverdueIsSaidInWords:
    def test_the_item_page_badge_says_overdue(self, client, alice, alice_item):
        db.session.add(Checkout(
            item_id=alice_item.id, holder_name="Sam", quantity=1,
            due_back_at=utcnow() - timedelta(days=1),
        ))
        db.session.commit()
        login(client, "alice")

        text = client.get(f"/items/{alice_item.id}").get_data(as_text=True)

        assert "overdue, due " in text


class TestAnUnmatchedCode:
    def test_the_visitor_is_told_it_did_not_work(self, client):
        response = open_share(client, "A" * 43)

        assert response.status_code == 404
        text = response.get_data(as_text=True)
        assert "did not work" in text
        assert 'name="token"' in text           # and the form is still there to try again

    def test_an_unshared_code_reads_the_same(self, client, alice_item):
        alice_item.share_token = new_share_token()     # issued, but sharing is off
        db.session.commit()

        unmatched = open_share(client, "B" * 43).get_data(as_text=True)
        unshared = open_share(client, alice_item.share_token).get_data(as_text=True)

        def message(text):
            return re.search(r"field-errors\">\s*<li>(.*?)</li>", text, re.S).group(1)

        assert message(unmatched) == message(unshared)


class TestSharedPageLinks:
    def test_links_are_coloured_and_underlined(self):
        declarations = rule(".share-body .list a")
        assert "var(--accent)" in declarations
        assert "underline" in declarations


class TestLongTextWraps:
    def test_names_breadcrumbs_and_buttons_may_break_anywhere(self):
        wrapping = [
            selectors for selectors, body in
            ((m.group(1), m.group(2)) for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", CSS))
            if "overflow-wrap: anywhere" in body and ".breadcrumb" in selectors
        ]
        assert wrapping, "user-typed text has no wrapping rule"
        chosen = wrapping[0]
        for selector in ("h1", ".list li", ".breadcrumb", ".button", ".panel a"):
            assert selector in chosen
