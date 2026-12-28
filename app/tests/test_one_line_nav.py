"""The masthead bar is one line: the main places, then one account menu (EJ's phone, 28 Dec)."""

from __future__ import annotations

import pathlib
import re

import doom
from conftest import login

STATIC = pathlib.Path(doom.__file__).parent / "static"
CSS = (STATIC / "css" / "doom.css").read_text()


def _nav(html: str) -> str:
    return re.search(r'<nav class="nav">(.*?)</nav>', html, re.S).group(1)


class TestTheBar:
    def test_the_bar_holds_the_places_and_one_menu(self, client, alice):
        login(client, "alice")
        nav = _nav(client.get("/").get_data(as_text=True))
        # Outside the menu: Add, Locations, Items, Checked out. Everything else is inside it.
        outside = re.sub(r'<details class="nav-menu">.*?</details>', "", nav, flags=re.S)
        links = re.findall(r'<a [^>]*href="([^"]+)"', outside)
        assert links == ["/items/quick", "/locations/", "/items/", "/checkouts/"]
        assert nav.count('<details class="nav-menu">') == 1

    def test_the_menu_holds_who_you_are_the_workspace_and_sign_out(self, client, alice):
        login(client, "alice")
        panel = re.search(r'<div class="nav-menu-panel">(.*?)</div>\s*</details>',
                          client.get("/").get_data(as_text=True), re.S).group(1)
        assert 'href="/account/"' in panel and ">alice</a>" in panel
        assert 'href="/workspaces/"' in panel
        assert re.search(r'<form class="inline-form" method="post" action="/logout">.*?name="csrf_token".*?Sign out',
                         panel, re.S), "sign out stays a POST with a token (T-09)"

    def test_every_link_is_in_the_page_without_script(self, client, alice):
        login(client, "alice")
        html = client.get("/").get_data(as_text=True)
        for href in ('href="/account/"', 'href="/workspaces/"', 'action="/logout"'):
            assert href in html

    def test_checked_out_is_also_in_the_menu_for_the_narrowest_screens(self, client, alice):
        login(client, "alice")
        html = client.get("/").get_data(as_text=True)
        assert 'class="nav-checkouts"' in html and 'class="nav-menu-only"' in html

    def test_add_item_is_still_named_add_item_when_a_phone_shows_only_add(self, client, alice):
        login(client, "alice")
        nav = _nav(client.get("/").get_data(as_text=True))
        assert 'aria-label="Add item">+ Add<span class="nav-add-rest" aria-hidden="true"> item</span>' in nav

    def test_a_read_only_member_has_no_add_button_and_still_has_the_menu(self, client, alice):
        from doom.extensions import db
        from doom.models import WorkspaceMember
        from conftest import make_user
        from doom.workspaces import workspace_id_for_user
        reader = make_user("reader")
        db.session.add(WorkspaceMember(workspace_id=workspace_id_for_user(alice.id), user_id=reader.id, role="read_only"))
        db.session.commit()
        login(client, "reader")
        client.post("/workspaces/switch", data={"workspace_id": str(workspace_id_for_user(alice.id))})
        nav = _nav(client.get("/").get_data(as_text=True))
        assert "/items/quick" not in nav and 'class="nav-menu"' in nav

    def test_signed_out_pages_have_no_bar(self, client):
        assert 'class="nav"' not in client.get("/login").get_data(as_text=True)

    def test_the_menu_needs_no_script(self, client, alice):
        """A details element opens and closes by itself; the dashboard is held to loading no script at all."""
        login(client, "alice")
        assert "<script" not in client.get("/").get_data(as_text=True)


class TestTheStyling:
    def test_the_bar_never_wraps(self):
        assert re.search(r"\.nav \{[^}]*flex-wrap: nowrap", CSS)

    def test_the_menu_is_a_panel_under_the_right_end(self):
        assert re.search(r"\.nav-menu \{[^}]*position: relative; margin-left: auto", CSS)
        assert re.search(r"\.nav-menu-panel \{[^}]*position: absolute; right: 0", CSS)

    def test_the_narrowest_screens_move_checked_out_into_the_menu_by_selectors_that_win(self):
        # .nav a (display: inline-flex on a touch screen) outranks a bare class, which is how a first try
        # left Checked out in both places.
        assert "a.nav-menu-only { display: none; }" in CSS
        assert ".nav a.nav-checkouts { display: none; }" in CSS
        assert "a.nav-menu-only { display: flex; }" in CSS

    def test_the_icons_are_files_in_the_one_set(self):
        for name in ("user.svg", "chevron-down.svg"):
            text = (STATIC / "icons" / name).read_text()
            assert "lucide" in text and 'stroke="currentColor"' in text
        assert 'url("../icons/user.svg")' in CSS and 'url("../icons/chevron-down.svg")' in CSS
