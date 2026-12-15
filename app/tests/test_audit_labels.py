"""One label registry for audit actions (#110, #139).

The activity feed, its filter and the item/location history all name audit
actions.  They used to keep three separate maps that drifted: the filter
offered actions the allowlist did not know, so choosing one silently showed
everything.  These tests keep the registry from falling behind the code again.
"""

from __future__ import annotations

import html
import pathlib
import re

import doom
from conftest import audit, login
from doom.audit_labels import AUDIT_LABELS, feed_label, history_label

DOOM_SRC = pathlib.Path(doom.__file__).parent


def emitted_actions() -> set[str]:
    """Every literal ``action="..."`` the application passes around.

    Matches assignments as well as keyword arguments, so an action chosen into
    a variable first (``action = "nfc_tag_registered"``) is still found.
    """
    found = set()
    for path in DOOM_SRC.rglob("*.py"):
        found |= set(re.findall(r'\baction\s*=\s*"([a-z_]+)"', path.read_text()))
    return found


class TestRegistryCoversTheCode:
    def test_the_scan_finds_the_actions(self):
        # Guards the guard: a broken regex would make the next test vacuous.
        found = emitted_actions()
        assert {"login", "item_created", "totp_enabled"} <= found
        assert len(found) > 40

    def test_every_emitted_action_has_a_label(self):
        missing = sorted(emitted_actions() - set(AUDIT_LABELS))
        assert not missing, f"audit actions with no label in audit_labels.py: {missing}"

    def test_feed_labels_are_distinct(self):
        # The filter dropdown shows feed labels; two actions sharing one would
        # be indistinguishable there.
        labels = [feed_label(a) for a in AUDIT_LABELS]
        assert len(labels) == len(set(labels))

    def test_unknown_action_falls_back_to_a_readable_name(self):
        assert feed_label("some_new_thing") == "Some new thing"
        assert history_label("some_new_thing") == "Some new thing"

    def test_history_wording_is_kept_where_it_differs(self):
        assert feed_label("upload_stored") == "Uploaded a file"
        assert history_label("upload_stored") == "File uploaded"


def _event_cells(body: str) -> list[str]:
    """Text of the Event column: the only ``<td>`` with no class."""
    return [html.unescape(c).strip() for c in re.findall(r"<td>(.*?)</td>", body, re.S)]


def _detail_cells(body: str) -> list[str]:
    """Non-empty details. Signing in to look at the feed writes a row of its own."""
    cells = (
        html.unescape(c).strip()
        for c in re.findall(r'<td class="muted">(.*?)</td>', body, re.S)
    )
    return [c for c in cells if c]


class TestActivityFilter:
    def test_filtering_by_any_action_narrows_the_list(self, client, alice):
        for action in AUDIT_LABELS:
            audit(action, actor=alice, detail=action)
        login(client, "alice")

        for action in AUDIT_LABELS:
            body = client.get(f"/account/activity?action={action}").data.decode()
            # Every row shown is that action (the sign-in that opened the page
            # is a "login" row, so "login" legitimately has more than one)...
            assert set(_event_cells(body)) == {feed_label(action)}, action
            # ...and the row seeded for it is among them.
            assert _detail_cells(body) == [action], action

    def test_an_action_the_registry_has_never_heard_of_still_filters(
        self, client, alice
    ):
        # Old rows can carry an action the code no longer emits. Offering it in
        # the dropdown and then ignoring the choice is the bug this fixes.
        audit("legacy_thing", actor=alice, detail="legacy")
        audit("item_created", actor=alice, detail="current")
        login(client, "alice")

        body = client.get("/account/activity?action=legacy_thing").data.decode()
        assert _detail_cells(body) == ["legacy"]

    def test_an_action_nobody_performed_shows_everything(self, client, alice):
        audit("item_created", actor=alice, detail="mine")
        login(client, "alice")

        body = client.get("/account/activity?action=totp_enabled").data.decode()
        assert _detail_cells(body) == ["mine"]

    def test_another_users_action_is_not_a_filter_for_me(self, client, alice, bob):
        audit("item_created", actor=alice, detail="alice-row")
        audit("totp_enabled", actor=bob, detail="bob-row")
        login(client, "alice")

        body = client.get("/account/activity?action=totp_enabled").data.decode()
        assert "bob-row" not in body
        assert _detail_cells(body) == ["alice-row"]
