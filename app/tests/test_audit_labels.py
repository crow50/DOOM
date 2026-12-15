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
from doom.audit_labels import AUDIT_LABELS, audit_label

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

    def test_labels_are_distinct(self):
        # The filter dropdown shows the labels; two actions sharing one would
        # be indistinguishable there.
        labels = list(AUDIT_LABELS.values())
        assert len(labels) == len(set(labels))

    def test_unknown_action_falls_back_to_a_readable_name(self):
        assert audit_label("some_new_thing") == "Some new thing"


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
            assert set(_event_cells(body)) == {audit_label(action)}, action
            # ...and the row seeded for it is among them.
            assert _detail_cells(body) == [action], action

    def test_an_action_outside_the_registry_is_not_offered_or_applied(
        self, client, alice
    ):
        # Old rows can carry an action the code no longer emits. It still shows
        # in the feed, but offering it in the dropdown and then ignoring the
        # choice is the bug this fixes - so it is not offered, and a hand-typed
        # value is rejected rather than queried.
        audit("legacy_thing", actor=alice, detail="legacy")
        audit("item_created", actor=alice, detail="current")
        login(client, "alice")

        body = client.get("/account/activity").data.decode()
        assert "legacy" in _detail_cells(body)
        assert 'value="legacy_thing"' not in body

        body = client.get("/account/activity?action=legacy_thing").data.decode()
        assert {"legacy", "current"} <= set(_detail_cells(body))

    def test_only_actions_the_user_has_rows_for_are_offered(self, client, alice):
        audit("item_created", actor=alice)
        login(client, "alice")

        body = client.get("/account/activity").data.decode()
        offered = re.findall(r'<option value="([a-z_]+)"', body)
        assert "item_created" in offered
        assert "totp_enabled" not in offered

    def test_a_registry_action_nobody_performed_shows_nothing(self, client, alice):
        audit("item_created", actor=alice, detail="mine")
        login(client, "alice")

        body = client.get("/account/activity?action=totp_enabled").data.decode()
        assert _detail_cells(body) == []

    def test_another_users_action_is_not_a_filter_for_me(self, client, alice, bob):
        audit("item_created", actor=alice, detail="alice-row")
        audit("totp_enabled", actor=bob, detail="bob-row")
        login(client, "alice")

        body = client.get("/account/activity?action=totp_enabled").data.decode()
        assert "bob-row" not in body
        assert _detail_cells(body) == []
