"""One label registry for audit actions (#110, #139).

The activity feed, its filter and the item/location history all name audit
actions.  They used to keep three separate maps that drifted: the filter
offered actions the allowlist did not know, so choosing one silently showed
everything.  These tests keep the registry from falling behind the code again.
"""

from __future__ import annotations

import ast
import html
import json
import pathlib
import re

import doom
from conftest import audit, login
from doom.audit_labels import AuditAction, audit_label

DOOM_SRC = pathlib.Path(doom.__file__).parent
FROZEN = json.loads((pathlib.Path(__file__).parent / "audit_labels_frozen.json").read_text())

#: Functions whose ``action`` argument ends up in ``audit_log.action``.
_AUDIT_CALLS = {"record_audit", "end_sessions", "reauthenticate"}


class TestTheEnum:
    def test_every_member_has_a_label(self):
        assert all(a.label.strip() for a in AuditAction)

    def test_labels_are_distinct(self):
        # The filter dropdown shows the labels; two actions sharing one would
        # be indistinguishable there.
        labels = [a.label for a in AuditAction]
        assert len(labels) == len(set(labels))

    def test_a_member_is_the_string_that_is_stored(self):
        assert AuditAction.TOTP_ENABLED == "totp_enabled"
        assert str(AuditAction.TOTP_ENABLED) == "totp_enabled"
        assert all(a.name == a.value.upper() for a in AuditAction)

    def test_nothing_stored_has_changed(self):
        """Every action and wording written before the enum is still here, unchanged.

        A rename would orphan rows already in the log (and its hash chain); a reworded
        label would change what the feed says about history. Adding a member is free:
        add it to the fixture's JSON too, or leave it out, this only checks the old ones.
        """
        now = {a.value: a.label for a in AuditAction}
        for stored, label in FROZEN.items():
            assert now.get(stored) == label, stored

    def test_known_says_whether_the_code_can_still_emit_it(self):
        assert AuditAction.known("login") and AuditAction.known(AuditAction.LOGIN)
        assert not AuditAction.known("legacy_thing") and not AuditAction.known(None)


class TestNoBareStrings:
    def test_record_audit_refuses_a_bare_string(self, alice):
        import pytest
        from doom.security.audit import record_audit

        with pytest.raises(TypeError, match="AuditAction"):
            record_audit(action="login", object_type="user")
        with pytest.raises(TypeError):
            record_audit(action="totp_enabeld")           # the typo this exists to stop

    def test_no_call_in_the_source_passes_a_string_literal(self):
        """Read the syntax tree, not the text: a regex cannot tell an audit call from any
        other ``action=``, and cannot see a value built any other way."""
        offenders = []
        found = 0
        for path in DOOM_SRC.rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text())):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
                if name not in _AUDIT_CALLS:
                    continue
                for keyword in node.keywords:
                    if keyword.arg == "action":
                        found += 1
                        if isinstance(keyword.value, ast.Constant):
                            offenders.append(f"{path.name}:{node.lineno}")
        assert found > 60, "the scan found almost no audit calls: it is looking at the wrong thing"
        assert not offenders, f"bare strings as an audit action: {offenders}"

    def test_the_timeline_skips_members_not_strings(self):
        from doom.timeline import _REDUNDANT_ACTIONS
        assert _REDUNDANT_ACTIONS and all(isinstance(a, AuditAction) for a in _REDUNDANT_ACTIONS)

    def test_unknown_action_falls_back_to_a_readable_name(self):
        assert audit_label("some_new_thing") == "Some new thing"

    def test_a_label_is_the_same_for_a_member_and_its_stored_string(self):
        assert audit_label(AuditAction.LOGIN) == audit_label("login") == "Signed in"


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
        for action in AuditAction:
            audit(action, actor=alice, detail=action)
        login(client, "alice")

        for action in AuditAction:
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
