"""Profile, activity feed, and audit export."""

from __future__ import annotations

import pathlib
import re

import doom
from conftest import audit, login, make_user
from doom.blueprints.account import _csv_safe
from doom.extensions import db


class TestCsvInjection:
    """Formula injection in the audit export.

    A CSV cell beginning with =, +, - or @ is executed as a formula when the
    file is opened in Excel, LibreOffice or Sheets. Audit rows contain
    user-supplied text - location names, upload filenames - so an export is a
    path from "attacker types a location name" to "code runs on the machine of
    whoever opens the export", without the application itself ever being
    exploited.
    """

    def test_formula_prefixes_are_neutralised(self):
        for payload in (
            '=cmd|\'/c calc\'!A0',
            '+1+1',
            '-2+3',
            '@SUM(1:9)',
        ):
            assert _csv_safe(payload).startswith("'")

    def test_ordinary_text_is_untouched(self):
        assert _csv_safe("Tote A1") == "Tote A1"
        assert _csv_safe("Bay 1 / Rack A") == "Bay 1 / Rack A"

    def test_none_becomes_empty(self):
        assert _csv_safe(None) == ""


class TestActivityScoping:
    def test_feed_shows_only_your_own_events(self, client, alice, bob):
        audit("item_created", actor=alice, detail="alice-only-detail")
        audit("item_created", actor=bob, detail="bob-only-detail")

        login(client, "alice")
        body = client.get("/account/activity").data
        assert b"alice-only-detail" in body
        assert b"bob-only-detail" not in body

    def test_export_is_scoped_to_the_signed_in_user(self, client, alice, bob):
        audit("item_created", actor=alice, detail="alice-row")
        audit("item_created", actor=bob, detail="bob-row")

        login(client, "alice")
        response = client.get("/account/activity.csv")
        assert response.status_code == 200
        assert b"alice-row" in response.data
        assert b"bob-row" not in response.data

    def test_export_downloads_and_never_renders_inline(self, client, alice):
        login(client, "alice")
        response = client.get("/account/activity.csv")
        assert "attachment" in response.headers["Content-Disposition"]
        assert response.headers["X-Content-Type-Options"] == "nosniff"

    def test_activity_requires_authentication(self, client):
        assert client.get("/account/activity").status_code == 302
        assert client.get("/account/activity.csv").status_code == 302

    def test_unknown_action_filter_is_ignored_not_passed_through(self, client, alice):
        # The filter is checked against the known action set - an allowlist,
        # like every other user-chosen enum in the app.
        login(client, "alice")
        assert client.get("/account/activity?action=' OR 1=1 --").status_code == 200


class TestStatTiles:
    def test_every_stat_renders_as_a_number(self, client, alice, alice_item):
        """Guards a Jinja trap that fails silently.

        `counts.items` in a template resolves to dict.items - the built-in
        method - because attribute access is tried before subscript. The page
        then renders "<built-in method items of dict object...>" where a
        figure should be, with no error raised anywhere. Autoescaping made it
        harmless; it did not make it correct.
        """
        import re

        login(client, "alice")
        body = client.get("/account/").data.decode()
        values = re.findall(r'stat-num">([^<]*)</span>', body)

        assert len(values) == 4
        for value in values:
            assert value.strip().isdigit(), f"stat tile rendered {value!r}"

    def test_counts_reflect_reality(self, client, alice, alice_bin, alice_item):
        import re

        login(client, "alice")
        body = client.get("/account/").data.decode()
        values = [int(x) for x in re.findall(r'stat-num">(\d+)</span>', body)]
        assert values[0] >= 1   # locations
        assert values[1] >= 1   # items


class TestProfile:
    def test_profile_fields_save(self, client, alice):
        login(client, "alice")
        client.post("/account/", data={
            "display_name": "Sam Baker",
            "email": "sam@example.com",
            "timezone": "America/New_York",
            # Changing the email is re-authenticated (ASVS 5.0.0-7.5.1).
            "current_password": "a-long-enough-passphrase",
        }, follow_redirects=True)

        db.session.refresh(alice)
        assert alice.display_name == "Sam Baker"
        assert alice.label == "Sam Baker"
        assert alice.email == "sam@example.com"

    def test_changing_the_email_without_the_password_changes_nothing(
        self, client, alice
    ):
        """A borrowed session must not be able to rewrite the account's
        recovery address in one POST - including on the day this deployment
        grows a recovery flow that uses it."""
        login(client, "alice")
        response = client.post("/account/", data={
            "display_name": "Sam Baker",
            "email": "attacker@example.com",
            "timezone": "UTC",
        })

        assert response.status_code == 200
        assert b"current password to change the email" in response.data
        db.session.refresh(alice)
        assert alice.email is None
        # Nothing else was written either: the whole submission is refused.
        assert alice.display_name is None

    def test_editing_other_fields_needs_no_password(self, client, alice):
        """Re-typing a password to edit a display name teaches people to keep
        it on the clipboard."""
        login(client, "alice")
        client.post("/account/", data={
            "display_name": "Sam Baker", "email": "", "timezone": "UTC",
        }, follow_redirects=True)

        db.session.refresh(alice)
        assert alice.display_name == "Sam Baker"

    def test_profile_is_entirely_optional(self, client, alice):
        """None of it is required to use the system.

        Data that is not collected cannot leak, so the form must accept being
        left blank rather than forcing an email address on someone.
        """
        login(client, "alice")
        response = client.post("/account/", data={
            "display_name": "", "email": "", "timezone": "",
        }, follow_redirects=True)
        assert response.status_code == 200

        db.session.refresh(alice)
        assert alice.display_name is None
        assert alice.email is None
        assert alice.label == "alice"

    def test_cannot_set_privileged_fields_through_the_profile_form(self, client, alice):
        login(client, "alice")
        original_version = alice.session_version

        client.post("/account/", data={
            "display_name": "Sam",
            "session_version": 999,     # ignored
            "is_active": "false",       # ignored
            "password_hash": "x",       # ignored
        }, follow_redirects=True)

        db.session.refresh(alice)
        assert alice.session_version == original_version
        assert alice.is_active_flag is True
        assert alice.password_hash != "x"


class TestStorageMeter:
    """The bar's width is a CSS class, because the CSP refuses an inline style (#114).

    The browser draws the fill from the class, so these pin the class the
    server picks.  That no template carries a style attribute is guarded
    across every template in test_template_guards.py, and that every class
    the template can pick exists is checked below against doom.css.
    """

    QUOTA = 2 * 1024 * 1024 * 1024

    def _meter(self, client, monkeypatch, used: int) -> str:
        monkeypatch.setattr("doom.blueprints.account.storage_used", lambda _owner: used)
        login(client, "alice")
        html = client.get("/account/").get_data(as_text=True)
        start = html.index('class="meter"')
        return html[start:html.index("</span>\n    </span>", start)]

    def test_an_empty_account_shows_an_empty_bar(self, client, alice, monkeypatch):
        meter = self._meter(client, monkeypatch, 0)
        assert "meter-fill-0" in meter and "0% of storage used" in meter

    def test_half_the_quota_is_half_the_bar(self, client, alice, monkeypatch):
        meter = self._meter(client, monkeypatch, self.QUOTA // 2)
        assert "meter-fill-50" in meter and "50% of storage used" in meter

    def test_the_bar_rounds_to_the_nearest_step(self, client, alice, monkeypatch):
        meter = self._meter(client, monkeypatch, self.QUOTA * 23 // 100)
        assert "meter-fill-25" in meter and "23% of storage used" in meter

    def test_a_little_usage_is_never_an_empty_bar(self, client, alice, monkeypatch):
        meter = self._meter(client, monkeypatch, 1)
        assert "meter-fill-5" in meter and "meter-fill-0" not in meter

    def test_going_over_quota_stops_at_a_full_bar(self, client, alice, monkeypatch):
        meter = self._meter(client, monkeypatch, self.QUOTA * 3)
        assert "meter-fill-100" in meter and "meter-fill-300" not in meter

    def test_every_width_the_template_can_pick_has_a_rule(self):
        css = (pathlib.Path(doom.__file__).parent / "static/css/doom.css").read_text()
        for step in range(0, 101, 5):
            assert re.search(
                rf"\.meter-fill-{step}\s*\{{\s*width:\s*{step}%", css
            ), f"no rule for .meter-fill-{step}"
