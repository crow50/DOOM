"""The timezone preference is honoured wherever a timestamp is shown (#129).

Tested through the rendered pages, which is the interface a person sees. The
audit trail as stored, and the CSV export, stay in UTC; only display moves.
"""

from __future__ import annotations

from datetime import datetime, timezone

from conftest import audit, login
from doom.extensions import db
from doom.models import AuditLog, Checkout

# 03:30 UTC on 15 Jan is 21:30 on 14 Jan in Chicago (UTC-6 in winter) and
# 12:30 on 15 Jan in Tokyo (UTC+9).
CHECKED_OUT = datetime(2026, 1, 15, 3, 30, tzinfo=timezone.utc)
# End of 15 Jan in Chicago, which is already 16 Jan in UTC.
DUE_CHICAGO = datetime(2026, 1, 16, 5, 59, 59, 999999, tzinfo=timezone.utc)


def _open_checkout(alice, item) -> None:
    db.session.add(Checkout(
        item_id=item.id, actor_id=alice.id, holder_name="Sam Baker",
        quantity=1, checked_out_at=CHECKED_OUT, due_back_at=DUE_CHICAGO,
    ))
    db.session.commit()


def _detail_html(client, item) -> str:
    return client.get(f"/items/{item.id}").get_data(as_text=True)


class TestItemPage:
    def test_timeline_and_checkout_show_the_users_zone(
        self, client, alice, alice_item
    ):
        alice.timezone = "America/Chicago"
        db.session.commit()
        _open_checkout(alice, alice_item)
        login(client, "alice")

        html = _detail_html(client, alice_item)

        assert "2026-01-14 21:30" in html          # timeline entry
        assert "since 2026-01-14" in html          # checked out
        assert "due 2026-01-15" in html            # due date, local day
        assert "2026-01-15 03:30" not in html

    def test_no_timezone_means_utc(self, client, alice, alice_item):
        _open_checkout(alice, alice_item)
        login(client, "alice")

        html = _detail_html(client, alice_item)

        assert "2026-01-15 03:30" in html
        assert "since 2026-01-15" in html

    def test_zone_east_of_utc_moves_the_other_way(self, client, alice, alice_item):
        alice.timezone = "Asia/Tokyo"
        db.session.commit()
        _open_checkout(alice, alice_item)
        login(client, "alice")

        assert "2026-01-15 12:30" in _detail_html(client, alice_item)

    def test_an_unknown_stored_zone_falls_back_to_utc(
        self, client, alice, alice_item
    ):
        # The form only offers real zones, but a row can outlive the tzdata
        # that named it. A bad value must not turn the page into a 500.
        alice.timezone = "Mars/Olympus_Mons"
        db.session.commit()
        _open_checkout(alice, alice_item)
        login(client, "alice")

        response = client.get(f"/items/{alice_item.id}")

        assert response.status_code == 200
        assert "2026-01-15 03:30" in response.get_data(as_text=True)


class TestAccountPages:
    def test_profile_sign_in_time_is_local_and_names_its_zone(self, client, alice):
        alice.timezone = "America/Chicago"
        db.session.commit()
        login(client, "alice")
        alice.last_login_at = CHECKED_OUT
        db.session.commit()

        html = client.get("/account/").get_data(as_text=True)

        assert "last sign-in 2026-01-14 21:30 America/Chicago" in html

    def test_profile_without_a_zone_still_says_utc(self, client, alice):
        login(client, "alice")
        alice.last_login_at = CHECKED_OUT
        db.session.commit()

        html = client.get("/account/").get_data(as_text=True)

        assert "last sign-in 2026-01-15 03:30 UTC" in html

    def test_activity_feed_is_local_with_a_matching_header(self, client, alice):
        alice.timezone = "America/Chicago"
        db.session.commit()
        audit("item_created", actor=alice, object_type="item", object_id="x")
        row = db.session.execute(
            db.select(AuditLog).order_by(AuditLog.seq.desc()).limit(1)
        ).scalar_one()
        row.created_at = CHECKED_OUT
        row.row_hash = row.compute_hash()
        db.session.commit()
        login(client, "alice")

        html = client.get("/account/activity").get_data(as_text=True)

        assert "2026-01-14 21:30:00" in html
        assert "When (America/Chicago)" in html

    def test_activity_csv_export_stays_in_utc(self, client, alice):
        alice.timezone = "America/Chicago"
        db.session.commit()
        audit("item_created", actor=alice, object_type="item", object_id="x")
        row = db.session.execute(
            db.select(AuditLog).order_by(AuditLog.seq.desc()).limit(1)
        ).scalar_one()
        row.created_at = CHECKED_OUT
        row.row_hash = row.compute_hash()
        db.session.commit()
        login(client, "alice")

        body = client.get("/account/activity.csv").get_data(as_text=True)

        assert "2026-01-15" in body
        assert "2026-01-14" not in body
