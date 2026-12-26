"""Optional expiry for share links (T-76).

The lookup that turns a token into a node is the only way a stranger reaches
one, so expiry is a filter there and these tests drive it through the real
routes. The clock is replaced where a boundary has to be exact.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from conftest import login, make_user, open_share
from doom.extensions import db
from doom.models import AuditLog, Item, Location, new_share_token
from doom.security.serializers import public_location

T0 = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)


def _share(node, expires_at=None) -> str:
    node.share_token = new_share_token()
    node.visibility = "shared"
    node.share_expires_at = expires_at
    db.session.commit()
    return node.share_token


def _at(monkeypatch, moment):
    monkeypatch.setattr("doom.nodes.utcnow", lambda: moment)
    monkeypatch.setattr("doom.models.utcnow", lambda: moment)


class TestTheBoundary:
    def test_open_one_microsecond_before_the_end(self, client, alice_item, monkeypatch):
        token = _share(alice_item, expires_at=T0)
        _at(monkeypatch, T0 - timedelta(microseconds=1))
        assert open_share(client, token).status_code == 200

    def test_closed_at_the_instant_it_ends(self, client, alice_item, monkeypatch):
        token = _share(alice_item, expires_at=T0)
        _at(monkeypatch, T0)
        assert open_share(client, token).status_code == 404

    def test_closed_after_it_ends(self, client, alice_item, monkeypatch):
        token = _share(alice_item, expires_at=T0)
        _at(monkeypatch, T0 + timedelta(days=30))
        assert open_share(client, token).status_code == 404

    def test_a_container_expires_the_same_way(self, client, alice_bin, monkeypatch):
        token = _share(alice_bin, expires_at=T0)
        _at(monkeypatch, T0 - timedelta(microseconds=1))
        assert open_share(client, token).status_code == 200
        _at(monkeypatch, T0)
        assert open_share(client, token).status_code == 404

    def test_a_page_already_open_stops_at_its_next_request(
        self, client, alice_item, monkeypatch
    ):
        """The node is looked up again on every view, so no handle outlives it."""
        token = _share(alice_item, expires_at=T0)
        _at(monkeypatch, T0 - timedelta(minutes=1))
        opened = open_share(client, token, follow_redirects=False)
        page = opened.headers["Location"]
        assert client.get(page).status_code == 200
        _at(monkeypatch, T0)
        assert client.get(page).status_code == 404


class TestIndistinguishable:
    def test_an_expired_link_answers_like_one_that_never_existed(
        self, client, alice_item, monkeypatch
    ):
        expired = _share(alice_item, expires_at=T0)
        _at(monkeypatch, T0)
        gone = open_share(client, expired)
        never = open_share(client, new_share_token())
        assert gone.status_code == never.status_code == 404
        assert gone.content_type == never.content_type
        assert "expire" not in gone.get_data(as_text=True).lower()

    def test_an_expired_miss_is_audited_like_any_other_miss(
        self, client, alice_item, monkeypatch
    ):
        expired = _share(alice_item, expires_at=T0)
        _at(monkeypatch, T0)
        open_share(client, expired)
        rows = db.session.execute(
            db.select(AuditLog).where(
                AuditLog.action == "access_denied", AuditLog.object_type == "share"
            )
        ).scalars().all()
        assert len(rows) == 1
        assert expired not in (rows[0].detail or "")
        assert expired not in (rows[0].object_id or "")


class TestDefaultIsNoExpiry:
    def test_a_link_with_no_expiry_never_runs_out(self, client, alice_item, monkeypatch):
        token = _share(alice_item)
        assert alice_item.share_expires_at is None
        _at(monkeypatch, T0 + timedelta(days=36500))
        assert open_share(client, token).status_code == 200

    def test_sharing_without_choosing_sets_no_expiry(self, client, alice, alice_item):
        login(client, "alice")
        client.post(f"/labels/item/{alice_item.id}", data={"enabled": "y", "current_password": "a-long-enough-passphrase"})
        db.session.refresh(alice_item)
        assert alice_item.visibility == "shared"
        assert alice_item.share_expires_at is None


class TestChoosingAnExpiry:
    def _save(self, client, node_type, node, **data):
        return client.post(f"/labels/{node_type}/{node.id}", data={"current_password": "a-long-enough-passphrase", **data})

    def test_a_number_of_days_counts_from_the_save(self, client, alice, alice_item):
        login(client, "alice")
        before = datetime.now(timezone.utc)
        self._save(client, "item", alice_item, enabled="y", expires="7")
        db.session.refresh(alice_item)
        assert alice_item.share_expires_at is not None
        assert before + timedelta(days=7) <= alice_item.share_expires_at
        assert alice_item.share_expires_at <= datetime.now(timezone.utc) + timedelta(days=7)

    def test_leaving_it_as_it_is_keeps_the_expiry(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, "item", alice_item, enabled="y", expires="30")
        db.session.refresh(alice_item)
        first = alice_item.share_expires_at
        # Changing the PIN must not touch the expiry.
        self._save(client, "item", alice_item, enabled="y", pin="123456", expires="keep")
        db.session.refresh(alice_item)
        assert alice_item.share_expires_at == first

    def test_a_save_that_names_no_choice_keeps_it_too(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, "item", alice_item, enabled="y", expires="30")
        db.session.refresh(alice_item)
        first = alice_item.share_expires_at
        self._save(client, "item", alice_item, enabled="y")
        db.session.refresh(alice_item)
        assert alice_item.share_expires_at == first

    def test_never_clears_it(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, "item", alice_item, enabled="y", expires="1")
        self._save(client, "item", alice_item, enabled="y", expires="never")
        db.session.refresh(alice_item)
        assert alice_item.share_expires_at is None

    def test_switching_sharing_off_forgets_the_expiry(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, "item", alice_item, enabled="y", expires="1")
        self._save(client, "item", alice_item)  # enabled left unticked
        db.session.refresh(alice_item)
        assert alice_item.visibility == "private"
        assert alice_item.share_expires_at is None

    def test_a_number_that_is_not_offered_is_refused(self, client, alice, alice_item):
        login(client, "alice")
        response = self._save(client, "item", alice_item, enabled="y", expires="99999")
        db.session.refresh(alice_item)
        assert alice_item.share_expires_at is None
        assert alice_item.visibility == "private"
        assert response.status_code in (200, 302)

    def test_the_choice_is_recorded_in_the_audit_trail(self, client, alice, alice_bin):
        login(client, "alice")
        self._save(client, "location", alice_bin, enabled="y", expires="7")
        row = db.session.execute(
            db.select(AuditLog).where(AuditLog.action == "share_updated")
        ).scalars().one()
        assert re.fullmatch(r"shared, expires \d{4}-\d\d-\d\d \d\d:\d\d UTC", row.detail)

    def test_rotating_the_link_leaves_the_expiry_alone(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, "item", alice_item, enabled="y", expires="7")
        db.session.refresh(alice_item)
        end = alice_item.share_expires_at
        client.post(f"/labels/item/{alice_item.id}/rotate", data={"current_password": "a-long-enough-passphrase"})
        db.session.refresh(alice_item)
        assert alice_item.share_expires_at == end


class TestWhatTheOwnerSees:
    def test_the_label_page_says_when_it_ends(self, client, alice, alice_item):
        _share(alice_item, expires_at=datetime.now(timezone.utc) + timedelta(days=3))
        login(client, "alice")
        body = client.get(f"/labels/item/{alice_item.id}").get_data(as_text=True)
        assert "until" in body

    def test_the_label_page_says_when_it_does_not(self, client, alice, alice_item):
        _share(alice_item)
        login(client, "alice")
        body = client.get(f"/labels/item/{alice_item.id}").get_data(as_text=True)
        assert "does not expire" in body

    def test_an_expired_link_is_called_expired_and_still_editable(
        self, client, alice, alice_item
    ):
        _share(alice_item, expires_at=datetime.now(timezone.utc) - timedelta(days=1))
        login(client, "alice")
        body = client.get(f"/labels/item/{alice_item.id}").get_data(as_text=True)
        assert "This link expired on" in body
        assert client.get(f"/items/{alice_item.id}").status_code == 200

    def test_the_item_list_does_not_call_an_expired_link_shared(
        self, client, alice, alice_item
    ):
        login(client, "alice")
        _share(alice_item, expires_at=datetime.now(timezone.utc) + timedelta(days=1))
        assert 'badge-shared">shared' in client.get("/items/").get_data(as_text=True)
        alice_item.share_expires_at = datetime.now(timezone.utc) - timedelta(days=1)
        db.session.commit()
        listing = client.get("/items/").get_data(as_text=True)
        assert 'badge-shared">shared' not in listing
        assert "expired" in listing


class TestNothingLeaksPublicly:
    def test_a_shared_container_stops_linking_an_item_whose_link_ran_out(
        self, alice, alice_bin
    ):
        live = Item(owner_id=alice.id, location_id=alice_bin.id, name="live", quantity=1)
        gone = Item(owner_id=alice.id, location_id=alice_bin.id, name="gone", quantity=1)
        db.session.add_all([live, gone])
        db.session.commit()
        _share(live)
        _share(gone, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
        model = public_location(alice_bin, items=[live, gone], links=[])
        tokens = {entry["name"]: entry["share_token"] for entry in model["contents"]}
        assert tokens["live"] is not None
        assert tokens["gone"] is None

    def test_the_public_view_never_mentions_the_expiry(self, client, alice_item):
        token = _share(alice_item, expires_at=datetime.now(timezone.utc) + timedelta(days=2))
        body = open_share(client, token).get_data(as_text=True).lower()
        assert "expire" not in body


class TestRetiringTheLink:
    """Switching sharing off can also retire the token for good (D-51)."""

    def _save(self, client, node, **data):
        return client.post(f"/labels/item/{node.id}", data={"current_password": "a-long-enough-passphrase", **data})

    def test_without_the_option_the_same_link_comes_back(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, alice_item, enabled="y")
        db.session.refresh(alice_item)
        token = alice_item.share_token
        self._save(client, alice_item)                    # off, nothing else
        self._save(client, alice_item, enabled="y")       # on again
        db.session.refresh(alice_item)
        assert alice_item.share_token == token
        assert open_share(client, token).status_code == 200

    def test_with_the_option_the_old_link_never_comes_back(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, alice_item, enabled="y")
        db.session.refresh(alice_item)
        old = alice_item.share_token
        old_code = alice_item.short_code

        self._save(client, alice_item, retire="y")        # off, and retire
        db.session.refresh(alice_item)
        assert alice_item.visibility == "private"
        assert alice_item.share_token != old
        assert alice_item.short_code != old_code
        assert alice_item.share_expires_at is None

        self._save(client, alice_item, enabled="y")       # share again
        db.session.refresh(alice_item)
        assert open_share(client, old).status_code == 404
        assert open_share(client, alice_item.share_token).status_code == 200

    def test_a_retired_link_stops_a_page_already_open(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, alice_item, enabled="y")
        db.session.refresh(alice_item)
        visitor = client.application.test_client()
        page = open_share(visitor, alice_item.share_token, follow_redirects=False).headers["Location"]
        assert visitor.get(page).status_code == 200
        self._save(client, alice_item, retire="y")
        assert visitor.get(page).status_code == 404

    def test_it_refuses_to_retire_while_still_sharing(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, alice_item, enabled="y")
        db.session.refresh(alice_item)
        token = alice_item.share_token
        self._save(client, alice_item, enabled="y", retire="y", expires="7")
        db.session.refresh(alice_item)
        assert alice_item.share_token == token
        assert alice_item.visibility == "shared"
        assert alice_item.share_expires_at is None, "nothing at all was saved"

    def test_it_is_audited_as_a_rotation(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, alice_item, enabled="y")
        self._save(client, alice_item, retire="y")
        details = db.session.execute(
            db.select(AuditLog.detail).where(AuditLog.action == "share_token_rotated")
        ).scalars().all()
        assert details == ["retired when sharing was switched off"]

    def test_the_plain_rotate_action_is_unchanged(self, client, alice, alice_item):
        login(client, "alice")
        self._save(client, alice_item, enabled="y")
        db.session.refresh(alice_item)
        old = alice_item.share_token
        client.post(f"/labels/item/{alice_item.id}/rotate", data={"current_password": "a-long-enough-passphrase"})
        db.session.refresh(alice_item)
        assert alice_item.share_token != old
        assert alice_item.visibility == "shared"
