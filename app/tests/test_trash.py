"""Trash and undo for items (#75, D-58).

Deleting moves an item to the trash instead of erasing it. The properties: it is gone
from everything a person browses (lists, search, locations, labels, share links, photo
URLs) and still counts toward the storage quota; delete, restore and purge are each an
audit event and the chain still verifies; a purge removes the row and its files but only
for items past retention; another account can neither see nor restore nor purge.
"""

from __future__ import annotations

import pathlib
from datetime import timedelta

import pytest
from conftest import login, make_user, open_share
from flask import current_app
from sqlalchemy import select

from doom import trash
from doom.extensions import db
from doom.models import (
    Attachment, AuditLog, Item, Location, WorkspaceMember, new_share_token, utcnow,
)
from doom.security.audit import verify_chain
from doom.security.uploads import storage_used
from doom.workspaces import SESSION_KEY, workspace_id_for_user


def raw_item(item_id):
    """The row, trashed or not, as the trash page and purge see it.

    The requests under test run in their own sessions, so what this session cached is
    stale by now: expire it first, as the other tests here do with sync().
    """
    db.session.expire_all()
    return db.session.execute(
        select(Item).where(Item.id == item_id).execution_options(include_trashed=True)
    ).scalar_one_or_none()


def trash_via_the_site(client, item_id):
    return client.post(f"/items/{item_id}/delete")


def attachment_with_file(owner, item, name):
    """An attachment row with a real file behind it, so purge has something to unlink."""
    path = pathlib.Path(current_app.config["UPLOAD_DIR"]) / name
    path.write_bytes(b"x" * 100)
    row = Attachment(
        owner_id=owner.id, item_id=item.id, kind="document", stored_name=name,
        original_name="manual.pdf", content_type="application/pdf", byte_size=100,
        sha256=(name.replace(".", "") * 8)[:64].ljust(64, "0"),
    )
    db.session.add(row)
    db.session.commit()
    return row, path


class TestMovingAnItemToTheTrash:
    def test_delete_flags_the_row_and_does_not_erase_it(self, client, alice, alice_item):
        login(client, "alice")

        response = trash_via_the_site(client, alice_item.id)

        assert response.status_code == 302
        row = raw_item(alice_item.id)
        assert row is not None and row.deleted_at is not None
        assert db.session.query(AuditLog).filter_by(action="item_trashed").count() == 1
        assert db.session.query(AuditLog).filter_by(action="item_deleted").count() == 0

    def test_the_confirmation_says_it_can_be_undone(self, client, alice, alice_item):
        login(client, "alice")

        page = client.get(f"/items/{alice_item.id}/delete").data.decode()

        assert "trash" in page.lower() and "cannot be undone" not in page.lower()
        assert "30 days" in page

    def test_the_audit_chain_still_verifies(self, client, alice, alice_item):
        login(client, "alice")
        trash_via_the_site(client, alice_item.id)
        client.post(f"/items/{alice_item.id}/restore")

        assert verify_chain()["ok"] is True


class TestTheChecksBelowCanFail:
    """The pages that must not show a trashed item do show it when it is not trashed.

    Without this, "the link is absent" would also pass on a page that never listed items.
    """

    def test_an_ordinary_item_is_on_each_of_those_pages(self, client, alice, alice_item, alice_bin):
        login(client, "alice")
        link = f"/items/{alice_item.id}".encode()

        assert link in client.get("/items/").data
        assert link in client.get("/search?q=Cordless").data
        assert link in client.get(f"/locations/{alice_bin.id}").data


class TestATrashedItemIsInvisible:
    @pytest.fixture
    def gone(self, client, alice, alice_item, alice_bin):
        login(client, "alice")
        alice_item.visibility = "shared"
        alice_item.share_token = new_share_token()
        db.session.commit()
        token = alice_item.share_token
        trash_via_the_site(client, alice_item.id)
        return token

    def test_the_detail_page_is_a_404(self, client, alice_item, gone):
        assert client.get(f"/items/{alice_item.id}").status_code == 404
        assert client.get(f"/items/{alice_item.id}/edit").status_code == 404

    def test_the_item_list_and_search_skip_it(self, client, alice_item, gone):
        link = f"/items/{alice_item.id}".encode()
        assert link not in client.get("/items/").data
        assert link not in client.get("/search?q=Cordless").data

    def test_the_location_does_not_list_or_count_it(self, client, alice_bin, alice_item, gone):
        page = client.get(f"/locations/{alice_bin.id}").data
        assert f"/items/{alice_item.id}".encode() not in page

    def test_a_share_link_stops_working(self, client, alice_item, gone):
        public = client.application.test_client()
        assert open_share(public, gone).status_code == 404

    def test_its_label_and_checkout_are_not_reachable(self, client, alice_item, gone):
        assert client.get(f"/labels/item/{alice_item.id}").status_code == 404
        assert client.post(f"/items/{alice_item.id}/checkout", data={"holder": "x"}).status_code == 404
        assert client.post(f"/items/{alice_item.id}/adjust", data={"delta": "1"}).status_code == 404

    def test_its_photos_are_not_served_but_stay_on_disk(self, client, alice, alice_item, gone):
        # Made after the fixture trashed it, as a row that belonged to the item all along.
        attachment, path = attachment_with_file(alice, alice_item, "trashedphoto.pdf")

        assert client.get(f"/files/{attachment.id}").status_code == 404
        assert client.get(f"/files/{attachment.id}/thumb").status_code == 404
        assert path.exists()

    def test_it_is_not_in_the_account_counts(self, client, alice, alice_item, gone):
        from sqlalchemy import func

        page = client.get("/account/")
        assert page.status_code == 200
        counted = db.session.scalar(select(func.count()).select_from(Item).where(
            Item.workspace_id == workspace_id_for_user(alice.id)))
        assert counted == 0                      # the ordinary query no longer sees it

    def test_moving_it_is_refused_as_not_found(self, client, alice, alice_item, gone):
        from doom import movements

        with pytest.raises(movements.MovementRefused):
            movements.relocate(alice.id, alice_item.id, None, note="x")


class TestQuota:
    def test_a_trashed_items_files_still_count(self, client, alice, alice_item):
        attachment_with_file(alice, alice_item, "countme.pdf")
        before = storage_used(alice.id)
        assert before >= 100

        login(client, "alice")
        trash_via_the_site(client, alice_item.id)

        assert storage_used(alice.id) == before

    def test_purging_releases_it(self, client, alice, alice_item):
        attachment_with_file(alice, alice_item, "freeme.pdf")
        login(client, "alice")
        trash_via_the_site(client, alice_item.id)
        row = raw_item(alice_item.id)
        row.deleted_at = utcnow() - timedelta(days=31)
        db.session.commit()

        trash.purge_eligible(workspace_id_for_user(alice.id))

        assert storage_used(alice.id) == 0


class TestRestoring:
    def test_undo_brings_it_back_and_is_an_audit_event(self, client, alice, alice_item):
        login(client, "alice")
        trash_via_the_site(client, alice_item.id)

        response = client.post(f"/items/{alice_item.id}/restore")

        assert response.status_code == 302
        assert client.get(f"/items/{alice_item.id}").status_code == 200
        assert raw_item(alice_item.id).deleted_at is None
        assert db.session.query(AuditLog).filter_by(action="item_restored").count() == 1

    def test_the_trash_page_lists_it_with_a_restore_button(self, client, alice, alice_item):
        login(client, "alice")
        trash_via_the_site(client, alice_item.id)

        page = client.get("/items/trash").data.decode()

        assert "Cordless drill" in page and "Restore" in page

    def test_restoring_something_not_in_the_trash_is_harmless(self, client, alice, alice_item):
        login(client, "alice")

        assert client.post(f"/items/{alice_item.id}/restore").status_code == 302
        assert db.session.query(AuditLog).filter_by(action="item_restored").count() == 0


class TestPurging:
    def _trash(self, client, item, days_ago):
        login(client, "alice")
        trash_via_the_site(client, item.id)
        row = raw_item(item.id)
        row.deleted_at = utcnow() - timedelta(days=days_ago)
        db.session.commit()

    def test_an_item_past_retention_is_purged_with_its_files(self, client, alice, alice_item):
        attachment, path = attachment_with_file(alice, alice_item, "purgeme.pdf")
        item_id = alice_item.id
        self._trash(client, alice_item, days_ago=31)

        count = trash.purge_eligible(workspace_id_for_user(alice.id))

        assert count == 1
        assert raw_item(item_id) is None
        assert not path.exists()
        assert db.session.query(AuditLog).filter_by(action="item_purged").count() == 1
        assert verify_chain()["ok"] is True

    def test_an_item_inside_retention_survives_a_purge(self, client, alice, alice_item):
        attachment, path = attachment_with_file(alice, alice_item, "keepme.pdf")
        self._trash(client, alice_item, days_ago=29)

        count = trash.purge_eligible(workspace_id_for_user(alice.id))

        assert count == 0
        assert raw_item(alice_item.id) is not None and path.exists()

    def test_the_boundary_is_exactly_the_retention_period(self, client, alice, alice_item):
        self._trash(client, alice_item, days_ago=0)
        row = raw_item(alice_item.id)
        row.deleted_at = utcnow() - timedelta(days=30) + timedelta(minutes=1)
        db.session.commit()
        assert trash.purge_eligible(workspace_id_for_user(alice.id)) == 0

        row.deleted_at = utcnow() - timedelta(days=30, minutes=1)
        db.session.commit()
        assert trash.purge_eligible(workspace_id_for_user(alice.id)) == 1

    def test_the_retention_is_a_setting(self, client, alice, alice_item, monkeypatch):
        monkeypatch.setitem(client.application.config, "TRASH_RETENTION_DAYS", 2)
        self._trash(client, alice_item, days_ago=3)

        assert trash.purge_eligible(workspace_id_for_user(alice.id)) == 1

    def test_empty_trash_purges_only_what_is_eligible(self, client, alice, alice_item, alice_bin):
        old = alice_item
        recent = Item(owner_id=alice.id, location_id=alice_bin.id, name="Recent saw", quantity=1)
        db.session.add(recent)
        db.session.commit()
        old_id, recent_id = old.id, recent.id
        self._trash(client, old, days_ago=40)
        trash_via_the_site(client, recent_id)

        client.post("/items/trash/empty", data={"current_password": "a-long-enough-passphrase"})

        assert raw_item(old_id) is None
        assert raw_item(recent_id) is not None

    def test_the_command_purges_every_workspace(self, client, alice, bob, alice_item):
        bobs = Item(owner_id=bob.id, name="Bob's old thing", quantity=1)
        db.session.add(bobs)
        db.session.commit()
        alice_id, bob_id = alice_item.id, bobs.id
        for item, who in ((alice_item, "alice"), (bobs, "bob")):
            login(client, who)
            trash_via_the_site(client, item.id)
            raw_item(item.id).deleted_at = utcnow() - timedelta(days=45)
            db.session.commit()

        result = client.application.test_cli_runner().invoke(args=["purge-trash"])

        assert result.exit_code == 0, result.output
        assert "Purged 2" in result.output
        assert raw_item(alice_id) is None and raw_item(bob_id) is None


class TestOtherAccounts:
    def test_another_account_cannot_see_restore_or_purge_a_trashed_item(
        self, client, alice, bob, alice_item
    ):
        login(client, "alice")
        trash_via_the_site(client, alice_item.id)
        raw_item(alice_item.id).deleted_at = utcnow() - timedelta(days=45)
        db.session.commit()

        login(client, "bob")
        assert "Cordless drill" not in client.get("/items/trash").data.decode()
        assert client.post(f"/items/{alice_item.id}/restore").status_code == 404
        client.post("/items/trash/empty", data={"current_password": "a-long-enough-passphrase"})
        assert raw_item(alice_item.id) is not None            # bob's purge touched nothing of alice's
        assert raw_item(alice_item.id).deleted_at is not None


class TestRoles:
    @pytest.fixture
    def team(self, alice, bob, alice_item):
        home = workspace_id_for_user(alice.id)
        db.session.add(WorkspaceMember(workspace_id=home, user_id=bob.id, role="member"))
        db.session.commit()
        return home

    def _as_bob(self, client, team):
        """Bob, acting in alice's workspace, where the fixture made him a member."""
        login(client, "bob")
        with client.session_transaction() as s:
            s[SESSION_KEY] = str(team)

    def test_a_member_can_restore_but_not_empty_the_trash(self, client, alice, bob, alice_item, team):
        login(client, "alice")
        trash_via_the_site(client, alice_item.id)
        raw_item(alice_item.id).deleted_at = utcnow() - timedelta(days=45)
        db.session.commit()

        self._as_bob(client, team)
        assert client.post("/items/trash/empty", data={"current_password": "a-long-enough-passphrase"}).status_code == 403
        assert raw_item(alice_item.id) is not None
        assert client.post(f"/items/{alice_item.id}/restore").status_code == 302
        assert raw_item(alice_item.id).deleted_at is None

    def test_a_member_cannot_trash_an_item(self, client, alice, bob, alice_item, team):
        self._as_bob(client, team)

        assert client.post(f"/items/{alice_item.id}/delete").status_code == 403
        assert raw_item(alice_item.id).deleted_at is None


class TestLocations:
    def test_deleting_a_location_leaves_a_trashed_item_alive_and_unfiled(
        self, client, alice, alice_bin, alice_item
    ):
        login(client, "alice")
        trash_via_the_site(client, alice_item.id)

        client.post(f"/locations/{alice_bin.id}/delete")

        row = raw_item(alice_item.id)
        assert row is not None and row.location_id is None   # not cascaded away with the location
        client.post(f"/items/{alice_item.id}/restore")
        assert client.get(f"/items/{alice_item.id}").status_code == 200
