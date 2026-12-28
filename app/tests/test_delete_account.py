"""Deleting an account erases the identity and keeps the history (#304, D-73)."""

from __future__ import annotations

import os

import pytest
from conftest import login, make_user
from doom.audit_labels import AuditAction
from doom.extensions import db
from doom.models import (
    Attachment, AuditLog, Item, Location, RecoveryCode, User, UserSession, Workspace,
    WorkspaceInvite, WorkspaceMember, utcnow,
)
from doom.security.account_deletion import AccountBlocked, delete_account, plan_for
from doom.workspaces import workspace_id_for_user

PASSWORD = "a-long-enough-passphrase"


def _join(workspace_id, user, role="member"):
    db.session.add(WorkspaceMember(workspace_id=workspace_id, user_id=user.id, role=role))
    db.session.commit()


def _personal(user):
    return db.session.get(Workspace, workspace_id_for_user(user.id))


class TestPlan:
    def test_a_lone_account_erases_its_own_workspace(self, alice, alice_bin, alice_item):
        plan = plan_for(alice)
        assert [(g.items, g.locations) for g in plan.erased] == [(1, 1)]
        assert not plan.blocked and not plan.left

    def test_the_only_owner_of_a_workspace_with_others_is_blocked(self, alice, bob):
        _join(workspace_id_for_user(alice.id), bob)
        assert [w.id for w in plan_for(alice).blocked] == [workspace_id_for_user(alice.id)]

    def test_one_of_two_owners_is_not_blocked(self, alice, bob):
        _join(workspace_id_for_user(alice.id), bob, role="owner")
        plan = plan_for(alice)
        assert not plan.blocked and len(plan.left) == 1

    def test_a_plain_member_of_another_workspace_just_leaves_it(self, alice, bob):
        _join(workspace_id_for_user(bob.id), alice)
        plan = plan_for(alice)
        assert [w.id for w in plan.left] == [workspace_id_for_user(bob.id)]
        assert len(plan.erased) == 1                # her own personal one


class TestDeleting:
    def test_the_identity_is_gone_and_the_row_is_a_tombstone(self, alice):
        alice.email = "alice@example.com"
        alice.display_name = "Alice A."
        alice.timezone = "Europe/London"
        db.session.add(UserSession(user_id=alice.id, ip="10.0.0.1", user_agent="x"))
        db.session.add(RecoveryCode(user_id=alice.id, code_hash="h"))
        db.session.commit()
        before = alice.password_hash

        delete_account(alice, how="by the operator")

        row = db.session.get(User, alice.id)
        assert row is not None                         # history still points at it
        assert row.username.startswith("deleted-") and len(row.username) <= 32
        assert row.email is None and row.display_name is None and row.timezone is None
        assert row.password_hash != before and not row.is_active
        assert not db.session.scalars(db.select(UserSession).where(UserSession.user_id == alice.id)).all()
        assert not db.session.scalars(db.select(RecoveryCode)).all()

    def test_the_old_username_can_be_registered_again(self, alice):
        delete_account(alice, how="by the operator")
        assert make_user("alice").username == "alice"

    def test_a_deleted_account_cannot_sign_in(self, client, alice):
        delete_account(alice, how="by the operator")
        response = client.post("/login", data={"username": "alice", "password": PASSWORD})
        assert response.status_code == 200 and "Sign out" not in response.get_data(as_text=True)

    def test_the_audit_trail_keeps_the_name_and_says_what_happened(self, alice, alice_item):
        from doom.security.audit import record_audit
        record_audit(action=AuditAction.ITEM_CREATED, object_type="item", object_id=str(alice_item.id),
                     actor_id=alice.id, commit=True)

        delete_account(alice, how="by the person")

        rows = db.session.scalars(db.select(AuditLog).where(AuditLog.actor_user_id == alice.id)).all()
        assert {r.actor_username for r in rows} == {"alice"}
        done = [r for r in rows if r.action == "account_deleted"]
        assert len(done) == 1 and "by the person" in done[0].detail
        assert any(r.action == "workspace_deleted_with_account" for r in rows)
        from doom.security.audit import verify_chain
        assert verify_chain()["ok"] is True

    def test_a_sole_workspace_goes_with_its_data_and_files(self, app, alice, alice_bin, alice_item, tmp_path):
        app.config["UPLOAD_DIR"] = str(tmp_path)
        (tmp_path / "blob.bin").write_bytes(b"x")
        db.session.add(Attachment(
            owner_id=alice.id, workspace_id=workspace_id_for_user(alice.id), item_id=alice_item.id,
            original_name="a.jpg", stored_name="blob.bin", content_type="image/jpeg",
            byte_size=1, sha256="0" * 64, kind="photo",
        ))
        db.session.commit()
        workspace_id = workspace_id_for_user(alice.id)

        delete_account(alice, how="by the operator")

        assert db.session.get(Workspace, workspace_id) is None
        assert not db.session.scalars(db.select(Item)).all() and not db.session.scalars(db.select(Attachment)).all()
        assert not (tmp_path / "blob.bin").exists()

    def test_what_a_member_added_to_a_shared_workspace_stays(self, alice, bob):
        shared = workspace_id_for_user(alice.id)
        _join(shared, bob)
        theirs = Item(owner_id=bob.id, workspace_id=shared, name="Bob's saw", quantity=1)
        db.session.add(theirs)
        db.session.commit()

        delete_account(bob, how="by the person")

        kept = db.session.get(Item, theirs.id)
        assert kept is not None and kept.owner_id == bob.id
        assert db.session.get(User, bob.id).username.startswith("deleted-")
        assert not db.session.scalars(db.select(WorkspaceMember).where(WorkspaceMember.user_id == bob.id)).all()
        assert db.session.get(Workspace, shared) is not None

    def test_an_unused_invite_they_issued_stops_working(self, alice, bob):
        shared = workspace_id_for_user(alice.id)
        _join(shared, bob, role="owner")
        db.session.add(WorkspaceInvite(
            workspace_id=shared, role="member", code_hash="a" * 64, created_by_id=bob.id,
            expires_at=utcnow().replace(year=2099),
        ))
        db.session.commit()
        delete_account(bob, how="by the person")
        assert not db.session.scalars(db.select(WorkspaceInvite)).all()

    def test_a_blocked_account_is_untouched(self, alice, bob):
        _join(workspace_id_for_user(alice.id), bob)
        with pytest.raises(AccountBlocked):
            delete_account(alice, how="by the operator")
        db.session.rollback()
        assert db.session.get(User, alice.id).username == "alice"
        assert not db.session.scalars(db.select(AuditLog).where(AuditLog.action == "account_deleted")).all()


class TestThePage:
    def test_it_says_what_goes_and_what_stays(self, client, alice, alice_bin, alice_item):
        login(client, "alice")
        text = client.get("/account/delete").get_data(as_text=True)
        assert "Delete your account?" in text and "1 item" in text and "1 location" in text
        assert "What stays" in text and 'name="current_password"' in text

    def test_the_account_page_links_to_it(self, client, alice):
        login(client, "alice")
        assert 'href="/account/delete"' in client.get("/account/").get_data(as_text=True)

    def test_it_deletes_with_the_password_and_signs_out(self, client, alice):
        login(client, "alice")
        response = client.post("/account/delete", data={"current_password": PASSWORD})
        assert response.status_code == 302 and response.headers["Location"].endswith("/login")
        assert db.session.get(User, alice.id).username.startswith("deleted-")
        assert client.get("/account/", follow_redirects=False).status_code == 302

    def test_a_wrong_password_changes_nothing_and_is_audited(self, client, alice):
        login(client, "alice")
        response = client.post("/account/delete", data={"current_password": "nope"}, follow_redirects=True)
        assert "not your password" in response.get_data(as_text=True)
        assert db.session.get(User, alice.id).username == "alice"
        assert db.session.scalars(db.select(AuditLog).where(AuditLog.action == "account_delete_denied")).all()

    def test_no_password_changes_nothing(self, client, alice):
        login(client, "alice")
        client.post("/account/delete", data={})
        assert db.session.get(User, alice.id).username == "alice"

    def test_the_only_owner_of_a_shared_workspace_is_told_why_and_nothing_happens(self, client, alice, bob):
        _join(workspace_id_for_user(alice.id), bob)
        login(client, "alice")
        page = client.get("/account/delete").get_data(as_text=True)
        assert "cannot be deleted yet" in page and "Delete my account" not in page
        client.post("/account/delete", data={"current_password": PASSWORD})
        assert db.session.get(User, alice.id).username == "alice"

    def test_signed_out_is_sent_to_sign_in(self, client, alice):
        assert client.post("/account/delete", data={"current_password": PASSWORD}).status_code in (302, 401)
        assert db.session.get(User, alice.id).username == "alice"


class TestTheCommand:
    def test_it_deletes_with_yes(self, app, alice):
        result = app.test_cli_runner().invoke(args=["delete-account", "alice", "--yes"])
        assert result.exit_code == 0 and "Deleted alice" in result.output
        assert db.session.get(User, alice.id).username.startswith("deleted-")

    def test_it_refuses_and_changes_nothing_while_blocked(self, app, alice, bob):
        _join(workspace_id_for_user(alice.id), bob)
        result = app.test_cli_runner().invoke(args=["delete-account", "alice", "--yes"])
        assert result.exit_code == 1 and "only owner" in result.output
        assert db.session.get(User, alice.id).username == "alice"

    def test_it_asks_first(self, app, alice):
        result = app.test_cli_runner().invoke(args=["delete-account", "alice"], input="n\n")
        assert result.exit_code != 0
        assert db.session.get(User, alice.id).username == "alice"
