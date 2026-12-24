"""Invitations, joining, switching, role changes, offboarding and leaving (#67, D-55).

The properties that matter: a code is single-use, expiring and never stored; joining
grants exactly the invited role; removing a member ends their sessions at once and
leaves the inventory; the last owner cannot be removed, demoted or leave; and nothing
here reaches a workspace the person is not in.
"""

from __future__ import annotations

import hashlib
import re
from datetime import timedelta

import pytest
from conftest import login, make_user
from sqlalchemy import select

from doom.extensions import db
from doom.models import (
    AuditLog, Item, Location, User, UserSession, Workspace, WorkspaceInvite,
    WorkspaceMember, utcnow,
)
from doom.workspaces import SESSION_KEY, workspace_id_for_user

PASSWORD = "a-long-enough-passphrase"


def membership(user, workspace_id):
    return db.session.execute(
        select(WorkspaceMember).where(
            WorkspaceMember.user_id == user.id, WorkspaceMember.workspace_id == workspace_id
        )
    ).scalar_one_or_none()


def create_invite(client, role="member"):
    """Sign in as alice (already done) and make an invitation; return the code shown."""
    response = client.post(
        "/workspaces/invites", data={"role": role, "current_password": PASSWORD}
    )
    assert response.status_code == 200, response.data[:300]
    match = re.search(rb'id="invite-code">([^<]+)<', response.data)
    assert match, "the code was not shown"
    return match.group(1).decode()


def join(client, code):
    return client.post("/workspaces/join", data={"code": code}, follow_redirects=False)


@pytest.fixture
def home(alice):
    """Alice's workspace id, with alice signed in as its owner by the test."""
    return workspace_id_for_user(alice.id)


class TestInvitations:
    def test_an_owner_gets_a_code_once_and_only_its_hash_is_stored(self, client, alice, home):
        login(client, "alice")

        code = create_invite(client, "member")

        invite = db.session.execute(select(WorkspaceInvite)).scalar_one()
        assert invite.code_hash == hashlib.sha256(code.encode()).hexdigest()
        assert code not in invite.code_hash and invite.workspace_id == home
        assert invite.role == "member" and invite.is_usable
        # Not shown again: the page that lists waiting invitations has no code in it.
        listing = client.get("/workspaces/").data.decode()
        assert code not in listing

    def test_the_password_is_asked_again(self, client, alice):
        login(client, "alice")

        response = client.post(
            "/workspaces/invites", data={"role": "member", "current_password": "wrong-password-here"}
        )

        assert response.status_code == 400
        assert db.session.query(WorkspaceInvite).count() == 0
        assert db.session.query(AuditLog).filter_by(action="workspace_invite_denied").count() == 1

    def test_an_invitation_cannot_grant_owner(self, client, alice):
        login(client, "alice")

        response = client.post(
            "/workspaces/invites", data={"role": "owner", "current_password": PASSWORD}
        )

        assert response.status_code == 400
        assert db.session.query(WorkspaceInvite).count() == 0

    def test_a_member_cannot_invite(self, client, alice, bob, home):
        db.session.add(WorkspaceMember(workspace_id=home, user_id=bob.id, role="member"))
        db.session.commit()
        login(client, "bob")
        with client.session_transaction() as s:
            s[SESSION_KEY] = str(home)

        response = client.post(
            "/workspaces/invites", data={"role": "member", "current_password": PASSWORD}
        )

        assert response.status_code == 403
        assert db.session.query(WorkspaceInvite).count() == 0


class TestJoining:
    def test_a_code_adds_the_person_in_the_invited_role_and_is_then_spent(
        self, client, alice, bob, home
    ):
        login(client, "alice")
        code = create_invite(client, "read_only")

        login(client, "bob")
        response = join(client, code)

        assert response.status_code == 302
        assert membership(bob, home).role == "read_only"
        invite = db.session.execute(select(WorkspaceInvite)).scalar_one()
        assert invite.used_at is not None and invite.used_by_id == bob.id
        # Acting in it now, and as read-only: they can look, not change.
        item = Item(owner_id=alice.id, name="Drill", quantity=1)
        db.session.add(item)
        db.session.commit()
        assert client.get(f"/items/{item.id}").status_code == 200
        assert client.get(f"/items/{item.id}/edit").status_code == 403

    def test_a_code_works_once(self, client, alice, bob, home):
        login(client, "alice")
        code = create_invite(client, "member")
        carol = make_user("carol")

        login(client, "bob")
        join(client, code)
        login(client, "carol")
        response = join(client, code)

        assert response.status_code == 302
        assert membership(carol, home) is None
        assert db.session.query(AuditLog).filter_by(action="workspace_join_refused").count() == 1

    def test_an_expired_code_is_refused(self, client, alice, bob, home):
        login(client, "alice")
        code = create_invite(client, "member")
        invite = db.session.execute(select(WorkspaceInvite)).scalar_one()
        invite.expires_at = utcnow() - timedelta(minutes=1)
        db.session.commit()

        login(client, "bob")
        join(client, code)

        assert membership(bob, home) is None

    def test_a_revoked_code_is_refused(self, client, alice, bob, home):
        login(client, "alice")
        code = create_invite(client, "member")
        invite = db.session.execute(select(WorkspaceInvite)).scalar_one()
        assert client.post(f"/workspaces/invites/{invite.id}/revoke").status_code == 302

        login(client, "bob")
        join(client, code)

        assert membership(bob, home) is None

    def test_a_wrong_code_gives_the_same_answer_as_a_spent_one(self, client, alice, bob, home):
        login(client, "alice")
        spent = create_invite(client, "member")
        login(client, "bob")
        join(client, spent)

        carol = make_user("carol")
        login(client, "carol")
        wrong = join(client, "not-a-real-code")
        used = join(client, spent)

        assert wrong.status_code == used.status_code == 302
        assert wrong.headers["Location"] == used.headers["Location"]

    def test_joining_twice_does_not_use_up_a_second_code_or_double_up(self, client, alice, bob, home):
        login(client, "alice")
        first = create_invite(client, "member")
        second = create_invite(client, "manager")
        login(client, "bob")
        join(client, first)

        join(client, second)

        assert db.session.query(WorkspaceMember).filter_by(workspace_id=home, user_id=bob.id).count() == 1
        assert membership(bob, home).role == "member"
        unused = [i for i in db.session.query(WorkspaceInvite) if i.used_at is None]
        assert len(unused) == 1


class TestSwitching:
    def test_a_member_can_switch_between_their_workspaces(self, client, alice, bob, home):
        db.session.add(WorkspaceMember(workspace_id=home, user_id=bob.id, role="member"))
        db.session.commit()
        bobs_own = workspace_id_for_user(bob.id)
        item = Item(owner_id=alice.id, name="Shared drill", quantity=1)
        db.session.add(item)
        db.session.commit()
        login(client, "bob")

        assert client.get(f"/items/{item.id}").status_code == 404   # acting in his own
        client.post("/workspaces/switch", data={"workspace_id": str(home)})
        assert client.get(f"/items/{item.id}").status_code == 200
        client.post("/workspaces/switch", data={"workspace_id": str(bobs_own)})
        assert client.get(f"/items/{item.id}").status_code == 404

    def test_a_workspace_the_person_is_not_in_cannot_be_switched_to(self, client, alice, bob, home):
        login(client, "bob")

        response = client.post("/workspaces/switch", data={"workspace_id": str(home)})

        assert response.status_code == 404


class TestRolesAndOffboarding:
    @pytest.fixture
    def team(self, client, alice, bob, home):
        db.session.add(WorkspaceMember(workspace_id=home, user_id=bob.id, role="member"))
        db.session.commit()
        return home

    def test_an_owner_can_change_a_role(self, client, alice, bob, team):
        login(client, "alice")

        client.post(f"/workspaces/members/{bob.id}/role", data={"role": "manager"})

        assert membership(bob, team).role == "manager"
        assert db.session.query(AuditLog).filter_by(action="workspace_role_changed").count() == 1

    def test_making_an_owner_needs_the_password(self, client, alice, bob, team):
        login(client, "alice")

        client.post(f"/workspaces/members/{bob.id}/role", data={"role": "owner", "current_password": "nope-nope-nope-nope"})
        assert membership(bob, team).role == "member"

        client.post(f"/workspaces/members/{bob.id}/role", data={"role": "owner", "current_password": PASSWORD})
        assert membership(bob, team).role == "owner"

    def test_the_last_owner_cannot_be_demoted(self, client, alice, team):
        login(client, "alice")

        client.post(f"/workspaces/members/{alice.id}/role", data={"role": "member"})

        assert membership(alice, team).role == "owner"

    def test_removing_a_member_ends_their_sessions_and_keeps_what_they_made(
        self, client, alice, bob, team
    ):
        made = Item(owner_id=bob.id, workspace_id=team, name="Bob's contribution", quantity=1)
        db.session.add(made)
        db.session.commit()
        bobs_client = client.application.test_client()
        login(bobs_client, "bob")
        live = db.session.query(UserSession).filter_by(user_id=bob.id).count()
        assert live == 1

        login(client, "alice")
        client.post(f"/workspaces/members/{bob.id}/remove")

        assert membership(bob, team) is None
        assert all(s.revoked_at is not None for s in db.session.query(UserSession).filter_by(user_id=bob.id))
        # The signed-in browser is out immediately, not when its cookie expires.
        assert bobs_client.get("/items/", follow_redirects=False).status_code == 302
        # The inventory stays with the workspace.
        db.session.expire_all()
        assert db.session.get(Item, made.id) is not None
        assert db.session.query(AuditLog).filter_by(action="workspace_member_removed").count() == 1

    def test_an_owner_cannot_remove_themselves_or_the_last_owner(self, client, alice, team):
        login(client, "alice")

        client.post(f"/workspaces/members/{alice.id}/remove")

        assert membership(alice, team) is not None

    def test_a_member_cannot_change_roles_or_remove_anyone(self, client, alice, bob, team):
        carol = make_user("carol")
        db.session.add(WorkspaceMember(workspace_id=team, user_id=carol.id, role="member"))
        db.session.commit()
        login(client, "bob")
        with client.session_transaction() as s:
            s[SESSION_KEY] = str(team)

        assert client.post(f"/workspaces/members/{carol.id}/role", data={"role": "owner"}).status_code == 403
        assert client.post(f"/workspaces/members/{carol.id}/remove").status_code == 403
        assert membership(carol, team).role == "member"

    def test_a_member_id_from_another_workspace_is_a_404(self, client, alice, bob, team):
        stranger = make_user("stranger")          # in nothing of alice's
        login(client, "alice")

        assert client.post(f"/workspaces/members/{stranger.id}/remove").status_code == 404
        assert client.post(f"/workspaces/members/{stranger.id}/role", data={"role": "member"}).status_code == 404

    def test_another_workspaces_invitation_cannot_be_revoked(self, client, alice, bob, team):
        login(client, "bob")
        theirs = WorkspaceInvite(
            workspace_id=workspace_id_for_user(bob.id), role="member", code_hash="f" * 64,
            expires_at=utcnow() + timedelta(days=1),
        )
        db.session.add(theirs)
        db.session.commit()

        login(client, "alice")
        response = client.post(f"/workspaces/invites/{theirs.id}/revoke")

        assert response.status_code == 404
        assert db.session.get(WorkspaceInvite, theirs.id) is not None


class TestLeaving:
    def test_a_member_can_leave_and_falls_back_to_their_own_workspace(self, client, alice, bob, home):
        db.session.add(WorkspaceMember(workspace_id=home, user_id=bob.id, role="member"))
        db.session.commit()
        login(client, "bob")
        with client.session_transaction() as s:
            s[SESSION_KEY] = str(home)

        response = client.post("/workspaces/leave")

        assert response.status_code == 302
        assert membership(bob, home) is None
        assert client.get("/items/").status_code == 200   # their own workspace still works

    def test_the_only_owner_cannot_leave(self, client, alice, home):
        login(client, "alice")

        client.post("/workspaces/leave")

        assert membership(alice, home).role == "owner"


class TestThePage:
    def test_the_page_renders_for_an_owner_and_for_a_read_only_member(self, client, alice, bob, home):
        db.session.add(WorkspaceMember(workspace_id=home, user_id=bob.id, role="read_only"))
        db.session.commit()
        login(client, "alice")
        owner_page = client.get("/workspaces/")
        login(client, "bob")
        with client.session_transaction() as s:
            s[SESSION_KEY] = str(home)
        member_page = client.get("/workspaces/")

        assert owner_page.status_code == member_page.status_code == 200
        assert b"Invite someone" in owner_page.data
        assert b"Invite someone" not in member_page.data
        assert b"Remove and sign out" in owner_page.data
        assert b"Remove and sign out" not in member_page.data
