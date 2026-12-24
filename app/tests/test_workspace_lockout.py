"""The inactivity lockout (#67, D-55): a backstop for a departure nobody remembered.

Off unless an owner switches it on. When on, a member who comes back after the period
is locked out of that workspace on arrival, and stays locked until an owner
reactivates them. Owners are exempt. The period is measured from the previous sign-in,
or from the day they joined.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from conftest import login, make_user
from sqlalchemy import select

from doom.extensions import db
from doom.models import AuditLog, Item, User, Workspace, WorkspaceMember, utcnow
from doom.workspaces import SESSION_KEY, lock_inactive_memberships, workspace_id_for_user

PASSWORD = "a-long-enough-passphrase"


def membership(user, workspace_id):
    return db.session.execute(
        select(WorkspaceMember).where(
            WorkspaceMember.user_id == user.id, WorkspaceMember.workspace_id == workspace_id
        )
    ).scalar_one_or_none()


@pytest.fixture
def team(alice, bob):
    """Alice's workspace with bob as a member who joined 200 days ago and last signed in 120 days ago."""
    workspace_id = workspace_id_for_user(alice.id)
    member = WorkspaceMember(workspace_id=workspace_id, user_id=bob.id, role="member")
    db.session.add(member)
    db.session.flush()
    member.created_at = utcnow() - timedelta(days=200)
    bob.last_login_at = utcnow() - timedelta(days=120)
    db.session.commit()
    return workspace_id


def switch_on(workspace_id, days=90):
    workspace = db.session.get(Workspace, workspace_id)
    workspace.inactivity_lockout_enabled = True
    workspace.inactivity_lockout_days = days
    db.session.commit()


class TestTheLock:
    def test_it_is_off_by_default_so_nobody_is_locked(self, alice, bob, team):
        assert lock_inactive_memberships(bob, bob.last_login_at) == 0
        assert membership(bob, team).locked_at is None

    def test_a_member_who_was_away_past_the_period_is_locked_on_return(self, alice, bob, team):
        switch_on(team, days=90)

        assert lock_inactive_memberships(bob, bob.last_login_at) == 1
        db.session.commit()

        assert membership(bob, team).locked_at is not None
        assert db.session.query(AuditLog).filter_by(action="workspace_member_locked").count() == 1

    def test_a_member_who_signed_in_within_the_period_is_not_locked(self, alice, bob, team):
        switch_on(team, days=90)
        bob.last_login_at = utcnow() - timedelta(days=10)
        db.session.commit()

        assert lock_inactive_memberships(bob, bob.last_login_at) == 0

    def test_someone_who_never_signed_in_is_measured_from_the_day_they_joined(self, alice, bob, team):
        switch_on(team, days=90)

        assert lock_inactive_memberships(bob, None) == 1        # joined 200 days ago

        member = membership(bob, team)
        member.locked_at = None
        member.created_at = utcnow() - timedelta(days=5)
        db.session.commit()
        assert lock_inactive_memberships(bob, None) == 0

    def test_owners_are_never_locked(self, alice, team):
        switch_on(team, days=1)
        alice.last_login_at = utcnow() - timedelta(days=400)
        db.session.commit()

        assert lock_inactive_memberships(alice, alice.last_login_at) == 0
        assert membership(alice, team).locked_at is None

    def test_the_period_is_the_workspaces_own(self, alice, bob, team):
        switch_on(team, days=365)                                # 120 days away is fine for a year

        assert lock_inactive_memberships(bob, bob.last_login_at) == 0


class TestSigningInAfterTheLock:
    def test_signing_in_after_a_long_absence_locks_and_stays_locked(self, client, alice, bob, team):
        switch_on(team, days=90)

        login(client, "bob")                                      # the sign-in that catches them

        assert membership(bob, team).locked_at is not None
        # The lock is sticky: signing in again does not lift it.
        login(client, "bob")
        assert membership(bob, team).locked_at is not None

    def test_a_locked_member_cannot_act_in_the_workspace_and_falls_back_to_their_own(
        self, client, alice, bob, team
    ):
        item = Item(owner_id=alice.id, name="Shared drill", quantity=1)
        db.session.add(item)
        db.session.commit()
        switch_on(team, days=90)

        login(client, "bob")
        with client.session_transaction() as s:
            s[SESSION_KEY] = str(team)                            # asking for it changes nothing

        assert client.get(f"/items/{item.id}").status_code == 404
        assert workspace_id_for_user(bob.id) != team

    def test_a_member_who_signs_in_regularly_is_untouched(self, client, alice, bob, team):
        switch_on(team, days=90)
        bob.last_login_at = utcnow() - timedelta(days=3)
        db.session.commit()

        login(client, "bob")

        assert membership(bob, team).locked_at is None


class TestReactivationAndSettings:
    def _lock_bob(self, client, bob, team):
        switch_on(team, days=90)
        login(client, "bob")
        assert membership(bob, team).locked_at is not None

    def test_an_owner_can_reactivate_and_the_member_is_back_in(self, client, alice, bob, team):
        self._lock_bob(client, bob, team)

        login(client, "alice")
        response = client.post(f"/workspaces/members/{bob.id}/reactivate")

        assert response.status_code == 302
        assert membership(bob, team).locked_at is None
        assert db.session.query(AuditLog).filter_by(action="workspace_member_reactivated").count() == 1
        # And a later sign-in does not lock them again: the sign-in that caught them counts.
        login(client, "bob")
        assert membership(bob, team).locked_at is None

    def test_only_an_owner_can_reactivate(self, client, alice, bob, team):
        carol = make_user("carol")
        db.session.add(WorkspaceMember(workspace_id=team, user_id=carol.id, role="manager"))
        db.session.commit()
        self._lock_bob(client, bob, team)

        login(client, "carol")
        with client.session_transaction() as s:
            s[SESSION_KEY] = str(team)

        assert client.post(f"/workspaces/members/{bob.id}/reactivate").status_code == 403
        assert membership(bob, team).locked_at is not None

    def test_an_owner_can_turn_it_on_and_change_the_period(self, client, alice, team):
        login(client, "alice")

        client.post("/workspaces/settings", data={
            "inactivity_lockout_enabled": "y", "inactivity_lockout_days": "30",
        })

        workspace = db.session.get(Workspace, team)
        db.session.refresh(workspace)
        assert workspace.inactivity_lockout_enabled is True
        assert workspace.inactivity_lockout_days == 30
        assert db.session.query(AuditLog).filter_by(action="workspace_settings_changed").count() == 1

    def test_unticking_turns_it_off(self, client, alice, team):
        switch_on(team, days=60)
        login(client, "alice")

        client.post("/workspaces/settings", data={"inactivity_lockout_days": "60"})

        workspace = db.session.get(Workspace, team)
        db.session.refresh(workspace)
        assert workspace.inactivity_lockout_enabled is False

    @pytest.mark.parametrize("days", ["0", "-5", "abc", "99999"])
    def test_a_silly_period_is_refused(self, client, alice, team, days):
        login(client, "alice")

        response = client.post("/workspaces/settings", data={
            "inactivity_lockout_enabled": "y", "inactivity_lockout_days": days,
        })

        assert response.status_code == 400
        workspace = db.session.get(Workspace, team)
        db.session.refresh(workspace)
        assert workspace.inactivity_lockout_enabled is False

    def test_a_manager_cannot_change_the_settings(self, client, alice, bob, team):
        member = membership(bob, team)
        member.role = "manager"
        db.session.commit()
        login(client, "bob")
        with client.session_transaction() as s:
            s[SESSION_KEY] = str(team)

        response = client.post("/workspaces/settings", data={
            "inactivity_lockout_enabled": "y", "inactivity_lockout_days": "1",
        })

        assert response.status_code == 403
        workspace = db.session.get(Workspace, team)
        db.session.refresh(workspace)
        assert workspace.inactivity_lockout_enabled is False

    def test_the_page_shows_a_locked_member_and_the_setting_to_an_owner(self, client, alice, bob, team):
        self._lock_bob(client, bob, team)

        login(client, "alice")
        page = client.get("/workspaces/")

        assert b"locked out: inactive" in page.data
        assert b"Reactivate" in page.data
        assert b"Inactivity lockout" in page.data
