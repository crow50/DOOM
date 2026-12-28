"""The Members panel is one card per person, not a table, so a phone can show it (EJ, 28 Dec)."""

from __future__ import annotations

import pathlib
import re

import doom
from conftest import login, make_user
from doom.extensions import db
from doom.models import WorkspaceMember
from doom.workspaces import workspace_id_for_user

CSS = (pathlib.Path(doom.__file__).parent / "static" / "css" / "doom.css").read_text()


def _team(alice):
    bob = make_user("bob")
    db.session.add(WorkspaceMember(workspace_id=workspace_id_for_user(alice.id), user_id=bob.id, role="member"))
    db.session.commit()
    return bob


def _members(html: str) -> str:
    return re.search(r'<ul class="member-list">(.*?)</ul>\s*(?:<p|<form)', html, re.S).group(1)


class TestTheCards:
    def test_it_is_a_list_of_cards_and_not_a_table(self, client, alice):
        bob = _team(alice)
        login(client, "alice")
        html = client.get("/workspaces/").get_data(as_text=True)
        cards = _members(html)
        assert cards.count('<li class="member">') == 2 and "<table" not in html.split("Members")[1].split("Invite someone")[0]
        assert "alice" in cards and "bob" in cards and bob.username in cards

    def test_each_person_shows_their_role_and_a_manager_gets_the_controls(self, client, alice):
        _team(alice)
        login(client, "alice")
        cards = _members(client.get("/workspaces/").get_data(as_text=True))
        assert cards.count('class="member-role"') == 2 and cards.count('placeholder="Your password"') == 2
        assert '<span class="badge">Owner</span>' in cards and '<span class="badge">Member</span>' in cards

    def test_remove_is_one_post_form_per_other_person_and_never_for_yourself(self, client, alice):
        bob = _team(alice)
        login(client, "alice")
        cards = _members(client.get("/workspaces/").get_data(as_text=True))
        # The button sits in the role form's row and belongs to its own form by id (forms cannot nest).
        assert f'form="remove-{bob.id}">Remove and sign out</button>' in cards
        assert re.search(rf'<form id="remove-{bob.id}"[^>]*action="/workspaces/members/{bob.id}/remove"', cards)
        assert f"remove-{alice.id}" not in cards

    def test_the_remove_button_really_removes(self, client, alice):
        bob = _team(alice)
        login(client, "alice")
        response = client.post(f"/workspaces/members/{bob.id}/remove")
        assert response.status_code == 302
        theirs = db.session.scalars(db.select(WorkspaceMember).where(
            WorkspaceMember.user_id == bob.id, WorkspaceMember.workspace_id == workspace_id_for_user(alice.id))).all()
        assert theirs == []                 # out of her workspace (his own personal one is his)

    def test_a_member_who_cannot_manage_sees_the_roles_and_no_controls(self, client, alice):
        bob = _team(alice)
        login(client, "bob")
        client.post("/workspaces/switch", data={"workspace_id": str(workspace_id_for_user(alice.id))})
        cards = _members(client.get("/workspaces/").get_data(as_text=True))
        assert "member-role" not in cards and "Remove and sign out" not in cards
        assert '<span class="badge">Owner</span>' in cards

    def test_an_inactive_person_can_be_reactivated_from_their_card(self, client, alice):
        from doom.models import utcnow
        bob = _team(alice)
        row = db.session.scalars(db.select(WorkspaceMember).where(
            WorkspaceMember.user_id == bob.id, WorkspaceMember.workspace_id == workspace_id_for_user(alice.id))).one()
        row.locked_at = utcnow()
        db.session.commit()
        login(client, "alice")
        cards = _members(client.get("/workspaces/").get_data(as_text=True))
        assert "locked out: inactive" in cards and f'form="reactivate-{bob.id}">Reactivate</button>' in cards


class TestTheLayout:
    def test_the_fields_take_a_full_line_on_a_phone_and_buttons_never_wrap_their_words(self):
        assert re.search(r"@media \(max-width: 30rem\) \{\s*\.member-role select, \.member-role input \{ flex-basis: 100%; \}", CSS)
        assert re.search(r"\.member-buttons \.button \{[^}]*white-space: nowrap", CSS)
