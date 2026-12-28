"""A link to something in another of your workspaces offers a switch (#301)."""

from __future__ import annotations

import re
import uuid

from conftest import login, make_user
from doom.extensions import db
from doom.models import AuditLog, Item, Location, WorkspaceMember, utcnow
from doom.workspaces import workspace_id_for_user


def _join(workspace_id, user, role="member", locked=False):
    db.session.add(WorkspaceMember(
        workspace_id=workspace_id, user_id=user.id, role=role,
        locked_at=utcnow() if locked else None,
    ))
    db.session.commit()


def _page(client, path):
    response = client.get(path)
    return response.status_code, response.get_data(as_text=True)


def _plain(text: str) -> str:
    """The page without its CSRF token, so two pages can be compared."""
    return re.sub(r'name="csrf_token"[^>]*>', "", re.sub(r'value="[0-9a-f.\-A-Za-z_]{20,}"', "", text))


class TestAMemberOfBothWorkspaces:
    def test_an_item_link_offers_the_switch_and_returns_to_the_link(
        self, client, alice, bob, alice_item,
    ):
        _join(workspace_id_for_user(alice.id), bob)
        login(client, "bob")                       # acting in his own workspace
        path = f"/items/{alice_item.id}"

        status, text = _page(client, path)

        assert status == 404
        assert "In another workspace" in text and "Switch to" in text
        assert re.search(r'action="/workspaces/switch"', text)
        assert f'value="{path}"' in text            # where to come back to

        switched = client.post("/workspaces/switch", data={
            "workspace_id": str(workspace_id_for_user(alice.id)), "next": path,
        })
        assert switched.status_code == 302 and switched.headers["Location"] == path
        assert client.get(path).status_code == 200
        assert db.session.scalars(
            db.select(AuditLog).where(AuditLog.action == "workspace_switched")
        ).one()

    def test_a_place_link_is_the_same(self, client, alice, bob, alice_bin):
        _join(workspace_id_for_user(alice.id), bob)
        login(client, "bob")
        status, text = _page(client, f"/locations/{alice_bin.id}")
        assert status == 404 and "Switch to" in text

    def test_the_offer_names_the_workspace(self, client, alice, bob, alice_item):
        _join(workspace_id_for_user(alice.id), bob)
        login(client, "bob")
        _, text = _page(client, f"/items/{alice_item.id}")
        from doom.models import Workspace
        from markupsafe import escape
        assert str(escape(db.session.get(Workspace, workspace_id_for_user(alice.id)).name)) in text

    def test_a_get_never_switches(self, client, alice, bob, alice_item):
        _join(workspace_id_for_user(alice.id), bob)
        login(client, "bob")
        client.get(f"/items/{alice_item.id}")
        client.get(f"/workspaces/switch?workspace_id={workspace_id_for_user(alice.id)}")
        assert client.get(f"/items/{alice_item.id}").status_code == 404
        assert not db.session.scalars(
            db.select(AuditLog).where(AuditLog.action == "workspace_switched")
        ).all()

    def test_a_locked_member_is_not_offered_it(self, client, alice, bob, alice_item):
        _join(workspace_id_for_user(alice.id), bob, locked=True)
        login(client, "bob")
        status, text = _page(client, f"/items/{alice_item.id}")
        assert status == 404 and "Switch to" not in text


class TestNobodyElse:
    def test_a_stranger_gets_the_same_page_as_for_an_id_that_is_not_there(
        self, client, alice, bob, alice_item,
    ):
        login(client, "bob")
        real = _page(client, f"/items/{alice_item.id}")
        missing = _page(client, f"/items/{uuid.uuid4()}")
        assert real[0] == missing[0] == 404
        assert _plain(real[1]) == _plain(missing[1])
        assert "Switch to" not in real[1] and "another workspace" not in real[1].lower()

    def test_a_stranger_gets_the_same_page_for_a_place(self, client, alice, bob, alice_bin):
        login(client, "bob")
        real = _page(client, f"/locations/{alice_bin.id}")
        missing = _page(client, f"/locations/{uuid.uuid4()}")
        assert real[0] == missing[0] == 404 and _plain(real[1]) == _plain(missing[1])

    def test_a_person_with_one_workspace_sees_todays_page(self, client, alice):
        login(client, "alice")
        status, text = _page(client, f"/items/{uuid.uuid4()}")
        assert status == 404 and "Switch to" not in text and "Back to start" in text

    def test_something_in_the_workspace_being_acted_in_is_not_offered_a_switch(
        self, client, alice, alice_item,
    ):
        from doom.trash import trash_item
        trash_item(alice_item)
        db.session.commit()
        login(client, "alice")
        status, text = _page(client, f"/items/{alice_item.id}")
        assert "Switch to" not in text

    def test_a_signed_out_visitor_is_sent_to_sign_in_as_before(self, client, alice, alice_item):
        assert client.get(f"/items/{alice_item.id}").status_code in (302, 401)

    def test_json_clients_keep_the_old_body(self, client, alice, bob, alice_item):
        _join(workspace_id_for_user(alice.id), bob)
        login(client, "bob")
        response = client.get(f"/items/{alice_item.id}", headers={"Accept": "application/json"})
        assert response.status_code == 404
        assert response.get_json() == {"error": "Not found", "detail": "There is nothing here."}


class TestTheReturnAddress:
    def test_only_a_path_on_this_site_is_followed(self, client, alice, bob):
        _join(workspace_id_for_user(alice.id), bob)
        login(client, "bob")
        for bad in ("https://evil.example/", "//evil.example", "javascript:alert(1)", "/\\evil.example"):
            response = client.post("/workspaces/switch", data={
                "workspace_id": str(workspace_id_for_user(alice.id)), "next": bad,
            })
            assert response.status_code == 302
            assert response.headers["Location"].endswith("/workspaces/"), bad

    def test_no_next_goes_to_the_workspace_page_as_before(self, client, alice, bob):
        _join(workspace_id_for_user(alice.id), bob)
        login(client, "bob")
        response = client.post("/workspaces/switch", data={"workspace_id": str(workspace_id_for_user(alice.id))})
        assert response.headers["Location"].endswith("/workspaces/")
