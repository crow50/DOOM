"""A change to what someone may do takes effect on their very next request (CONTROL-8.3.2).

DOOM keeps no authorization state in a self-contained token: the session cookie holds
an id, and the role, membership, lockout, share state and ownership are read from the
database on every request. These tests change each of those values while the other
party holds an open session or an open share handle, and check that the next request
already sees the change, with nothing cached in between. Revocation of sessions
themselves, the inactivity lockout and the owner-only rules have their own files
(test_session_ending, test_workspace_lockout, test_workspace_members).
"""

from __future__ import annotations

import datetime

import pytest

from conftest import login, make_user, open_share
from doom.extensions import db
from doom.models import Item, Location, WorkspaceMember, new_share_token, utcnow
from doom.security.passwords import hash_share_pin
from doom.workspaces import SESSION_KEY, workspace_id_for_user

PASSWORD = "a-long-enough-passphrase"


@pytest.fixture
def team(alice):
    workspace_id = workspace_id_for_user(alice.id)
    place = Location(owner_id=alice.id, kind="bin", name="Tote", depth=0)
    db.session.add(place)
    db.session.flush()
    item = Item(owner_id=alice.id, location_id=place.id, name="Drill", quantity=2)
    db.session.add(item)
    manager = make_user("manager")
    db.session.add(WorkspaceMember(workspace_id=workspace_id, user_id=manager.id, role="manager"))
    db.session.commit()
    return {"workspace_id": workspace_id, "item": item, "manager": manager}


def _as_member(app, team):
    client = app.test_client()
    login(client, "manager")
    with client.session_transaction() as session:
        session[SESSION_KEY] = str(team["workspace_id"])
    return client


def test_a_role_change_applies_to_the_open_session_at_once(app, client, alice, team):
    member = _as_member(app, team)
    item_id = team["item"].id
    assert member.get(f"/items/{item_id}").status_code == 200
    assert member.post(f"/items/{item_id}/adjust", data={"delta": "1", "reason": "x"}).status_code == 302

    login(client, "alice")
    client.post(f"/workspaces/members/{team['manager'].id}/role", data={"role": "read_only"})

    assert member.get(f"/items/{item_id}").status_code == 200            # may still look
    assert member.post(f"/items/{item_id}/adjust", data={"delta": "1", "reason": "x"}).status_code == 403
    assert member.post(f"/items/{item_id}/delete").status_code == 403


def test_removing_a_member_cuts_off_their_open_session_at_once(app, client, alice, team):
    member = _as_member(app, team)
    assert member.get("/items/").status_code == 200
    login(client, "alice")
    removed = client.post(f"/workspaces/members/{team['manager'].id}/remove")
    assert removed.status_code == 302                       # the route ran, not a miss
    db.session.expire_all()
    assert WorkspaceMember.query.filter_by(
        workspace_id=team["workspace_id"], user_id=team["manager"].id).count() == 0 \
        or not WorkspaceMember.query.filter_by(
            workspace_id=team["workspace_id"], user_id=team["manager"].id).one().is_active
    after = member.get(f"/items/{team['item'].id}")
    assert after.status_code in (302, 404)           # signed out, or no longer a member
    assert b"Drill" not in after.data


def _shared(item, **extra):
    item.visibility = "shared"
    item.share_token = new_share_token()
    for key, value in extra.items():
        setattr(item, key, value)
    db.session.commit()
    return item.share_token


def _visitor_with_handle(app, token):
    visitor = app.test_client()
    handle = open_share(visitor, token, follow_redirects=False).headers["Location"]
    assert b"Drill" in visitor.get(handle).data
    return visitor, handle


def test_unsharing_closes_an_open_share_page_at_once(app, alice, team):
    item = team["item"]
    visitor, handle = _visitor_with_handle(app, _shared(item))
    item.visibility = "private"
    db.session.commit()
    assert visitor.get(handle).status_code == 404


def test_rotating_the_link_kills_the_old_one_at_once(app, alice, team):
    item = team["item"]
    visitor, handle = _visitor_with_handle(app, _shared(item))
    item.share_token = new_share_token()
    db.session.commit()
    assert visitor.get(handle).status_code == 404


def test_an_expiry_that_passes_closes_an_open_share_page_at_once(app, alice, team):
    item = team["item"]
    visitor, handle = _visitor_with_handle(
        app, _shared(item, share_expires_at=utcnow() + datetime.timedelta(minutes=5)))
    item.share_expires_at = utcnow() - datetime.timedelta(seconds=1)
    db.session.commit()
    assert visitor.get(handle).status_code == 404


def test_setting_a_pin_puts_an_open_share_page_behind_it_at_once(app, alice, team):
    item = team["item"]
    visitor, handle = _visitor_with_handle(app, _shared(item))
    item.share_pin_hash = hash_share_pin("123456")
    db.session.commit()
    after = visitor.get(handle)
    assert b"Drill" not in after.data and b"PIN" in after.data


def test_changing_the_pin_withdraws_an_earlier_approval_at_once(app, alice, team):
    item = team["item"]
    token = _shared(item, share_pin_hash=hash_share_pin("123456"))
    visitor = app.test_client()
    handle = open_share(visitor, token, follow_redirects=False).headers["Location"]
    assert b"Drill" in visitor.post(handle, data={"pin": "123456"}).data
    assert b"Drill" in visitor.get(handle).data
    item.share_pin_hash = hash_share_pin("654321")
    db.session.commit()
    after = visitor.get(handle)
    assert b"Drill" not in after.data


def test_trashing_an_item_closes_its_open_share_page_at_once(app, alice, team):
    item = team["item"]
    visitor, handle = _visitor_with_handle(app, _shared(item))
    item.deleted_at = utcnow()
    db.session.commit()
    assert visitor.get(handle).status_code == 404
