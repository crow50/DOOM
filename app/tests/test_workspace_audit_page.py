"""The workspace audit page: what happened here, for owners only (#67, D-55)."""

from __future__ import annotations

import pytest
from test_roles import ROLES, sign_in_as, world  # noqa: F401  (fixture)

from doom.audit_labels import AuditAction
from doom.extensions import db
from doom.models import Workspace, WorkspaceMember
from doom.security.audit import record_audit
from conftest import make_user


def _rows(world):
    alice, member = world["people"]["owner"], world["people"]["member"]
    record_audit(action=AuditAction.ITEM_CREATED, detail="Drill in Tote", actor_id=member.id,
                 workspace_id=world["workspace_id"])
    record_audit(action=AuditAction.LOCATION_CREATED, detail="Tote", actor_id=alice.id,
                 workspace_id=world["workspace_id"])
    # Another workspace's activity must never show here.
    outsider = make_user("outsider")
    other = db.session.execute(
        db.select(WorkspaceMember.workspace_id).where(WorkspaceMember.user_id == outsider.id)
    ).scalar_one()
    record_audit(action=AuditAction.ITEM_CREATED, detail="SECRET ELSEWHERE", actor_id=outsider.id,
                 workspace_id=other)
    db.session.commit()
    assert other != world["workspace_id"]


def test_an_owner_reads_this_workspaces_activity_and_only_that(client, world):
    _rows(world)
    sign_in_as(client, world, "owner")
    page = client.get("/workspaces/audit")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "Drill in Tote" in html and "user_member" in html
    assert "SECRET ELSEWHERE" not in html and "outsider" not in html


def test_the_filter_narrows_to_one_kind_of_event(client, world):
    _rows(world)
    sign_in_as(client, world, "owner")
    html = client.get("/workspaces/audit?action=location_created").get_data(as_text=True)
    assert ">Tote<" in html and "Drill in Tote" not in html


def test_an_unknown_filter_value_is_dropped_not_queried(client, world):
    _rows(world)
    sign_in_as(client, world, "owner")
    assert client.get("/workspaces/audit?action=%27;drop").status_code == 200


@pytest.mark.parametrize("role", [r for r in ROLES if r != "owner"])
def test_nobody_below_owner_can_read_it(client, world, role):
    _rows(world)
    sign_in_as(client, world, role)
    assert client.get("/workspaces/audit").status_code == 403


def test_the_workspace_page_links_to_it_for_owners_only(client, world):
    sign_in_as(client, world, "owner")
    assert "/workspaces/audit" in client.get("/workspaces/").get_data(as_text=True)
    client.get("/logout")
    sign_in_as(client, world, "manager")
    assert "/workspaces/audit" not in client.get("/workspaces/").get_data(as_text=True)
