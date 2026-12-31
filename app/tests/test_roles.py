"""Roles and the deny-by-default route table (#67, D-55).

The expectations below are written out by hand, apart from the table in
``doom.security.roles``, so loosening the table does not quietly loosen its own
test: a permission change has to be made in both places, on purpose.

Four checks:

* every route is in the table, and nothing else is (a new route is refused until
  someone classifies it);
* the table says what this file says;
* every route is requested as every role through the real app, and a role below
  the minimum gets 403 while one at or above it does not;
* a refusal changes nothing and leaves an audit row.
"""

from __future__ import annotations

import uuid

import pytest
from conftest import login, make_user
from sqlalchemy import select

from doom import create_app
from doom.config import TestConfig
from doom.extensions import db
from doom.models import Attachment, AuditLog, Item, Location, WorkspaceMember
from doom.security import roles
from doom.workspaces import SESSION_KEY, workspace_id_for_user

ROLES = ("read_only", "member", "manager", "owner")

#: (endpoint, method) -> the weakest role allowed. Public and own-account routes are
#: not here: they need no workspace role and are checked separately below.
MINIMUM_ROLE = {
    ("locations.index", "GET"): "read_only",
    ("locations.detail", "GET"): "read_only",
    ("locations.create", "GET"): "member",
    ("locations.create", "POST"): "member",
    ("locations.edit", "GET"): "member",
    ("locations.edit", "POST"): "member",
    ("locations.delete", "GET"): "manager",
    ("locations.delete", "POST"): "manager",

    ("items.index", "GET"): "read_only",
    ("checkouts.index", "GET"): "read_only",
    ("imports.index", "GET"): "member",
    ("imports.template", "GET"): "member",
    ("imports.preview", "POST"): "member",
    ("imports.commit", "POST"): "member",
    ("items.detail", "GET"): "read_only",
    ("items.create", "GET"): "member",
    ("items.create", "POST"): "member",
    ("items.quick", "GET"): "member",
    ("items.quick", "POST"): "member",
    ("items.edit", "GET"): "member",
    ("items.edit", "POST"): "member",
    ("items.move", "POST"): "member",
    ("items.adjust", "POST"): "member",
    ("items.checkout", "POST"): "member",
    ("items.quick_checkout", "POST"): "member",
    ("items.batch_checkout", "POST"): "member",
    ("items.check_in", "POST"): "member",
    ("items.barcode_lookup", "GET"): "member",
    ("items.delete", "GET"): "manager",
    ("items.delete", "POST"): "manager",
    ("items.trash_view", "GET"): "read_only",
    ("items.restore", "POST"): "member",
    ("items.trash_empty", "POST"): "manager",

    ("files.download", "GET"): "read_only",
    ("files.thumbnail", "GET"): "read_only",
    ("files.upload", "POST"): "member",
    ("files.delete", "GET"): "manager",
    ("files.delete", "POST"): "manager",
    ("files.set_cover", "POST"): "member",

    ("links.add", "POST"): "member",
    ("links.delete", "POST"): "manager",

    ("nfc.index", "GET"): "read_only",
    ("nfc.register", "POST"): "member",

    ("search.index", "GET"): "read_only",

    ("labels.sheet", "GET"): "read_only",
    ("labels.sheet", "POST"): "read_only",
    ("labels.label", "GET"): "read_only",
    ("labels.label", "POST"): "manager",
    ("labels.share_sheet", "POST"): "manager",
    ("labels.rotate", "GET"): "manager",
    ("labels.rotate", "POST"): "manager",

    ("workspaces.invite_create", "POST"): "owner",
    ("workspaces.invite_revoke", "POST"): "owner",
    ("workspaces.member_role", "POST"): "owner",
    ("workspaces.member_remove", "POST"): "owner",
    ("workspaces.member_reactivate", "POST"): "owner",
    ("workspaces.settings", "POST"): "owner",
    ("workspaces.audit", "GET"): "owner",
}

#: Reachable by anyone signed in whatever their role, because they act only on themselves.
SELF_ENDPOINTS = {
    "main.index", "auth.logout", "auth.change_password",
    "account.profile", "account.send_email_verification", "account.verify_email",
    "account.activity", "account.export_csv", "account.revoke_session",
    "account.two_factor", "account.two_factor_begin", "account.two_factor_confirm",
    "account.two_factor_disable", "account.regenerate_recovery_codes",
    "account.passkeys", "account.passkey_register_begin", "account.passkey_register_complete",
    "account.passkey_rename", "account.passkey_delete",
    "account.delete",
    "workspaces.index", "workspaces.switch", "workspaces.join", "workspaces.leave",
}
PUBLIC_ENDPOINTS = {
    "static", "main.healthz", "main.robots", "auth.register", "auth.login",
    "auth.login_passkey_begin", "auth.login_passkey_complete",
    "auth.reset", "auth.reset_request", "auth.reset_email", "auth.verify",
    "share.open_share", "share.unlock", "share.view",
}


def test_every_route_is_classified_and_nothing_else_is(app):
    routes = {rule.endpoint for rule in app.url_map.iter_rules()}
    assert routes == set(roles.ROUTE_ACCESS), (
        "unclassified routes: %s; stale entries: %s"
        % (sorted(routes - set(roles.ROUTE_ACCESS)), sorted(set(roles.ROUTE_ACCESS) - routes))
    )


def test_the_table_says_what_this_file_says(app):
    # What the table grants, for every method each route really answers...
    granted = {}
    for rule in app.url_map.iter_rules():
        table = roles.ROUTE_ACCESS[rule.endpoint]
        if table in (roles.SELF, roles.PUBLIC):
            continue
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            granted[(rule.endpoint, method)] = roles.PERMISSIONS[roles._needed(table, method)]
    # ...is exactly what this file says it should be.
    assert granted == MINIMUM_ROLE


def test_the_self_and_public_lists_match_the_table():
    classified = {e for e, rule in roles.ROUTE_ACCESS.items() if rule == roles.SELF}
    assert classified == SELF_ENDPOINTS
    assert {e for e, rule in roles.ROUTE_ACCESS.items() if rule == roles.PUBLIC} == PUBLIC_ENDPOINTS


def test_role_helpers():
    assert roles.allows("owner", "settings") and roles.allows("manager", "delete")
    assert roles.allows("member", "edit") and not roles.allows("member", "delete")
    assert roles.allows("read_only", "view") and not roles.allows("read_only", "edit")
    assert not roles.allows(None, "view") and not roles.allows("owner", "no-such-permission")
    assert not roles.allows("superuser", "view")


def test_a_route_nobody_classified_is_refused():
    fresh = create_app(TestConfig)
    fresh.add_url_rule("/_new", "unclassified_new", lambda: "served")

    response = fresh.test_client().get("/_new")

    assert response.status_code == 403


# --------------------------------------------------------------------- the matrix

@pytest.fixture
def world(alice):
    """Alice's workspace with one location, item and attachment, and a user in each role."""
    workspace_id = workspace_id_for_user(alice.id)
    location = Location(owner_id=alice.id, kind="bin", name="Tote", depth=0)
    db.session.add(location)
    db.session.flush()
    item = Item(owner_id=alice.id, location_id=location.id, name="Drill", quantity=2)
    db.session.add(item)
    db.session.flush()
    attachment = Attachment(
        owner_id=alice.id, item_id=item.id, kind="document", stored_name="x.bin",
        original_name="manual.pdf", content_type="application/pdf", byte_size=3,
        sha256="1" * 64,
    )
    db.session.add(attachment)
    db.session.commit()

    people = {"owner": alice}
    for role in ("manager", "member", "read_only"):
        person = make_user(f"user_{role}")
        db.session.add(WorkspaceMember(workspace_id=workspace_id, user_id=person.id, role=role))
        people[role] = person
    db.session.commit()
    return {
        "workspace_id": workspace_id, "location": location, "item": item,
        "attachment": attachment, "people": people,
    }


def sign_in_as(client, world, role):
    person = world["people"][role]
    login(client, person.username)
    with client.session_transaction() as session:
        session[SESSION_KEY] = str(world["workspace_id"])


def url_for_endpoint(app, world, endpoint):
    values = {
        "location_id": world["location"].id, "item_id": world["item"].id,
        "attachment_id": world["attachment"].id, "checkout_id": uuid.uuid4(),
        "link_id": uuid.uuid4(), "node_type": "item", "node_id": world["item"].id,
        "barcode": "0123456789", "invite_id": uuid.uuid4(), "user_id": uuid.uuid4(),
    }
    rule = next(r for r in app.url_map.iter_rules() if r.endpoint == endpoint)
    wanted = {name: values[name] for name in rule.arguments}
    return app.url_map.bind("localhost").build(endpoint, wanted)


@pytest.mark.parametrize("role", ROLES)
def test_every_route_as_every_role(app, client, world, role):
    sign_in_as(client, world, role)
    failures = []
    # Deletes go last, so an earlier allowed request does not remove what a later one needs.
    ordered = sorted(MINIMUM_ROLE.items(), key=lambda kv: ("delete" in kv[0][0], kv[0]))
    for (endpoint, method), minimum in ordered:
        url = url_for_endpoint(app, world, endpoint)
        status = client.open(url, method=method).status_code
        allowed = roles.role_rank(role) >= roles.role_rank(minimum)
        if allowed and status == 403:
            failures.append(f"{role} should reach {method} {endpoint} but got 403")
        if not allowed and status != 403:
            failures.append(f"{role} should be refused {method} {endpoint} but got {status}")
    assert not failures, "\n".join(failures)


@pytest.mark.parametrize("role", ROLES)
def test_a_role_can_always_reach_its_own_account(app, client, world, role):
    sign_in_as(client, world, role)

    for endpoint in ("account.profile", "account.activity", "account.two_factor"):
        assert client.get(url_for_endpoint(app, world, endpoint)).status_code == 200, endpoint


# ------------------------------------------------------------------ what a refusal does

def test_a_refused_edit_changes_nothing(app, client, world):
    sign_in_as(client, world, "read_only")

    response = client.post(
        url_for_endpoint(app, world, "items.edit"),
        data={"name": "Vandalised", "quantity": "99"},
    )

    assert response.status_code == 403
    db.session.expire_all()
    assert db.session.get(Item, world["item"].id).name == "Drill"


def test_a_member_cannot_delete_but_a_manager_can(app, client, world):
    item_id = world["item"].id
    delete_url = url_for_endpoint(app, world, "items.delete")

    sign_in_as(client, world, "member")
    assert client.post(delete_url).status_code == 403
    db.session.expire_all()
    assert db.session.get(Item, item_id) is not None

    sign_in_as(client, world, "manager")
    assert client.post(delete_url).status_code != 403
    db.session.expire_all()
    # Deleting is moving to the trash (#75): the row is flagged, not gone.
    trashed = db.session.execute(
        select(Item).where(Item.id == item_id).execution_options(include_trashed=True)
    ).scalar_one()
    assert trashed.deleted_at is not None


def test_a_member_cannot_decide_what_is_shared(app, client, world):
    sign_in_as(client, world, "member")
    before = db.session.get(Item, world["item"].id).share_token

    response = client.post(url_for_endpoint(app, world, "labels.rotate"))

    assert response.status_code == 403
    db.session.expire_all()
    assert db.session.get(Item, world["item"].id).share_token == before


def test_a_refusal_is_recorded(app, client, world):
    sign_in_as(client, world, "read_only")

    client.post(url_for_endpoint(app, world, "items.adjust"), data={"delta": "1"})

    row = db.session.execute(
        select(AuditLog).where(AuditLog.action == "permission_denied").order_by(AuditLog.seq.desc())
    ).scalars().first()
    assert row is not None
    assert world["people"]["read_only"].id == row.actor_user_id
    assert "read_only may not edit" in row.detail and "items.adjust" in row.detail


def test_the_session_cannot_pick_a_workspace_the_user_is_not_in(app, client, world):
    """A forged workspace id falls back to the user's own: it opens nothing."""
    outsider = make_user("outsider")
    login(client, "outsider")
    with client.session_transaction() as session:
        session[SESSION_KEY] = str(world["workspace_id"])

    assert client.get(f"/items/{world['item'].id}").status_code == 404
    assert client.get("/items/").status_code == 200  # their own, empty, workspace
    assert workspace_id_for_user(outsider.id) != world["workspace_id"]
