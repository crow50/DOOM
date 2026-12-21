"""``doom.nodes``: the one answer to "an Item or a Location".

Labels, files, NFC tags, sharing and document links each used to carry their own
``{"item": Item, "location": Location}`` table, their own ``node.id if
node_type == "item" else None`` pair, and (items vs locations) their own copy of
the link add/remove views. These tests pin the shared behaviour directly, then
check that every screen that goes through it still behaves the same.
"""

from __future__ import annotations

import uuid

import pytest
from conftest import login
from flask_login import login_user
from werkzeug.exceptions import NotFound

from doom import nodes
from doom.extensions import db
from doom.models import DocLink, Item, Location


@pytest.fixture
def alice_things(alice):
    place = Location(owner_id=alice.id, kind="bin", name="Tote", depth=0)
    db.session.add(place)
    db.session.flush()
    thing = Item(owner_id=alice.id, location_id=place.id, name="Drill", quantity=1)
    db.session.add(thing)
    db.session.commit()
    return {"item": thing, "location": place}


def as_user(app, user):
    ctx = app.test_request_context()
    ctx.push()
    login_user(user)
    return ctx


class TestLookup:
    @pytest.mark.parametrize("node_type", ["item", "location"])
    def test_the_owner_gets_their_node(self, app, alice, alice_things, node_type):
        ctx = as_user(app, alice)
        try:
            node = nodes.get_node_or_404(node_type, alice_things[node_type].id)
        finally:
            ctx.pop()

        assert node.id == alice_things[node_type].id

    @pytest.mark.parametrize("node_type", ["item", "location"])
    def test_another_owner_gets_a_404(self, app, bob, alice_things, node_type):
        ctx = as_user(app, bob)
        try:
            with pytest.raises(NotFound):
                nodes.get_node_or_404(node_type, alice_things[node_type].id)
        finally:
            ctx.pop()

    @pytest.mark.parametrize("node_type", ["shelf", "", "ITEM", "items"])
    def test_an_unknown_kind_is_a_404(self, app, alice, alice_things, node_type):
        ctx = as_user(app, alice)
        try:
            with pytest.raises(NotFound):
                nodes.get_node_or_404(node_type, alice_things["item"].id)
        finally:
            ctx.pop()

    def test_a_malformed_id_is_a_404_not_a_500(self, app, alice):
        ctx = as_user(app, alice)
        try:
            with pytest.raises(NotFound):
                nodes.get_node_or_404("item", "not-a-uuid")
        finally:
            ctx.pop()

    def test_node_type_of_names_the_kind(self, alice_things):
        assert nodes.node_type_of(alice_things["item"]) == "item"
        assert nodes.node_type_of(alice_things["location"]) == "location"

    def test_node_type_of_refuses_anything_else(self, alice):
        with pytest.raises(TypeError):
            nodes.node_type_of(alice)


class TestTarget:
    def test_an_item_target_fills_only_item_id(self):
        node_id = uuid.uuid4()

        assert nodes.target("item", node_id) == {"item_id": node_id, "location_id": None}

    def test_a_location_target_fills_only_location_id(self):
        node_id = uuid.uuid4()

        assert nodes.target("location", node_id) == {"item_id": None, "location_id": node_id}

    def test_an_unknown_kind_has_no_target(self):
        with pytest.raises(NotFound):
            nodes.target("shelf", uuid.uuid4())


class TestDetailUrl:
    def test_each_kind_goes_to_its_own_detail_page(self, app):
        node_id = uuid.uuid4()
        with app.test_request_context():
            assert nodes.detail_url("item", node_id) == f"/items/{node_id}"
            assert nodes.detail_url("location", node_id) == f"/locations/{node_id}"


class TestFindShared:
    @pytest.mark.parametrize("node_type", ["item", "location"])
    def test_a_shared_node_is_found_by_its_token(self, alice_things, node_type):
        node = alice_things[node_type]
        node.visibility = "shared"
        node.share_token = "T" * 43
        db.session.commit()

        assert nodes.find_shared("T" * 43) == node

    @pytest.mark.parametrize("node_type", ["item", "location"])
    def test_a_private_node_is_not_found(self, alice_things, node_type):
        node = alice_things[node_type]
        node.visibility = "private"
        node.share_token = "P" * 43
        db.session.commit()

        assert nodes.find_shared("P" * 43) is None

    def test_an_unknown_token_is_not_found(self, app):
        assert nodes.find_shared("X" * 43) is None


class TestLinks:
    """The same two views on both kinds, through the real routes."""

    @pytest.mark.parametrize("node_type", ["item", "location"])
    def test_a_link_can_be_added_and_removed(self, client, alice, alice_things, node_type):
        node = alice_things[node_type]
        login(client, "alice")
        base = f"/links/{node_type}/{node.id}"

        response = client.post(base, data={
            "label": "Manual", "url": "https://example.com/manual.pdf",
        })

        assert response.status_code == 302
        # Back to the node's own page, not to the links route.
        assert response.headers["Location"].endswith(f"/{node_type}s/{node.id}")
        link = db.session.execute(db.select(DocLink)).scalar_one()
        assert (link.label, link.url) == ("Manual", "https://example.com/manual.pdf")
        assert getattr(link, f"{node_type}_id") == node.id

        client.post(f"{base}/{link.id}/delete")

        assert db.session.execute(db.select(DocLink)).scalar_one_or_none() is None

    @pytest.mark.parametrize("node_type", ["item", "location"])
    def test_a_bad_url_is_reported_and_stores_nothing(self, client, alice, alice_things, node_type):
        node = alice_things[node_type]
        login(client, "alice")

        client.post(f"/links/{node_type}/{node.id}", data={
            "label": "Oops", "url": "javascript:alert(1)",
        })

        assert db.session.execute(db.select(DocLink)).scalar_one_or_none() is None

    @pytest.mark.parametrize("node_type", ["item", "location"])
    def test_another_owner_cannot_add_a_link(self, client, alice, bob, alice_things, node_type):
        node = alice_things[node_type]
        login(client, "bob")

        response = client.post(f"/links/{node_type}/{node.id}", data={
            "label": "Mine now", "url": "https://example.com/",
        })

        assert response.status_code == 404
        assert db.session.execute(db.select(DocLink)).scalar_one_or_none() is None

    @pytest.mark.parametrize("node_type", ["item", "location"])
    def test_a_link_on_another_node_is_not_removed_through_this_one(
        self, client, alice, alice_things, node_type
    ):
        other_type = "location" if node_type == "item" else "item"
        theirs = alice_things[other_type]
        link = DocLink(label="x", url="https://example.com/", **nodes.target(other_type, theirs.id))
        db.session.add(link)
        db.session.commit()
        login(client, "alice")

        client.post(f"/links/{node_type}/{alice_things[node_type].id}/{link.id}/delete")

        assert db.session.get(DocLink, link.id) is not None

    @pytest.mark.parametrize("node_type", ["item", "location"])
    def test_the_panel_renders_with_its_forms_pointing_at_the_one_route_pair(
        self, client, alice, alice_things, node_type
    ):
        node = alice_things[node_type]
        link = DocLink(label="Manual", url="https://example.com/m", **nodes.target(node_type, node.id))
        db.session.add(link)
        db.session.commit()
        login(client, "alice")

        body = client.get(f"/{node_type}s/{node.id}").data.decode()

        assert "<h2>Documentation</h2>" in body
        assert 'rel="noopener noreferrer nofollow">Manual</a>' in body
        assert f'action="/links/{node_type}/{node.id}"' in body
        assert f'action="/links/{node_type}/{node.id}/{link.id}/delete"' in body

    def test_an_unknown_kind_is_a_404(self, client, alice, alice_item):
        login(client, "alice")

        response = client.post(f"/links/shelf/{alice_item.id}", data={
            "label": "x", "url": "https://example.com/",
        })

        assert response.status_code == 404

    def test_there_is_one_route_pair_and_one_copy_of_the_panel(self, app):
        import pathlib

        link_rules = sorted(
            f"{rule.endpoint} {rule.rule}" for rule in app.url_map.iter_rules()
            if "link" in rule.rule
        )
        assert link_rules == [
            "links.add /links/<node_type>/<uuid:node_id>",
            "links.delete /links/<node_type>/<uuid:node_id>/<uuid:link_id>/delete",
        ]
        templates = pathlib.Path(app.root_path, "templates")
        # The public share pages show links read-only; only the owner's panel has forms.
        copies = [
            str(path.relative_to(templates)) for path in templates.rglob("*.html")
            if "url_for('links." in path.read_text()
        ]
        assert copies == ["_macros.html"]

    @pytest.mark.parametrize("node_type", ["item", "location"])
    def test_a_malformed_link_id_is_a_404(self, client, alice, alice_things, node_type):
        login(client, "alice")

        response = client.post(
            f"/links/{node_type}/{alice_things[node_type].id}/not-a-uuid/delete"
        )

        assert response.status_code == 404
