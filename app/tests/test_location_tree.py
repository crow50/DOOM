"""The Location tree module, and the three screens that read it.

Five hand-rolled walkers used to answer "what is above / below this Location"
in two blueprints, each with its own loop guard, and none had a test. These
tests talk to ``doom.location_tree`` directly (no HTTP) for the rules, and go
through the routes only to pin what a person sees.
"""

from __future__ import annotations

import logging

import pytest
from conftest import login, sync

from doom import validation as v
from doom.extensions import db
from doom.location_tree import LocationTree, TreeError, child_depth
from doom.models import Location


def chain(owner, *names):
    """Nest ``names`` one inside the next; return the Locations root first."""
    nodes: list[Location] = []
    for depth, name in enumerate(names):
        node = Location(
            owner_id=owner.id,
            parent_id=nodes[-1].id if nodes else None,
            kind="bin",
            name=name,
            # The column's CHECK stops the cached depth at the limit; the parent
            # links are what a walk follows, and a test may nest further.
            depth=min(depth, v.LOCATION_DEPTH_MAX),
        )
        db.session.add(node)
        db.session.flush()
        nodes.append(node)
    db.session.commit()
    return nodes


def names(locations):
    return [loc.name for loc in locations]


def parents_above(node) -> int:
    """The real depth, counted from the parent links rather than the cache."""
    count = 0
    while node.parent_id is not None:
        node = db.session.get(Location, node.parent_id)
        count += 1
    return count


class TestPath:
    def test_path_runs_from_the_root_down_to_the_node(self, alice):
        depot, shelf, tote = chain(alice, "Depot", "Shelf 2", "Red tote")
        tree = LocationTree.load(alice.id)

        assert names(tree.path(tote.id)) == ["Depot", "Shelf 2", "Red tote"]
        assert names(tree.path(depot.id)) == ["Depot"]

    def test_path_label_joins_the_names(self, alice):
        _, _, tote = chain(alice, "Depot", "Shelf 2", "Red tote")

        assert LocationTree.load(alice.id).path_label(tote.id) == "Depot / Shelf 2 / Red tote"

    def test_an_unknown_id_has_no_path(self, alice):
        import uuid

        assert LocationTree.load(alice.id).path(uuid.uuid4()) == []

    def test_another_owners_locations_are_not_in_the_tree(self, alice, bob):
        theirs = chain(bob, "Bob's garage")[0]
        mine = chain(alice, "My shed")[0]
        tree = LocationTree.load(alice.id)

        assert tree.get(theirs.id) is None
        assert tree.path(theirs.id) == []
        assert tree.get(mine.id) is not None

    def test_a_cycle_ends_the_walk_and_is_logged(self, alice, caplog):
        a, b = chain(alice, "A", "B")
        a.parent_id = b.id          # A <-> B: only a bug or a bad edit gets here
        db.session.commit()

        with caplog.at_level(logging.ERROR):
            path = LocationTree.load(alice.id).path(b.id)

        assert len(path) <= 2
        assert any(r.getMessage() == "location_cycle_detected" for r in caplog.records)

    def test_a_walk_is_bounded_by_the_maximum_depth(self, alice):
        nodes = chain(alice, *[f"n{i}" for i in range(v.LOCATION_DEPTH_MAX + 6)])

        path = LocationTree.load(alice.id).path(nodes[-1].id)

        assert len(path) == v.LOCATION_DEPTH_MAX + 1


class TestDescendants:
    def test_descendants_include_the_node_and_everything_below(self, alice):
        depot, shelf, tote = chain(alice, "Depot", "Shelf 2", "Red tote")
        sibling = Location(owner_id=alice.id, parent_id=depot.id, kind="shelf",
                           name="Shelf 3", depth=1)
        db.session.add(sibling)
        db.session.commit()
        tree = LocationTree.load(alice.id)

        assert tree.descendants(shelf.id) == {shelf.id, tote.id}
        assert tree.descendants(depot.id) == {depot.id, shelf.id, tote.id, sibling.id}
        assert tree.descendants(tote.id) == {tote.id}

    def test_a_cycle_does_not_loop_forever(self, alice):
        a, b = chain(alice, "A", "B")
        a.parent_id = b.id
        db.session.commit()

        assert LocationTree.load(alice.id).descendants(a.id) == {a.id, b.id}


class TestReparent:
    def test_a_move_carries_the_whole_subtree_and_recomputes_depth(self, alice):
        depot, shelf, tote = chain(alice, "Depot", "Shelf 2", "Red tote")
        van = chain(alice, "Van")[0]
        tree = LocationTree.load(alice.id)

        tree.reparent(shelf, van.id)
        db.session.commit()

        db.session.refresh(shelf)
        db.session.refresh(tote)
        assert (shelf.parent_id, shelf.depth, tote.depth) == (van.id, 1, 2)
        assert names(tree.path(tote.id)) == ["Van", "Shelf 2", "Red tote"]
        assert tree.descendants(depot.id) == {depot.id}

    def test_moving_to_the_top_level_makes_it_a_root(self, alice):
        _, shelf, tote = chain(alice, "Depot", "Shelf 2", "Red tote")
        tree = LocationTree.load(alice.id)

        tree.reparent(shelf, None)
        db.session.commit()

        db.session.refresh(shelf)
        db.session.refresh(tote)
        assert (shelf.parent_id, shelf.depth, tote.depth) == (None, 0, 1)

    @pytest.mark.parametrize("target", ["itself", "child", "grandchild"])
    def test_a_location_cannot_move_inside_itself(self, alice, target):
        shelf, child, grandchild = chain(alice, "Shelf", "Box", "Tin")
        tree = LocationTree.load(alice.id)
        parent = {"itself": shelf, "child": child, "grandchild": grandchild}[target]

        with pytest.raises(TreeError, match="inside itself"):
            tree.reparent(shelf, parent.id)

        assert shelf.parent_id is None            # nothing was applied

    def test_a_move_that_would_nest_too_deep_is_refused(self, alice):
        # A 3-high subtree dropped under a node at the deepest legal level.
        deep = chain(alice, *[f"d{i}" for i in range(v.LOCATION_DEPTH_MAX + 1)])
        tall_root, _, tall_leaf = chain(alice, "t0", "t1", "t2")
        tree = LocationTree.load(alice.id)

        with pytest.raises(TreeError, match="at most"):
            tree.reparent(tall_root, deep[-1].id)

        assert tall_root.parent_id is None
        assert tall_leaf.depth == 2               # untouched

    def test_a_move_to_exactly_the_maximum_depth_is_allowed(self, alice):
        anchors = chain(alice, *[f"d{i}" for i in range(v.LOCATION_DEPTH_MAX)])
        loner = chain(alice, "loner")[0]
        tree = LocationTree.load(alice.id)

        tree.reparent(loner, anchors[-1].id)

        assert loner.depth == v.LOCATION_DEPTH_MAX


class TestChildDepth:
    def test_a_top_level_location_is_depth_zero(self):
        assert child_depth(None) == 0

    def test_a_child_is_one_deeper_than_its_parent(self, alice):
        parent = chain(alice, "Depot")[0]

        assert child_depth(parent) == 1

    def test_creating_below_the_maximum_depth_is_refused(self, alice):
        deepest = chain(alice, *[f"d{i}" for i in range(v.LOCATION_DEPTH_MAX + 1)])[-1]

        with pytest.raises(TreeError, match="at most"):
            child_depth(deepest)


class TestScreens:
    def test_the_detail_page_shows_the_trail(self, client, alice):
        depot, shelf, tote = chain(alice, "Depot", "Shelf 2", "Red tote")
        login(client, "alice")

        body = client.get(f"/locations/{tote.id}").data.decode()

        # The title also carries the node's own name, so look at the links.
        trail = [body.index(f'/locations/{loc.id}"') for loc in (depot, shelf)]
        assert trail == sorted(trail)

    def test_item_destinations_are_labelled_with_their_path(self, client, alice):
        chain(alice, "Depot", "Shelf 2", "Red tote")
        login(client, "alice")

        body = client.get("/items/quick").data.decode()

        assert "Depot / Shelf 2 / Red tote" in body

    @pytest.mark.parametrize("parent_depth, moved", [
        pytest.param(v.LOCATION_DEPTH_MAX, ["t0"], id="itself-too-deep"),
        pytest.param(v.LOCATION_DEPTH_MAX, ["t0", "t1", "t2"], id="subtree-too-deep"),
        # t0 would fit at depth 11 and t1 at 12; only t2 would not.
        pytest.param(v.LOCATION_DEPTH_MAX - 2, ["t0", "t1", "t2"], id="only-a-grandchild-too-deep"),
    ])
    def test_an_edit_that_would_nest_too_deep_says_so_and_changes_nothing(
        self, client, alice, parent_depth, moved
    ):
        deep = chain(alice, *[f"d{i}" for i in range(v.LOCATION_DEPTH_MAX + 1)])
        subtree = chain(alice, *moved)
        login(client, "alice")

        response = client.post(f"/locations/{subtree[0].id}/edit", data={
            "name": "t0", "kind": "bin", "parent_id": str(deep[parent_depth].id),
        })

        assert response.status_code == 200
        assert b"at most" in response.data
        sync()
        assert subtree[0].parent_id is None
        assert [node.depth for node in subtree] == list(range(len(moved)))

    def test_after_an_accepted_move_every_stored_depth_is_the_real_depth(self, client, alice):
        shallow = chain(alice, *[f"d{i}" for i in range(v.LOCATION_DEPTH_MAX - 2)])
        subtree = chain(alice, "t0", "t1", "t2")
        login(client, "alice")

        client.post(f"/locations/{subtree[0].id}/edit", data={
            "name": "t0", "kind": "bin", "parent_id": str(shallow[-1].id),
        })

        sync()
        assert [(parents_above(node), node.depth) for node in subtree] == [
            (10, 10), (11, 11), (12, 12),
        ]

    def test_an_edit_can_move_a_location_and_its_subtree(self, client, alice):
        _, shelf, tote = chain(alice, "Depot", "Shelf 2", "Red tote")
        van = chain(alice, "Van")[0]
        login(client, "alice")

        client.post(f"/locations/{shelf.id}/edit", data={
            "name": "Shelf 2", "kind": "bin", "parent_id": str(van.id),
        })

        db.session.refresh(shelf)
        db.session.refresh(tote)
        assert (shelf.parent_id, shelf.depth, tote.depth) == (van.id, 1, 2)

    def test_the_overview_rolls_item_counts_up_the_tree(self, client, alice):
        from doom.models import Item

        depot, shelf, tote = chain(alice, "Depot", "Shelf 2", "Red tote")
        db.session.add(Item(owner_id=alice.id, location_id=tote.id, name="Tape", quantity=1))
        db.session.commit()
        login(client, "alice")

        # The page renders; the numbers themselves are checked against the
        # same function the template calls.
        assert client.get("/locations/").status_code == 200
        from doom.blueprints.locations import _contents_previews

        with client.application.test_request_context():
            from flask_login import login_user

            login_user(alice)
            previews = _contents_previews()

        assert previews[tote.id]["count"] == 1
        assert previews[shelf.id]["count"] == 1
        assert previews[depot.id]["count"] == 1
