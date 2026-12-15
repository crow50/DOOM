"""Public sharing: the reduced view, and what must never appear in it."""

from __future__ import annotations

from conftest import login, open_share
from doom.extensions import db
from doom.models import Item, Location, new_share_token
from doom.security.serializers import public_item, public_location


def _share(node) -> str:
    node.share_token = new_share_token()
    node.visibility = "shared"
    db.session.commit()
    return node.share_token


class TestSerializerOmissions:
    """The control is absence, not filtering.

    A template guard can be forgotten and fails silently. A field that was
    never put into the view model cannot be rendered by mistake (T-20).
    """

    def test_item_view_model_has_no_owner_or_location(self, alice_item):
        model = public_item(alice_item, links=[])
        assert "owner" not in model
        assert "owner_id" not in model
        assert "location" not in model
        assert "location_id" not in model

    def test_location_view_model_has_no_ancestors(self, alice_bin):
        """The parent chain is the physical address.

        A shared tote may say what is inside it. It must never say which
        warehouse - and therefore which building - it stands in.
        """
        model = public_location(alice_bin, items=[], links=[])
        assert "parent" not in model
        assert "parent_id" not in model
        assert "ancestors" not in model
        assert "owner" not in model

    def test_location_view_model_has_no_movement_history(self, alice_bin):
        # Timestamps of visits describe when a location is occupied, and
        # therefore when it is not.
        model = public_location(alice_bin, items=[], links=[])
        assert "movements" not in model

    def test_view_models_have_exactly_these_top_level_fields(
        self, alice_item, alice_bin
    ):
        """Shared pages are text-only (D-11).

        No public route serves files, so a view model has no business naming
        one. The sets are exact: a new field is a decision to publish it. They
        cover the top level only, not the entries in ``contents`` or ``links``.
        """
        item = public_item(alice_item, links=[])
        location = public_location(alice_bin, items=[], links=[])

        assert set(item) == {
            "kind", "name", "description", "quantity", "short_code", "links",
        }
        assert set(location) == {
            "kind", "name", "location_kind", "notes", "short_code", "contents",
            "links",
        }

    def test_child_link_only_present_when_child_is_itself_shared(self, alice, alice_bin):
        shared = Item(owner_id=alice.id, location_id=alice_bin.id, name="Shared drill",
                      quantity=1, visibility="shared", share_token=new_share_token())
        private = Item(owner_id=alice.id, location_id=alice_bin.id, name="Private safe",
                       quantity=1)
        db.session.add_all([shared, private])
        db.session.commit()

        model = public_location(
            alice_bin, items=[shared, private], links=[]
        )
        by_name = {entry["name"]: entry for entry in model["contents"]}

        # A parent's token never confers access to a child (T-36).
        assert by_name["Shared drill"]["share_token"] is not None
        assert by_name["Private safe"]["share_token"] is None


class TestShareRoutes:
    def test_private_node_token_does_not_resolve(self, client, alice_item):
        alice_item.share_token = new_share_token()
        alice_item.visibility = "private"
        db.session.commit()
        assert open_share(client, alice_item.share_token).status_code == 404

    def test_shared_node_resolves_anonymously(self, client, alice_item):
        token = _share(alice_item)
        response = open_share(client, token)
        assert response.status_code == 200
        assert b"Cordless drill" in response.data

    def test_share_page_carries_noindex(self, client, alice_item):
        """A leaked link must not become a search result (T-21)."""
        token = _share(alice_item)
        response = open_share(client, token)
        assert "noindex" in response.headers.get("X-Robots-Tag", "")

    def test_share_page_does_not_leak_owner(self, client, alice, alice_item):
        token = _share(alice_item)
        response = open_share(client, token)
        assert b"alice" not in response.data.lower()

    def test_shared_bin_does_not_leak_parent_chain(self, client, alice):
        warehouse = Location(owner_id=alice.id, kind="site",
                             name="Elm Street Warehouse",
                             address="12 Elm Street, Springfield", depth=0)
        db.session.add(warehouse)
        db.session.flush()
        tote = Location(owner_id=alice.id, parent_id=warehouse.id, kind="bin",
                        name="Tote 7", depth=1)
        db.session.add(tote)
        db.session.commit()

        token = _share(tote)
        response = open_share(client, token)
        assert response.status_code == 200
        assert b"Tote 7" in response.data
        assert b"Elm Street Warehouse" not in response.data
        # And the address on that ancestor is doubly absent.
        assert b"Springfield" not in response.data

    def test_rotation_kills_the_old_link(self, client, alice_item):
        old = _share(alice_item)
        assert open_share(client, old).status_code == 200

        alice_item.share_token = new_share_token()
        db.session.commit()
        assert open_share(client, old).status_code == 404

    def test_no_public_index_route_exists(self, client):
        """There is nothing to enumerate.

        /t/ is now a real page - it is where a scanned label lands so the code
        can move from the fragment into a POST body - but it is still not a
        listing. It renders one empty form and names no share at all, so a
        leaked token buys a catalogue no more than it did when this route was
        a 404.
        """
        response = client.get("/t/")
        assert response.status_code == 200
        assert b"Cordless drill" not in response.data
        body = response.data.lower()
        # No route to a share, no list to read one out of, and nothing that
        # names a stored label.
        assert b"/t/v/" not in body
        assert b"<table" not in body
        assert b"<ul" not in body


class TestRobots:
    def test_robots_disallows_everything(self, client):
        response = client.get("/robots.txt")
        assert b"Disallow: /" in response.data


class TestShareMissesAreAudited:
    """A well-formed token that matches nothing is what guessing looks like;
    garbage in the path is a broken link. Only the first is recorded, and the
    token itself never is (it might be valid tomorrow, and audit_log is
    append-only)."""

    def _denials(self):
        from doom.models import AuditLog

        return db.session.execute(
            db.select(AuditLog).where(
                AuditLog.action == "access_denied", AuditLog.object_type == "share"
            )
        ).scalars().all()

    def test_well_formed_miss_is_recorded_without_the_token(self, client):
        token = new_share_token()
        assert open_share(client, token).status_code == 404

        rows = self._denials()
        assert len(rows) == 1
        assert rows[0].object_id == token[:12] + "…"
        assert token not in (rows[0].object_id or "")
        assert token not in (rows[0].detail or "")

    def test_revoked_token_is_a_recorded_miss(self, client, alice_item):
        """Unsharing must look like a miss from outside, and a miss is logged."""
        token = _share(alice_item)
        alice_item.visibility = "private"
        db.session.commit()

        assert open_share(client, token).status_code == 404
        assert len(self._denials()) == 1

    def test_garbage_is_a_404_and_not_recorded(self, client):
        """A code this application could not have issued is refused by shape.

        It never reaches the lookup, so it is neither a database round trip
        nor an audit row - and because the form rejects it rather than the
        router, the answer is 400 where it used to be a 404. Both say "no"
        without saying whether anything is there.
        """
        for junk in ("garbage", "x" * 42, "x" * 44, "has space" + "a" * 34, "a" * 43 + "/extra"):
            assert open_share(client, junk).status_code == 400
        assert self._denials() == []

    def test_a_valid_token_is_not_a_miss(self, client, alice_item):
        token = _share(alice_item)
        assert open_share(client, token).status_code == 200
        assert self._denials() == []
