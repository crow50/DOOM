"""A label opens the thing in the app for the people it belongs to (#294), and the
label pages say where their QR codes point (#303, #311)."""

from __future__ import annotations

import re

import pytest
from conftest import login, make_user, open_share
from doom.blueprints.labels import ensure_label
from doom.extensions import db
from doom.models import AuditLog, Item, Location, WorkspaceMember, new_share_token
from doom.workspaces import workspace_id_for_user


def _label(node):
    ensure_label(node)
    db.session.commit()
    return node


class TestSignedInOwner:
    def test_a_private_bin_opens_in_the_app(self, client, alice, alice_bin):
        _label(alice_bin)
        assert alice_bin.visibility == "private"
        login(client, "alice")

        response = open_share(client, alice_bin.share_token, follow_redirects=False)

        assert response.status_code == 303
        assert response.headers["Location"] == f"/locations/{alice_bin.id}"

    def test_the_short_code_works_in_any_case(self, client, alice, alice_bin):
        _label(alice_bin)
        login(client, "alice")

        for typed in (alice_bin.short_code, alice_bin.short_code.lower()):
            response = open_share(client, typed, follow_redirects=False)
            assert response.status_code == 303, typed
            assert response.headers["Location"] == f"/locations/{alice_bin.id}"

    def test_a_private_item_opens_its_own_page(self, client, alice, alice_item):
        _label(alice_item)
        login(client, "alice")

        response = open_share(client, alice_item.share_token, follow_redirects=False)

        assert response.headers["Location"] == f"/items/{alice_item.id}"

    def test_no_public_view_is_recorded(self, client, alice, alice_bin):
        _label(alice_bin)
        login(client, "alice")
        open_share(client, alice_bin.share_token)
        assert not db.session.scalars(
            db.select(AuditLog).where(AuditLog.action == "share_viewed")
        ).all()


class TestMemberOfAnotherWorkspace:
    def test_the_scan_switches_to_the_workspace_that_owns_the_label(self, client, alice, alice_bin):
        _label(alice_bin)
        bob = make_user("bob")
        db.session.add(WorkspaceMember(
            workspace_id=workspace_id_for_user(alice.id), user_id=bob.id, role="member",
        ))
        db.session.commit()
        login(client, "bob")
        assert client.get(f"/locations/{alice_bin.id}").status_code == 404      # his own workspace

        response = open_share(client, alice_bin.share_token, follow_redirects=False)

        assert response.status_code == 303
        assert client.get(response.headers["Location"]).status_code == 200      # now in hers
        row = db.session.scalars(
            db.select(AuditLog).where(AuditLog.action == "workspace_switched")
        ).one()
        assert "by scanning a label" in row.detail

    def test_someone_who_is_not_a_member_learns_nothing(self, client, alice, alice_bin, bob):
        _label(alice_bin)
        login(client, "bob")

        for code in (alice_bin.share_token, alice_bin.short_code):
            response = open_share(client, code, follow_redirects=False)
            assert response.status_code == 404
            text = response.get_data(as_text=True)
            assert "did not work" in text
            assert "Alice" not in text and alice_bin.name not in text

    def test_a_locked_out_member_is_not_switched(self, client, alice, alice_bin):
        from doom.models import utcnow
        _label(alice_bin)
        bob = make_user("bob")
        db.session.add(WorkspaceMember(
            workspace_id=workspace_id_for_user(alice.id), user_id=bob.id, role="member",
            locked_at=utcnow(),
        ))
        db.session.commit()
        login(client, "bob")

        assert open_share(client, alice_bin.share_token, follow_redirects=False).status_code == 404


class TestSignedOut:
    def test_a_private_label_still_leads_nowhere(self, client, alice, alice_bin):
        _label(alice_bin)
        assert open_share(client, alice_bin.share_token).status_code == 404

    def test_a_short_code_opens_nothing_for_a_visitor(self, client, alice, alice_bin):
        alice_bin.visibility = "shared"
        _label(alice_bin)

        response = open_share(client, alice_bin.short_code)

        assert response.status_code == 404
        assert "did not work" in response.get_data(as_text=True)

    def test_a_shared_label_still_shows_the_public_page(self, client, alice, alice_bin):
        alice_bin.visibility = "shared"
        _label(alice_bin)
        assert open_share(client, alice_bin.share_token).status_code == 200


class TestBaseUrlNotice:
    @pytest.fixture
    def page(self, client, alice, alice_bin):
        login(client, "alice")
        return lambda: client.get(f"/labels/location/{alice_bin.id}").get_data(as_text=True)

    def test_a_different_address_is_called_out(self, app, page, monkeypatch):
        # Pinned, not read from the environment: CI sets its own PUBLIC_BASE_URL.
        monkeypatch.setitem(app.config, "PUBLIC_BASE_URL", "https://labels.example")
        text = page()          # the test client reads "localhost"
        assert "Labels open <code>https://labels.example/t/</code>" in text
        assert "Labels point at" in text and "localhost" in text
        assert "make verify-public-reachability" in text

    def test_the_same_address_says_nothing(self, app, page, monkeypatch):
        monkeypatch.setitem(app.config, "PUBLIC_BASE_URL", "http://localhost")
        text = page()
        assert "Labels open <code>http://localhost/t/</code>" in text
        assert "Labels point at" not in text

    def test_a_default_port_does_not_count_as_different(self, app, page, monkeypatch):
        monkeypatch.setitem(app.config, "PUBLIC_BASE_URL", "http://localhost:80")
        assert "Labels point at" not in page()


class TestTheSheet:
    def test_it_says_which_labels_are_not_shared(self, client, alice, alice_bin, alice_item):
        alice_item.visibility = "shared"
        alice_item.share_token = new_share_token()
        db.session.commit()
        login(client, "alice")

        text = client.get(
            f"/labels/sheet?location={alice_bin.id}&item={alice_item.id}"
        ).get_data(as_text=True)

        assert "1 of these is not shared" in text
        assert "Alice&#39;s tote" in text or "Alice's tote" in text
        assert "Labels open" in text

    def test_ticked_items_post_a_sheet(self, client, alice, alice_item):
        login(client, "alice")

        response = client.post("/labels/sheet", data={"item_id": str(alice_item.id)})

        assert response.status_code == 200
        assert "1 label queued" in response.get_data(as_text=True)

    def test_someone_elses_item_cannot_be_put_on_a_sheet(self, client, alice, bob):
        theirs = Item(owner_id=bob.id, name="Bob's", quantity=1)
        db.session.add(theirs)
        db.session.commit()
        login(client, "alice")

        assert client.post("/labels/sheet", data={"item_id": str(theirs.id)}).status_code == 404

    def test_nothing_ticked_goes_back_with_a_message(self, client, alice):
        login(client, "alice")
        response = client.post("/labels/sheet", data={}, follow_redirects=True)
        assert "Select at least one" in response.get_data(as_text=True)


class TestPickingLabels:
    def test_the_locations_page_has_boxes_and_a_print_button(self, client, alice, alice_bin):
        login(client, "alice")
        text = client.get("/locations/").get_data(as_text=True)
        assert re.search(rf'name="location" value="{alice_bin.id}"[^>]*form="print-labels"', text)
        assert 'id="print-labels"' in text and "Print labels for ticked" in text

    def test_the_items_page_prints_the_boxes_it_already_has(self, client, alice, alice_item):
        login(client, "alice")
        text = client.get("/items/").get_data(as_text=True)
        assert re.search(r'formaction="/labels/sheet"', text)
        assert "Print labels for ticked" in text


class TestPickingOnALocationPage:
    def test_places_inside_can_be_ticked_and_printed_with_the_items(
        self, client, alice, alice_bin, alice_item,
    ):
        child = Location(owner_id=alice.id, kind="bin", name="Small box", depth=1, parent_id=alice_bin.id)
        db.session.add(child)
        db.session.commit()
        login(client, "alice")

        text = client.get(f"/locations/{alice_bin.id}").get_data(as_text=True)

        assert re.search(rf'name="location" value="{child.id}"[^>]*form="batch-checkout"', text)
        assert "Print labels for ticked" in text

        sheet = client.post(
            "/labels/sheet", data={"location": str(child.id), "item_id": str(alice_item.id)},
        ).get_data(as_text=True)
        assert "2 labels queued" in sheet

    def test_a_page_with_only_places_has_no_checkout_box(self, client, alice, alice_bin):
        db.session.add(Location(owner_id=alice.id, kind="bin", name="Small box", depth=1, parent_id=alice_bin.id))
        db.session.commit()
        login(client, "alice")

        text = client.get(f"/locations/{alice_bin.id}").get_data(as_text=True)

        assert "Print labels for ticked" in text
        assert "Check out ticked" not in text
