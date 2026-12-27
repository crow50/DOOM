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
    """Label mode (D-72): ticks are written into each list, and pick-mode.js shows them only
    while picking. The server side is the markup the script needs and the sheet address."""

    def test_the_locations_page_has_boxes_a_button_and_a_bar(self, client, alice, alice_bin):
        login(client, "alice")
        text = client.get("/locations/").get_data(as_text=True)
        assert re.search(rf'name="location" value="{alice_bin.id}"[^>]*form="label-bar"', text)
        assert 'data-pick-start="labels"' in text and ">Print labels<" in text
        assert re.search(r'<form id="label-bar"[^>]*action="/labels/sheet"[^>]*method="get"|'
                         r'<form id="label-bar"[^>]*method="get"[^>]*action="/labels/sheet"', text)
        assert "Print 0 labels" in text and "data-pick-cancel" in text
        assert "pick-mode.js" in text

    def test_the_label_bar_starts_hidden_and_there_is_no_print_everything_button(
        self, client, alice, alice_bin,
    ):
        login(client, "alice")
        text = client.get("/locations/").get_data(as_text=True)
        assert re.search(r'<form id="label-bar"[^>]*\bhidden\b', text)
        assert "everything inside" not in text.lower()

    def test_the_items_page_has_both_modes(self, client, alice, alice_item):
        login(client, "alice")
        text = client.get("/items/").get_data(as_text=True)
        assert 'data-pick-start="labels"' in text and 'data-pick-start="checkout"' in text
        assert 'id="label-bar"' in text and 'id="batch-checkout"' in text
        assert re.search(rf'name="item_id" value="{alice_item.id}"[^>]*form="batch-checkout"', text)

    def test_a_reader_gets_no_boxes_and_no_buttons(self, client, alice, alice_bin, alice_item):
        from doom.models import WorkspaceMember
        reader = make_user("reader")
        db.session.add(WorkspaceMember(
            workspace_id=workspace_id_for_user(alice.id), user_id=reader.id, role="read_only",
        ))
        db.session.commit()
        login(client, "reader")
        client.post("/workspaces/switch", data={"workspace_id": str(workspace_id_for_user(alice.id))})
        for path in ("/items/", "/locations/", f"/locations/{alice_bin.id}"):
            text = client.get(path).get_data(as_text=True)
            assert "data-pick-start" not in text, path
            assert 'class="batch-select"' not in text, path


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
        assert 'data-pick-start="labels"' in text and 'id="label-bar"' in text

        sheet = client.post(
            "/labels/sheet", data={"location": str(child.id), "item_id": str(alice_item.id)},
        ).get_data(as_text=True)
        assert "2 labels queued" in sheet
        # What label mode's bar submits: a GET with the same two names.
        sheet = client.get(
            f"/labels/sheet?location={child.id}&item_id={alice_item.id}",
        ).get_data(as_text=True)
        assert "2 labels queued" in sheet

    def test_a_page_with_only_places_offers_labels_but_no_checkout(self, client, alice, alice_bin):
        db.session.add(Location(owner_id=alice.id, kind="bin", name="Small box", depth=1, parent_id=alice_bin.id))
        db.session.commit()
        login(client, "alice")

        text = client.get(f"/locations/{alice_bin.id}").get_data(as_text=True)

        assert 'data-pick-start="labels"' in text
        assert 'data-pick-start="checkout"' not in text
        assert "Check out ticked" not in text


class TestSharingFromTheSheet:
    def _pick(self, *nodes):
        for node in nodes:
            _label(node)
        return {
            "location": [str(n.id) for n in nodes if isinstance(n, Location)],
            "item": [str(n.id) for n in nodes if isinstance(n, Item)],
        }

    def test_the_warning_has_a_form_to_turn_sharing_on_here(self, client, alice, alice_bin, alice_item):
        login(client, "alice")
        text = client.get(
            f"/labels/sheet?location={alice_bin.id}&item={alice_item.id}"
        ).get_data(as_text=True)
        assert "2 of these are not shared" in text
        assert 'action="/labels/sheet/share"' in text
        assert "Turn sharing on for 2 labels" in text
        assert 'type="password"' in text

    def test_a_sheet_of_shared_labels_has_no_form(self, client, alice, alice_bin):
        alice_bin.visibility = "shared"
        _label(alice_bin)
        login(client, "alice")
        text = client.get(f"/labels/sheet?location={alice_bin.id}").get_data(as_text=True)
        assert "/labels/sheet/share" not in text

    def test_it_turns_sharing_on_for_the_unshared_ones_and_comes_back_to_the_sheet(
        self, client, alice, alice_bin, alice_item,
    ):
        login(client, "alice")
        picked = self._pick(alice_bin, alice_item)

        response = client.post(
            "/labels/sheet/share",
            data={**picked, "current_password": "a-long-enough-passphrase", "back": "/items/"},
        )

        assert response.status_code == 302
        assert response.headers["Location"].startswith("/labels/sheet?")
        assert f"location={alice_bin.id}" in response.headers["Location"]
        assert "back=/items/" in response.headers["Location"]
        db.session.refresh(alice_bin)
        db.session.refresh(alice_item)
        assert alice_bin.is_shared and alice_item.is_shared
        rows = db.session.scalars(
            db.select(AuditLog).where(AuditLog.action == "share_updated")
        ).all()
        assert len(rows) == 2 and all("label sheet" in r.detail for r in rows)

        page = client.get(response.headers["Location"], follow_redirects=False).get_data(as_text=True)
        assert "Sharing is on for 2 labels" in page
        assert "not shared" not in page
        assert 'href="/items/"' in page      # Back to DOOM goes where the person started

    def test_a_wrong_password_changes_nothing(self, client, alice, alice_bin):
        login(client, "alice")
        picked = self._pick(alice_bin)

        response = client.post(
            "/labels/sheet/share", data={**picked, "current_password": "not the password"},
            follow_redirects=True,
        )

        assert "not your password" in response.get_data(as_text=True)
        db.session.refresh(alice_bin)
        assert not alice_bin.is_shared
        assert db.session.scalars(
            db.select(AuditLog).where(AuditLog.action == "share_enable_denied")
        ).all()

    def test_an_already_shared_label_keeps_its_pin_and_expiry(self, client, alice, alice_bin, alice_item):
        from datetime import timedelta
        from doom.models import utcnow
        from doom.security.passwords import hash_share_pin
        alice_bin.visibility = "shared"
        alice_bin.share_pin_hash = hash_share_pin("12345678")
        alice_bin.share_expires_at = utcnow() + timedelta(days=3)
        expires = alice_bin.share_expires_at
        db.session.commit()
        login(client, "alice")
        picked = self._pick(alice_bin, alice_item)

        client.post("/labels/sheet/share", data={**picked, "current_password": "a-long-enough-passphrase"})

        db.session.refresh(alice_bin)
        db.session.refresh(alice_item)
        assert alice_bin.share_pin_hash and alice_bin.share_expires_at == expires
        assert alice_item.is_shared

    def test_someone_elses_label_is_a_404_and_nothing_is_shared(self, client, alice, alice_bin, bob):
        theirs = Item(owner_id=bob.id, name="Bob's", quantity=1)
        db.session.add(theirs)
        db.session.commit()
        login(client, "alice")
        picked = self._pick(alice_bin)

        response = client.post("/labels/sheet/share", data={
            "location": picked["location"], "item": [str(theirs.id)],
            "current_password": "a-long-enough-passphrase",
        })

        assert response.status_code == 404
        db.session.refresh(alice_bin)
        assert not alice_bin.is_shared

    def test_a_signed_out_visitor_cannot_use_it(self, client, alice, alice_bin):
        picked = self._pick(alice_bin)
        response = client.post("/labels/sheet/share", data={**picked, "current_password": "x"})
        assert response.status_code in (302, 401)
        db.session.refresh(alice_bin)
        assert not alice_bin.is_shared

    def test_a_back_address_off_this_site_is_not_followed(self, client, alice, alice_bin):
        login(client, "alice")
        picked = self._pick(alice_bin)
        response = client.post("/labels/sheet/share", data={
            **picked, "current_password": "a-long-enough-passphrase", "back": "https://evil.example/",
        })
        assert "evil.example" not in response.headers["Location"]


class TestNotSignedInAtThisAddress:
    """A label opens the app only where the person is signed in. A phone signed in at one
    address and scanning a label that points at another is a stranger there (#294)."""

    def test_the_failed_code_says_where_to_sign_in(self, client, alice, alice_bin):
        _label(alice_bin)
        response = open_share(client, alice_bin.share_token)
        text = response.get_data(as_text=True)
        assert response.status_code == 404
        assert "did not work" in text
        assert "not signed in at" in text and 'href="/login"' in text

    def test_a_signed_in_person_is_not_told_that(self, client, alice, bob, alice_bin):
        _label(alice_bin)
        login(client, "bob")
        text = open_share(client, alice_bin.share_token).get_data(as_text=True)
        assert "not signed in at" not in text

    def test_the_pin_page_says_it_too(self, client, alice, alice_bin):
        from doom.security.passwords import hash_share_pin
        alice_bin.visibility = "shared"
        alice_bin.share_pin_hash = hash_share_pin("12345678")
        _label(alice_bin)
        text = open_share(client, alice_bin.share_token).get_data(as_text=True)
        assert "PIN required" in text and "not signed in at" in text
