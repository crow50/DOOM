"""The signed-in home page (#46): what needs attention, recent activity, totals.

It reads only the workspace the person is acting in, shows a start-here page to a new
account, and is where signing in and the wordmark land.
"""

from __future__ import annotations

from datetime import timedelta

from conftest import login, make_user
from doom.extensions import db
from doom.models import Checkout, Item, Location, utcnow


def home(client):
    return client.get("/")


def test_signing_in_lands_on_the_home_page(client, alice):
    response = client.post("/login", data={"username": "alice", "password": "a-long-enough-passphrase"})

    assert response.status_code == 302 and response.headers["Location"].endswith("/")


def test_the_wordmark_page_is_a_dashboard_not_a_redirect(client, alice):
    login(client, "alice")

    response = home(client)

    assert response.status_code == 200 and b"Home" in response.data


def test_a_new_account_is_told_where_to_start_not_shown_zeroes(client, alice):
    login(client, "alice")

    page = home(client).data.decode()

    assert "Start here" in page and "Create a location" in page and "Needs attention" not in page


def test_the_tree_is_one_click_away(client, alice, alice_item):
    login(client, "alice")

    assert 'href="/locations/"' in home(client).data.decode()


class TestNeedsAttention:
    def test_overdue_unfiled_and_out_of_stock_items_are_listed(self, client, alice, alice_bin, alice_item):
        loose = Item(owner_id=alice.id, name="Loose screws", quantity=1)
        empty = Item(owner_id=alice.id, location_id=alice_bin.id, name="Empty tin", quantity=0)
        db.session.add_all([loose, empty])
        db.session.flush()
        db.session.add(Checkout(
            item_id=alice_item.id, holder_name="Sam", actor_id=alice.id,
            checked_out_at=utcnow() - timedelta(days=9), due_back_at=utcnow() - timedelta(days=2),
        ))
        db.session.commit()
        login(client, "alice")

        page = home(client).data.decode()

        assert "Overdue" in page and "Sam" in page and "Cordless drill" in page
        assert "Not filed anywhere (1)" in page and "Loose screws" in page
        assert "Out of stock (1)" in page and "Empty tin" in page

    def test_nothing_to_flag_says_so(self, client, alice, alice_item):
        login(client, "alice")

        assert "Nothing is overdue, unfiled or out of stock." in home(client).data.decode()

    def test_a_returned_or_not_yet_due_checkout_is_not_overdue(self, client, alice, alice_item):
        db.session.add_all([
            Checkout(item_id=alice_item.id, holder_name="Later", actor_id=alice.id,
                     checked_out_at=utcnow(), due_back_at=utcnow() + timedelta(days=3)),
            Checkout(item_id=alice_item.id, holder_name="Done", actor_id=alice.id,
                     checked_out_at=utcnow() - timedelta(days=9), due_back_at=utcnow() - timedelta(days=2),
                     returned_at=utcnow() - timedelta(days=1)),
        ])
        db.session.commit()
        login(client, "alice")

        assert "Overdue" not in home(client).data.decode()


class TestTotalsAndScoping:
    def test_totals_count_only_this_workspace(self, client, alice, bob, alice_bin, alice_item):
        db.session.add_all([
            Location(owner_id=bob.id, kind="bin", name="Bob's tote", depth=0),
            Item(owner_id=bob.id, name="Bob's saw", quantity=1),
            Item(owner_id=bob.id, name="Bob's hammer", quantity=1),
        ])
        db.session.commit()

        login(client, "alice")
        alice_page = home(client).data.decode()
        login(client, "bob")
        bob_page = home(client).data.decode()

        assert "Bob's saw" not in alice_page and "Bob's tote" not in alice_page
        assert "Cordless drill" not in bob_page and "Alice's tote" not in bob_page
        assert ">1</span><span class=\"stat-label\">Items" in alice_page
        assert ">2</span><span class=\"stat-label\">Items" in bob_page

    def test_a_trashed_item_is_not_counted_or_listed(self, client, alice, alice_item):
        login(client, "alice")
        client.post(f"/items/{alice_item.id}/delete")

        page = home(client).data.decode()

        assert f"/items/{alice_item.id}" not in page

    def test_shared_things_are_counted(self, client, alice, alice_item, alice_bin):
        alice_item.visibility = "shared"
        alice_bin.visibility = "shared"
        db.session.commit()
        login(client, "alice")

        assert ">2</span><span class=\"stat-label\">Shared by link" in home(client).data.decode()


class TestNoScriptNeeded:
    def test_the_page_has_no_scripts_or_inline_styles(self, client, alice, alice_item):
        login(client, "alice")

        page = home(client).data.decode()

        assert "<script" not in page and 'style="' not in page
