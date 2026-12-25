"""The checkouts page (#275): every open checkout, by holder, overdue first.

It reads, and each row returns through the item page's own return route, so what
is proved here is the grouping and ordering, that a return from the page is the
same operation (same audit record, row gone), and that one account never sees or
touches another's checkouts.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from conftest import login, make_user
from doom.extensions import db
from doom.models import AuditLog, Checkout, Item, Location, utcnow


def _item(owner, name, qty=5):
    location = Location(owner_id=owner.id, kind="bin", name=f"{name} bin", depth=0)
    db.session.add(location)
    db.session.commit()
    item = Item(owner_id=owner.id, location_id=location.id, name=name, quantity=qty)
    db.session.add(item)
    db.session.commit()
    return item


def _out(item, holder, *, qty=1, due=None, user=None, ago_days=1):
    row = Checkout(
        item_id=item.id, actor_id=item.owner_id, holder_name=holder, quantity=qty,
        from_location_id=item.location_id, due_back_at=due,
        checked_out_at=utcnow() - timedelta(days=ago_days),
    )
    db.session.add(row)
    db.session.commit()
    return row


def _page(client):
    response = client.get("/checkouts/")
    assert response.status_code == 200
    return response.get_data(as_text=True)


def test_an_empty_page_says_nothing_is_checked_out(client, alice):
    login(client, "alice")
    assert "Nothing is checked out" in _page(client)


def test_checkouts_are_grouped_by_holder(client, alice):
    drill, saw = _item(alice, "Drill"), _item(alice, "Saw")
    _out(drill, "Sam"), _out(saw, "Sam"), _out(saw, "Crew 2")
    login(client, "alice")
    html = _page(client)
    assert html.count("<h2>") == 2
    sam = html[html.index("Sam"):html.index("Crew 2")] if html.index("Sam") < html.index("Crew 2") else html[html.index("Sam"):]
    assert "Drill" in sam and "Saw" in sam
    assert "3 checked out to 2 holders" in html


def test_holders_are_grouped_by_the_text_as_stored(client, alice):
    drill = _item(alice, "Drill")
    _out(drill, "Sam"), _out(drill, "sam")
    login(client, "alice")
    assert "to 2 holders" in _page(client)


def test_overdue_comes_first_within_a_holder_and_overdue_holders_first(client, alice):
    drill, saw, tape = _item(alice, "Drill"), _item(alice, "Saw"), _item(alice, "Tape")
    past = utcnow() - timedelta(days=3)
    future = utcnow() + timedelta(days=3)
    _out(tape, "Zed", due=future)
    _out(drill, "Ann", due=future, ago_days=5)      # on time, out longest
    _out(saw, "Ann", due=past, ago_days=2)          # overdue, out more recently
    _out(drill, "Bea", due=past)
    login(client, "alice")
    html = _page(client)
    # Holders with something overdue come before Zed, who has nothing overdue,
    # and Ann (overdue since earlier than Bea's? both past) is listed before Zed.
    assert html.index("Zed") > html.index("Ann") and html.index("Zed") > html.index("Bea")
    # Inside Ann's group the overdue Saw is above the on-time Drill.
    ann = html[html.index("Ann"):html.index("Zed")]
    assert ann.index("Saw") < ann.index("Drill")
    assert "overdue" in html


def test_a_return_from_the_page_is_the_item_page_return(client, alice):
    drill = _item(alice, "Drill")
    row = _out(drill, "Sam")
    row_id, item_id = row.id, drill.id
    login(client, "alice")
    response = client.post(
        f"/items/{item_id}/return/{row_id}", data={"next": "checkouts"},
    )
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/checkouts/")
    db.session.expire_all()
    assert db.session.get(Checkout, row_id).returned_at is not None
    assert AuditLog.query.filter_by(action="item_returned").count() == 1
    assert "Nothing is checked out" in _page(client)


def test_the_page_return_form_posts_to_the_item_route(client, alice):
    drill = _item(alice, "Drill")
    row = _out(drill, "Sam")
    login(client, "alice")
    html = _page(client)
    assert f"/items/{drill.id}/return/{row.id}" in html
    assert 'name="next" value="checkouts"' in html


def test_next_cannot_send_the_person_anywhere_else(client, alice):
    drill = _item(alice, "Drill")
    row = _out(drill, "Sam")
    login(client, "alice")
    response = client.post(
        f"/items/{drill.id}/return/{row.id}", data={"next": "https://evil.example/"},
    )
    assert response.headers["Location"].endswith(f"/items/{drill.id}")


def test_another_account_never_sees_these_checkouts(client, alice, bob):
    _out(_item(alice, "Drill"), "Sam")
    login(client, "bob")
    html = _page(client)
    assert "Sam" not in html and "Drill" not in html
    assert "Nothing is checked out" in html


def test_guessing_a_checkout_id_from_another_account_returns_nothing(client, alice, bob):
    drill = _item(alice, "Drill")
    row = _out(drill, "Sam")
    row_id, item_id = row.id, drill.id
    login(client, "bob")
    response = client.post(f"/items/{item_id}/return/{row_id}", data={"next": "checkouts"})
    assert response.status_code == 404
    db.session.expire_all()
    assert db.session.get(Checkout, row_id).returned_at is None
    # And one of bob's own items with alice's checkout id is a 404 as well.
    mine = _item(bob, "Mine")
    response = client.post(f"/items/{mine.id}/return/{row_id}", data={"next": "checkouts"})
    assert response.status_code == 404
    db.session.expire_all()
    assert db.session.get(Checkout, row_id).returned_at is None


def test_it_works_without_javascript_and_is_one_click_from_the_nav(client, alice):
    drill = _item(alice, "Drill")
    _out(drill, "Sam")
    login(client, "alice")
    html = _page(client)
    assert 'method="post"' in html and "csrf_token" in html
    home = client.get("/items/").get_data(as_text=True)
    assert 'href="/checkouts/"' in home


def test_a_trashed_items_checkouts_are_not_listed(client, alice):
    drill = _item(alice, "Drill")
    _out(drill, "Sam")
    from doom.models import utcnow as now
    drill.deleted_at = now()
    db.session.commit()
    login(client, "alice")
    assert "Nothing is checked out" in _page(client)
