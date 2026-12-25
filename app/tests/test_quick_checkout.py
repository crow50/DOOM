"""Quick checkout from a list row, with remembered holders (#276).

It is the item page's checkout, so what is proved here is that the two share one
implementation (same audit record, same refusal when nothing is available), that
a holder is the only thing asked for, that suggestions come only from the
signed-in workspace, and that ``next`` cannot leave the site.
"""

from __future__ import annotations

from conftest import login
from doom.extensions import db
from doom.models import AuditLog, Checkout, Item, Location


def _item(owner, name="Cordless drill", qty=3):
    place = Location(owner_id=owner.id, kind="bin", name=f"{name} bin", depth=0)
    db.session.add(place)
    db.session.commit()
    item = Item(owner_id=owner.id, location_id=place.id, name=name, quantity=qty)
    db.session.add(item)
    db.session.commit()
    return item


def _open(item):
    db.session.expire_all()
    return Checkout.query.filter_by(item_id=item.id, returned_at=None).all()


def test_a_holder_is_enough(client, alice, alice_item):
    login(client, "alice")
    response = client.post(f"/items/{alice_item.id}/quick-checkout", data={"holder_name": "Sam"})
    assert response.status_code == 302
    (row,) = _open(alice_item)
    assert row.holder_name == "Sam" and row.quantity == 1
    assert row.from_location_id == alice_item.location_id


def test_it_writes_the_same_audit_record_as_the_item_page(client, alice, alice_item):
    login(client, "alice")
    client.post(f"/items/{alice_item.id}/quick-checkout", data={"holder_name": "Sam"})
    client.post(f"/items/{alice_item.id}/checkout",
                data={"holder_name": "Sam", "quantity": "1"})
    rows = AuditLog.query.filter_by(action="item_checked_out").all()
    assert len(rows) == 2
    assert {r.detail for r in rows} == {"1 to Sam"}
    assert {r.object_type for r in rows} == {"item"}


def test_a_blank_holder_checks_nothing_out(client, alice, alice_item):
    login(client, "alice")
    client.post(f"/items/{alice_item.id}/quick-checkout", data={"holder_name": "   "})
    assert _open(alice_item) == []


def test_nothing_available_is_refused_with_the_reason(client, alice):
    item = _item(alice, "Last drill", qty=1)
    login(client, "alice")
    client.post(f"/items/{item.id}/quick-checkout", data={"holder_name": "Sam"})
    response = client.post(f"/items/{item.id}/quick-checkout",
                           data={"holder_name": "Ann"}, follow_redirects=True)
    assert b"Only 0 of 1 available" in response.data
    assert len(_open(item)) == 1


def test_it_takes_the_row_lock_before_it_counts(client, alice, monkeypatch):
    """The last unit cannot go to two people: availability is counted under the same
    SELECT ... FOR UPDATE as the item page's checkout, not a second implementation."""
    from doom.blueprints import items as items_bp

    item = _item(alice, "Only drill", qty=1)
    calls = []
    real = items_bp.get_owned_for_update
    monkeypatch.setattr(items_bp, "get_owned_for_update",
                        lambda model, ident: calls.append((model, ident)) or real(model, ident))
    login(client, "alice")
    client.post(f"/items/{item.id}/quick-checkout", data={"holder_name": "Sam"})
    client.post(f"/items/{item.id}/quick-checkout", data={"holder_name": "Ann"})
    assert calls == [(Item, item.id), (Item, item.id)]
    assert sum(c.quantity for c in _open(item)) == 1


def test_another_accounts_item_is_a_404(client, alice, bob, alice_item):
    login(client, "bob")
    response = client.post(f"/items/{alice_item.id}/quick-checkout", data={"holder_name": "Sam"})
    assert response.status_code == 404
    assert _open(alice_item) == []


def test_suggestions_are_only_this_workspaces_holders(client, alice, bob, alice_item):
    other = _item(bob, "Bob's saw")
    db.session.add_all([
        Checkout(item_id=alice_item.id, actor_id=alice.id, holder_name="Sam Baker", quantity=1),
        Checkout(item_id=other.id, actor_id=bob.id, holder_name="Secret Holder", quantity=1),
    ])
    db.session.commit()
    login(client, "alice")
    for path in ("/items/", f"/items/{alice_item.id}", "/search?q=drill",
                 f"/locations/{alice_item.location_id}"):
        html = client.get(path).get_data(as_text=True)
        assert 'value="Sam Baker"' in html, path
        assert "Secret Holder" not in html, path
        assert 'id="holder-suggestions"' in html, path


def test_the_quick_action_is_on_lists_search_and_locations(client, alice, alice_item):
    login(client, "alice")
    for path in ("/items/", "/search?q=drill", f"/locations/{alice_item.location_id}"):
        html = client.get(path).get_data(as_text=True)
        assert f"/items/{alice_item.id}/quick-checkout" in html, path
        assert 'list="holder-suggestions"' in html, path


def test_it_lands_back_on_the_list_and_cannot_be_sent_elsewhere(client, alice, alice_item):
    login(client, "alice")
    ok = client.post(f"/items/{alice_item.id}/quick-checkout",
                     data={"holder_name": "Sam", "next": "/items/?q=drill"})
    assert ok.headers["Location"].endswith("/items/?q=drill")
    for bad in ("https://evil.example/", "//evil.example", "javascript:alert(1)"):
        r = client.post(f"/items/{alice_item.id}/quick-checkout",
                        data={"holder_name": "Sam", "next": bad})
        assert r.headers["Location"].endswith(f"/items/{alice_item.id}"), bad


def test_it_is_a_plain_post_form_with_the_token(client, alice, alice_item):
    login(client, "alice")
    html = client.get("/items/").get_data(as_text=True)
    assert 'name="csrf_token"' in html and "<details" in html and 'name="holder_name"' in html
