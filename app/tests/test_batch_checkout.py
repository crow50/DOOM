"""Batch checkout: several items to one holder, all or nothing (#277)."""

from __future__ import annotations

import re
import threading
import uuid

from conftest import login
from doom.extensions import db
from doom.models import AuditLog, Checkout, Item, Location


def _items(owner, *specs):
    place = Location(owner_id=owner.id, kind="bin", name="Shed", depth=0)
    db.session.add(place)
    db.session.commit()
    made = []
    for name, qty in specs:
        item = Item(owner_id=owner.id, location_id=place.id, name=name, quantity=qty)
        db.session.add(item)
        made.append(item)
    db.session.commit()
    return made


def _batch(client, ids, holder="Crew 2", **extra):
    data = {"holder_name": holder, "item_id": [str(i) for i in ids], **extra}
    return client.post("/items/batch-checkout", data=data)


def _open(*items):
    db.session.expire_all()
    return Checkout.query.filter(
        Checkout.item_id.in_([i.id for i in items]), Checkout.returned_at.is_(None)
    ).all()


def test_a_batch_of_available_items_checks_all_out_under_one_holder(client, alice):
    drill, saw, tape = _items(alice, ("Drill", 2), ("Saw", 1), ("Tape", 4))
    login(client, "alice")
    response = _batch(client, [drill.id, saw.id, tape.id])
    assert response.status_code == 302
    rows = _open(drill, saw, tape)
    assert len(rows) == 3
    assert {r.holder_name for r in rows} == {"Crew 2"} and {r.quantity for r in rows} == {1}
    audits = AuditLog.query.filter_by(action="item_checked_out").all()
    assert len(audits) == 3 and {a.detail for a in audits} == {"1 to Crew 2"}


def test_one_unavailable_item_means_none_are_checked_out_and_it_is_named(client, alice):
    drill, saw = _items(alice, ("Drill", 2), ("Saw", 1))
    login(client, "alice")
    assert _batch(client, [saw.id], holder="Sam").status_code == 302   # the only saw is out
    response = _batch(client, [drill.id, saw.id], holder="Crew 2")
    assert response.status_code == 409
    html = response.get_data(as_text=True)
    assert "Nothing was checked out" in html
    assert "Saw" in html and "Only 0 of 1 available" in html
    assert "Drill" not in html            # the available one is not blamed
    assert _open(drill) == []
    assert AuditLog.query.filter_by(action="item_checked_out").count() == 1   # only Sam's


def _without_csrf(html):
    return re.sub(r'(name="csrf_token"[^>]*value=")[^"]*', r'\1', html)


def test_a_foreign_id_is_reported_exactly_like_a_missing_one(client, alice, bob):
    (mine,) = _items(alice, ("Drill", 2))
    (theirs,) = _items(bob, ("Bob's saw", 2))
    login(client, "alice")
    foreign = _batch(client, [mine.id, theirs.id])
    missing = _batch(client, [mine.id, uuid.uuid4()])
    assert foreign.status_code == missing.status_code == 409
    # The page carries a CSRF token that embeds the second it was made in, so two
    # requests either side of a second boundary differ in that value only.
    assert _without_csrf(foreign.get_data(as_text=True)) == _without_csrf(missing.get_data(as_text=True))
    assert "Bob" not in foreign.get_data(as_text=True)
    assert _open(mine, theirs) == []


def test_garbage_ids_and_an_empty_selection_are_refused_without_a_crash(client, alice):
    (drill,) = _items(alice, ("Drill", 2))
    login(client, "alice")
    assert _batch(client, ["not-a-uuid", drill.id]).status_code == 409
    assert _open(drill) == []
    empty = _batch(client, [], holder="Sam")
    assert empty.status_code == 302 and _open(drill) == []


def test_a_holder_is_required_and_the_batch_is_capped(client, alice):
    (drill,) = _items(alice, ("Drill", 2))
    login(client, "alice")
    assert _batch(client, [drill.id], holder="  ").status_code == 302
    assert _open(drill) == []
    too_many = [uuid.uuid4() for _ in range(51)]
    assert _batch(client, too_many).status_code == 302


def test_locks_are_taken_in_a_stable_order_whatever_order_they_were_sent(client, alice, monkeypatch):
    drill, saw, tape = _items(alice, ("Drill", 2), ("Saw", 2), ("Tape", 2))
    from doom.blueprints import items as items_bp
    seen = []
    real = items_bp.get_owned_for_update
    monkeypatch.setattr(items_bp, "get_owned_for_update",
                        lambda model, ident: seen.append(ident) or real(model, ident))
    login(client, "alice")
    ids = [drill.id, saw.id, tape.id]
    _batch(client, ids)
    first = list(seen)
    seen.clear()
    _batch(client, list(reversed(ids)))
    assert first == seen == sorted(ids)


def test_overlapping_batches_neither_deadlock_nor_oversell(app, alice):
    one, two = _items(alice, ("Last drill", 1), ("Last saw", 1))
    ids_a, ids_b = [one.id, two.id], [two.id, one.id]
    statuses = []

    def run(ids, holder):
        client = app.test_client()
        login(client, "alice")
        statuses.append(_batch(client, ids, holder=holder).status_code)

    threads = [threading.Thread(target=run, args=(ids_a, "A")),
               threading.Thread(target=run, args=(ids_b, "B"))]
    [t.start() for t in threads]
    [t.join(timeout=60) for t in threads]
    assert not any(t.is_alive() for t in threads), "the batches deadlocked"
    assert sorted(statuses) == [302, 409]            # one batch won, the other was refused whole
    assert len(_open(one, two)) == 2                 # never more than the stock: one holder has both


def test_the_lists_carry_the_selection_and_the_form(client, alice):
    (drill,) = _items(alice, ("Drill", 2))
    login(client, "alice")
    for path in ("/items/", f"/locations/{drill.location_id}"):
        html = client.get(path).get_data(as_text=True)
        assert f'value="{drill.id}"' in html and 'form="batch-checkout"' in html, path
        assert 'id="batch-checkout"' in html and "/items/batch-checkout" in html, path


def test_batch_checkout_needs_the_edit_role():
    # test_roles walks every route as every role; this pins the entry it checks.
    from doom.security import roles
    assert roles.ROUTE_ACCESS["items.batch_checkout"] == "edit"
