"""A signed-in member who scans their own label lands on the item page (#276)."""

from __future__ import annotations

from conftest import login, open_share
from doom.extensions import db
from doom.models import AuditLog, Checkout, new_share_token
from doom.security.passwords import hash_share_pin


def _share(item, pin=None):
    item.visibility = "shared"
    item.share_token = new_share_token()
    if pin:
        item.share_pin_hash = hash_share_pin(pin)
    db.session.commit()
    return item.share_token


def test_a_signed_in_member_is_sent_to_the_item_page(client, alice, alice_item):
    token = _share(alice_item)
    login(client, "alice")
    response = open_share(client, token, follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["Location"].endswith(f"/items/{alice_item.id}")
    page = open_share(client, token).get_data(as_text=True)
    assert "Who has it?" in page and f"/items/{alice_item.id}/quick-checkout" in page


def test_they_skip_the_pin_and_no_public_view_is_recorded(client, alice, alice_item):
    token = _share(alice_item, pin="123456")
    login(client, "alice")
    response = open_share(client, token, follow_redirects=False)
    assert response.headers["Location"].endswith(f"/items/{alice_item.id}")
    assert AuditLog.query.filter_by(action="share_viewed").count() == 0


def test_an_existing_handle_also_lands_on_the_item_page(client, alice, alice_item):
    token = _share(alice_item)
    login(client, "alice")
    # A handle filed earlier in this browser's session (as before signing in).
    with client.session_transaction() as held:
        held["_share_handles"] = [["h" * 22, token]]
    response = client.get(f"/t/v/{'h' * 22}")
    assert response.status_code == 303
    assert response.headers["Location"].endswith(f"/items/{alice_item.id}")


def test_anonymous_visitors_still_get_the_public_page_and_the_pin(client, alice, alice_item):
    token = _share(alice_item, pin="123456")
    response = open_share(client, token)
    assert response.status_code == 200
    assert b"Who has it?" not in response.data and b"PIN" in response.data


def test_another_account_gets_the_public_page(client, alice, bob, alice_item):
    token = _share(alice_item)
    login(client, "bob")
    response = open_share(client, token)
    assert response.status_code == 200 and b"Who has it?" not in response.data
    assert b"Cordless drill" in response.data


def test_a_location_label_lands_on_the_location_page(client, alice, alice_bin):
    alice_bin.visibility = "shared"
    alice_bin.share_token = new_share_token()
    db.session.commit()
    login(client, "alice")
    response = open_share(client, alice_bin.share_token, follow_redirects=False)
    assert response.headers["Location"].endswith(f"/locations/{alice_bin.id}")


def test_who_has_it_checks_it_out_and_returns_to_the_item(client, alice, alice_item):
    login(client, "alice")
    response = client.post(f"/items/{alice_item.id}/quick-checkout",
                           data={"holder_name": "Sam", "next": f"/items/{alice_item.id}"})
    assert response.headers["Location"].endswith(f"/items/{alice_item.id}")
    assert Checkout.query.filter_by(item_id=alice_item.id, holder_name="Sam").count() == 1


def test_the_box_is_not_offered_when_none_is_available(client, alice, alice_item):
    login(client, "alice")
    for n in range(3):
        client.post(f"/items/{alice_item.id}/quick-checkout", data={"holder_name": f"H{n}"})
    assert "Who has it?" not in client.get(f"/items/{alice_item.id}").get_data(as_text=True)
