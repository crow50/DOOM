"""The share PIN approval is an itsdangerous signature under its own salt (#116).

A visitor who enters the PIN is given an approval in their session cookie. It used
to be an HMAC keyed straight with SECRET_KEY, the key that also signs sessions,
separated only by a message prefix. It is now a Signer with the salt
"doom-share-pin", which derives a key of its own.
"""

from __future__ import annotations

import hashlib
import hmac

import pytest
from conftest import open_share, sync
from doom.blueprints import share
from doom.extensions import db
from doom.models import new_share_token
from doom.security.passwords import hash_share_pin
from itsdangerous import Signer


@pytest.fixture
def pinned(alice_item):
    alice_item.visibility = "shared"
    alice_item.share_token = new_share_token()
    alice_item.share_pin_hash = hash_share_pin("123456")
    db.session.commit()
    return alice_item


def approve(client, node) -> str:
    """Enter the PIN as a visitor; returns the handle URL."""
    handle = client.post("/t/", data={"token": node.share_token}).headers["Location"]
    assert b"Cordless drill" in client.post(handle, data={"pin": "123456"}).data
    return handle


def plant(client, node, approval: str) -> None:
    with client.session_transaction() as session:
        session[f"{share._PIN_OK}{node.id}"] = approval


def refused(client, node) -> bool:
    body = open_share(client, node.share_token).data
    return b'name="pin"' in body and b"Cordless drill" not in body


class TestTheSignature:
    def test_it_is_a_signer_under_its_own_salt_and_not_a_mac_under_the_secret(self, app, pinned):
        with app.test_request_context():
            approval = share._pin_approval(pinned)
            message = share._pin_message(pinned)

            assert share._PIN_SALT == "doom-share-pin"
            assert Signer(
                app.secret_key, salt="doom-share-pin", digest_method=hashlib.sha256
            ).verify_signature(message, approval)
            # What it used to be: HMAC-SHA256 straight under SECRET_KEY.
            old = hmac.new(
                app.secret_key.encode(),
                f"share-pin:{pinned.id}:{pinned.share_token}:{pinned.share_pin_hash}".encode(),
                hashlib.sha256,
            ).hexdigest()
            assert approval != old

    def test_it_does_not_contain_the_pin_hash_or_the_token(self, app, pinned):
        with app.test_request_context():
            approval = share._pin_approval(pinned)

        assert pinned.share_pin_hash not in approval and pinned.share_token not in approval

    @pytest.mark.parametrize("salt", [None, "doom-cookie-session-v2", "wtf-csrf-token", "doom-share-pin2"])
    def test_the_same_message_signed_under_another_salt_is_refused(self, app, client, pinned, salt):
        with app.test_request_context():
            kwargs = {"salt": salt} if salt else {}
            other = Signer(app.secret_key, digest_method=hashlib.sha256, **kwargs)
            forged = other.get_signature(share._pin_message(pinned)).decode()

        plant(client, pinned, forged)

        assert refused(client, pinned)


class TestBehaviourAroundIt:
    def test_a_correct_pin_is_remembered_for_the_next_visit(self, client, pinned):
        approve(client, pinned)
        sync()

        body = open_share(client, pinned.share_token).data

        assert b"Cordless drill" in body and b'name="pin"' not in body

    def test_an_approval_from_before_this_change_asks_for_the_pin_again(self, app, client, pinned):
        """The accepted cost: every visitor holding an old approval enters the PIN once more."""
        old = hmac.new(
            app.secret_key.encode(),
            f"share-pin:{pinned.id}:{pinned.share_token}:{pinned.share_pin_hash}".encode(),
            hashlib.sha256,
        ).hexdigest()
        plant(client, pinned, old)

        assert refused(client, pinned)

    @pytest.mark.parametrize("junk", ["", "x", "not base64 !!", "a" * 500])
    def test_junk_in_the_cookie_asks_for_the_pin(self, client, pinned, junk):
        plant(client, pinned, junk)

        assert refused(client, pinned)

    def test_an_approval_for_one_node_does_not_open_another(self, app, client, pinned, alice, alice_bin):
        from doom.models import Item

        other = Item(owner_id=alice.id, location_id=alice_bin.id, name="Saw", quantity=1,
                     visibility="shared", share_token=new_share_token(),
                     share_pin_hash=pinned.share_pin_hash)
        db.session.add(other)
        db.session.commit()
        with app.test_request_context():
            plant(client, other, share._pin_approval(pinned))

        assert b'name="pin"' in open_share(client, other.share_token).data
