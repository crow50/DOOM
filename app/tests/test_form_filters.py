"""Blank optional fields are NULL, through WTForms filters (#106).

"Strip it, and store NULL if it is empty" used to be written inline at every view.
It is two filters on the fields now, so these pin the behaviour at the form and at
the routes that store the value.
"""

from __future__ import annotations

import pathlib
import re

import pytest
from conftest import login
from doom.extensions import db
from doom.forms import (
    CheckoutForm,
    DocLinkForm,
    ItemForm,
    LocationForm,
    MoveItemForm,
    ProfileForm,
    QuantityAdjustForm,
    QuickCaptureForm,
    ReturnForm,
    empty_to_none,
    strip,
)
from doom.models import Checkout, DocLink, Item, Location, User


class TestTheFilters:
    @pytest.mark.parametrize(
        ("raw", "stripped"),
        [("  a b \n", "a b"), ("", ""), ("   ", ""), (None, None), ("x", "x")],
    )
    def test_strip(self, raw, stripped):
        assert strip(raw) == stripped

    @pytest.mark.parametrize(
        ("raw", "kept"), [("", None), (None, None), ("x", "x"), ("0", "0")]
    )
    def test_empty_to_none(self, raw, kept):
        assert empty_to_none(raw) == kept


def bound(app, form_class, **data):
    with app.test_request_context(method="POST", data=data):
        form = form_class()
        form.validate()
        return form


OPTIONAL_FIELDS = [
    pytest.param(ItemForm, "name", {"quantity": "1"}, id="item-name"),
    pytest.param(ItemForm, "description", {"quantity": "1"}, id="item-description"),
    pytest.param(QuickCaptureForm, "name", {}, id="quick-name"),
    pytest.param(QuantityAdjustForm, "reason", {"delta": "1"}, id="adjust-reason"),
    pytest.param(MoveItemForm, "reason", {}, id="move-reason"),
    pytest.param(CheckoutForm, "note", {"holder_name": "Bob", "quantity": "1"}, id="checkout-note"),
    pytest.param(ReturnForm, "note", {}, id="return-note"),
    pytest.param(LocationForm, "address", {"name": "Yard", "kind": "site"}, id="location-address"),
    pytest.param(LocationForm, "notes", {"name": "Yard", "kind": "site"}, id="location-notes"),
    pytest.param(ProfileForm, "display_name", {}, id="profile-display-name"),
    pytest.param(ProfileForm, "email", {}, id="profile-email"),
    pytest.param(ProfileForm, "timezone", {}, id="profile-timezone"),
]


class TestOptionalFields:
    @pytest.mark.parametrize(("form_class", "field", "rest"), OPTIONAL_FIELDS)
    @pytest.mark.parametrize("blank", ["", "   ", "\t\n"])
    def test_blank_is_none_and_not_an_error(self, app, form_class, field, rest, blank):
        form = bound(app, form_class, **{**rest, field: blank})

        assert getattr(form, field).data is None
        assert not getattr(form, field).errors

    def test_padding_is_trimmed(self, app):
        assert bound(app, ItemForm, name="  Drill \n", quantity="1").name.data == "Drill"
        assert bound(app, ProfileForm, email=" a@example.com ").email.data == "a@example.com"

    def test_the_length_limit_counts_the_trimmed_value(self, app):
        from doom import validation as v

        at_limit = "n" * v.ITEM_NAME_MAX
        assert not bound(app, ItemForm, name=f"  {at_limit}  ", quantity="1").name.errors
        assert bound(app, ItemForm, name=at_limit + "n", quantity="1").name.errors


class TestRequiredFieldsOnlyStrip:
    def test_a_holder_is_trimmed(self, app):
        form = bound(app, CheckoutForm, holder_name="  Bob the builder ", quantity="1")
        assert form.holder_name.data == "Bob the builder"
        assert not form.holder_name.errors

    @pytest.mark.parametrize(
        ("form_class", "field", "rest"),
        [
            (CheckoutForm, "holder_name", {"quantity": "1"}),
            (LocationForm, "name", {"kind": "site"}),
            (DocLinkForm, "label", {"url": "https://example.com/"}),
        ],
    )
    def test_blank_is_still_refused_and_is_not_none_coerced_away(
        self, app, form_class, field, rest
    ):
        form = bound(app, form_class, **{**rest, field: "   "})

        assert getattr(form, field).errors, "a required field must still fail"

    def test_a_link_is_trimmed(self, app):
        form = bound(app, DocLinkForm, label=" Manual ", url=" https://example.com/m ")
        assert (form.label.data, form.url.data) == ("Manual", "https://example.com/m")


class TestPrefill:
    """Filters run on obj= data too. A None in the model must render as blank."""

    def test_an_item_with_no_description_renders_an_empty_field(self, app, alice, alice_item):
        assert alice_item.description is None
        with app.test_request_context():
            html = str(ItemForm(obj=alice_item).description())

        assert "None" not in html
        assert re.search(r">\s*</textarea>", html)

    def test_a_profile_with_nothing_set_renders_empty_fields(self, app, alice):
        with app.test_request_context():
            form = ProfileForm(obj=alice)
            html = str(form.display_name()) + str(form.email())

        assert "None" not in html
        assert form.display_name.data is None and form.email.data is None


class TestStoredAsNull:
    def test_location_with_spaces_for_address_and_notes(self, client, alice):
        login(client, "alice")
        client.post("/locations/new", data={
            "name": "  Back shed ", "kind": "site", "parent_id": "",
            "address": "   ", "notes": "",
        })

        location = db.session.query(Location).filter_by(owner_id=alice.id).one()
        assert (location.name, location.address, location.notes) == ("Back shed", None, None)

    def test_item_edit_clearing_the_description_stores_null(self, client, alice, alice_item):
        alice_item.description = "to be cleared"
        db.session.commit()
        login(client, "alice")

        client.post(f"/items/{alice_item.id}/edit", data={
            "name": "Cordless drill", "quantity": "3", "description": "   ",
            "location_id": str(alice_item.location_id), "barcode": "",
        })

        db.session.expire_all()
        assert db.session.get(Item, alice_item.id).description is None

    def test_a_checkout_holder_and_note_are_stored_trimmed_or_null(
        self, client, alice, alice_item
    ):
        login(client, "alice")
        client.post(f"/items/{alice_item.id}/checkout",
                    data={"holder_name": "  Bob ", "quantity": 1, "note": "  "})

        record = db.session.query(Checkout).filter_by(item_id=alice_item.id).one()
        assert (record.holder_name, record.note) == ("Bob", None)

    def test_a_link_label_is_stored_trimmed(self, client, alice, alice_item):
        login(client, "alice")
        client.post(f"/items/{alice_item.id}/links",
                    data={"label": " Manual ", "url": " https://example.com/m "})

        link = db.session.query(DocLink).filter_by(item_id=alice_item.id).one()
        assert (link.label, link.url) == ("Manual", "https://example.com/m")

    def test_profile_blank_fields_are_null_and_utc_timezone_still_saves(self, client, alice):
        alice.display_name, alice.timezone = "Al", "Europe/London"
        db.session.commit()
        login(client, "alice")

        response = client.post("/account/", data={
            "display_name": "  ", "email": "", "timezone": "", "current_password": "",
        })

        assert response.status_code == 302, response.data.decode()[:300]
        db.session.expire_all()
        user = db.session.get(User, alice.id)
        assert (user.display_name, user.email, user.timezone) == (None, None, None)


def test_no_view_still_strips_by_hand():
    """The acceptance line of #106: the blueprints hold no ``strip() or None``."""
    import doom

    root = pathlib.Path(doom.__file__).parent
    offenders = [
        f"{path.relative_to(root)}:{n}"
        for path in (root / "blueprints").rglob("*.py")
        for n, line in enumerate(path.read_text().splitlines(), 1)
        if re.search(r"strip\(\)\s*or\s*None", line)
    ]
    assert offenders == []
