"""Error pages after a database error (#119)."""

from __future__ import annotations

import re
from unittest import mock

import pytest
from conftest import login
from werkzeug.exceptions import ServiceUnavailable

from doom import validation as v
from doom.extensions import db
from doom.models import Location


def view_fails(then=None):
    """Make the Locations page leave the session needing a rollback.

    A raised exception alone is not enough: it is the failed flush that stops
    the layout from reading the signed-in user.
    """

    def boom(*args, **kwargs):
        owner_id = db.session.scalar(db.select(Location.owner_id))
        db.session.add(Location(
            owner_id=owner_id, kind="bin", name="x",
            depth=v.LOCATION_DEPTH_MAX + 1,  # violates ck_locations_depth
        ))
        try:
            db.session.flush()
        except Exception:
            if then is None:
                raise
            raise then from None

    return mock.patch("doom.blueprints.locations.render_template", boom)


def assert_full_error_page(response, status: int) -> None:
    assert response.status_code == status
    assert b"<nav" in response.data  # the layout, not the template-free fallback
    assert re.search(rb"Error reference <code>\w+</code>", response.data)


def test_error_page_keeps_its_layout_after_a_failed_flush(client, alice_bin):
    login(client, "alice")

    with view_fails():
        response = client.get("/locations/")

    assert_full_error_page(response, 500)


def test_a_503_keeps_its_layout_after_a_failed_flush(client, alice_bin):
    login(client, "alice")

    with view_fails(then=ServiceUnavailable()):
        response = client.get("/locations/")

    assert_full_error_page(response, 503)


@pytest.mark.parametrize("then, status", [
    pytest.param(None, 500, id="unexpected"),
    pytest.param(ServiceUnavailable(), 503, id="http-5xx"),
])
def test_a_rollback_that_fails_still_gets_a_response(client, alice_bin, then, status):
    login(client, "alice")

    with view_fails(then), mock.patch.object(
        db.session, "rollback", side_effect=RuntimeError("database is gone")
    ):
        response = client.get("/locations/")

    assert response.status_code == status
    assert re.search(rb"Error reference <code>\w+</code>", response.data)
