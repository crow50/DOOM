"""A form sent after the session ended (#214).

The suite runs with CSRF off so forms can be driven directly, so these build
an application with it on, as test_asvs_l1_closure does for V3.5.1.
"""

from __future__ import annotations

import os
import re
from urllib.parse import parse_qs, urlparse

import pytest
from sqlalchemy import func, select

from doom import create_app
from doom.config import TestConfig
from doom.extensions import db
from doom.models import Location

# "Ours" is whatever PUBLIC_BASE_URL says: it differs between a local run and CI.
ORIGIN = os.environ["PUBLIC_BASE_URL"].rstrip("/")
TOKEN = re.compile(r'name="csrf_token" type="hidden" value="([^"]+)"|value="([^"]+)" name="csrf_token"')


class CsrfConfig(TestConfig):
    WTF_CSRF_ENABLED = True


@pytest.fixture(scope="module")
def guarded_app():
    return create_app(CsrfConfig)


@pytest.fixture
def guarded(guarded_app):
    with guarded_app.test_client() as client:
        yield client


def _token(html: str) -> str:
    match = TOKEN.search(html)
    assert match, "no csrf_token on the page"
    return match.group(1) or match.group(2)


def _sign_in(client):
    page = client.get("/login").get_data(as_text=True)
    response = client.post("/login", data={
        "csrf_token": _token(page),
        "username": "alice",
        "password": "a-long-enough-passphrase",
    })
    assert response.status_code in (302, 303)
    assert client.get("/locations/").status_code == 200


def _locations() -> int:
    return db.session.execute(select(func.count()).select_from(Location)).scalar_one()


class TestSessionEnded:
    def test_the_form_is_refused_and_the_person_is_sent_to_sign_in(self, guarded, alice):
        before = _locations()
        response = guarded.post(
            "/locations/new",
            data={"name": "Garage shelf"},
            headers={"Referer": f"{ORIGIN}/locations/new"},
        )

        assert response.status_code == 303
        target = urlparse(response.headers["Location"])
        assert target.path == "/login"
        assert parse_qs(target.query)["next"] == ["/locations/new"]
        assert _locations() == before

    def test_the_sign_in_page_says_why(self, guarded, alice):
        guarded.post("/locations/new", data={"name": "x"},
                     headers={"Referer": f"{ORIGIN}/locations/new"})
        page = guarded.get("/login?next=/locations/new").get_data(as_text=True)
        assert "Your session ended, so that was not saved." in page
        assert "could not be understood" not in page

    def test_signing_in_returns_to_the_form(self, guarded, alice):
        response = guarded.post("/locations/new", data={"name": "x"},
                                headers={"Referer": f"{ORIGIN}/locations/new"})
        login_page = guarded.get(response.headers["Location"]).get_data(as_text=True)
        assert 'name="next" value="/locations/new"' in login_page

        signed_in = guarded.post("/login", data={
            "csrf_token": _token(login_page),
            "next": "/locations/new",
            "username": "alice",
            "password": "a-long-enough-passphrase",
        })
        assert urlparse(signed_in.headers["Location"]).path == "/locations/new"

    @pytest.mark.parametrize("referer", [
        "https://evil.invalid/locations/new",
        "https://test.invalid.evil.invalid/x",
        None,
    ])
    def test_a_foreign_or_missing_referer_never_becomes_next(self, guarded, alice, referer):
        headers = {"Referer": referer} if referer else {}
        response = guarded.post("/locations/new", data={"name": "x"}, headers=headers)
        assert response.status_code == 303
        next_ = parse_qs(urlparse(response.headers["Location"]).query).get("next")
        assert next_ == ["/locations/"]

    def test_a_stale_sign_in_form_goes_back_to_sign_in_without_next(self, guarded, alice):
        response = guarded.post(
            "/login",
            data={"username": "alice", "password": "a-long-enough-passphrase"},
            headers={"Referer": f"{ORIGIN}/login"},
        )
        assert response.status_code == 303
        assert response.headers["Location"] == "/login"
        assert guarded.get("/locations/").status_code in (302, 303)

    def test_json_callers_still_get_a_plain_400(self, guarded):
        response = guarded.post("/locations/new", data={"name": "x"},
                                headers={"Accept": "application/json"})
        assert response.status_code == 400
        assert response.get_json()["error"] == "Bad request"


class TestStaleFormWhileSignedIn:
    def test_a_wrong_token_is_refused_with_a_way_back(self, guarded, alice):
        _sign_in(guarded)
        before = _locations()

        response = guarded.post(
            "/locations/new",
            data={"csrf_token": "not-the-token", "name": "Garage shelf"},
            headers={"Referer": f"{ORIGIN}/locations/new"},
        )

        assert response.status_code == 400
        page = response.get_data(as_text=True)
        assert "Form expired" in page
        assert 'href="/locations/new"' in page
        assert _locations() == before
