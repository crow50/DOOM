"""Every page: unique element ids, and a label on every visible field (#216).

Two forms on one page that share a field name (Adjust count and Move both
have "reason") render the same id twice, so the second form's label focuses
the first form's field and a screen reader announces the wrong control.
"""

from __future__ import annotations

from collections import Counter
from html.parser import HTMLParser

import pytest

from conftest import login

FIELD_TAGS = {"input", "select", "textarea"}
UNLABELLED_TYPES = {"hidden", "submit", "button", "reset", "image"}


class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.label_for: set[str] = set()
        self.fields: list[dict] = []
        self._open_labels = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.append(a["id"])
        if tag == "label":
            self._open_labels += 1
            if a.get("for"):
                self.label_for.add(a["for"])
        if tag in FIELD_TAGS and a.get("type", "text") not in UNLABELLED_TYPES:
            a["_wrapped"] = self._open_labels > 0
            a["_tag"] = tag
            self.fields.append(a)

    def handle_endtag(self, tag):
        if tag == "label" and self._open_labels:
            self._open_labels -= 1


def _problems(html: str) -> list[str]:
    page = _Page()
    page.feed(html)
    problems = [f"id {i!r} appears {n} times"
                for i, n in Counter(page.ids).items() if n > 1]
    for field in page.fields:
        named = (
            field["_wrapped"]
            or field.get("aria-label")
            or field.get("aria-labelledby")
            or field.get("id") in page.label_for
        )
        if not named:
            problems.append(f"{field['_tag']} name={field.get('name')!r} has no label")
    return problems


@pytest.fixture
def signed_in(client, alice, alice_item):
    login(client, "alice")
    return client


def _pages(item, location):
    return [
        "/", "/account/", "/account/activity", "/account/password",
        "/account/two-factor", "/items/", "/items/?q=drill", "/items/new",
        "/items/quick", f"/items/{item.id}", f"/items/{item.id}/edit",
        f"/labels/item/{item.id}", "/labels/sheet", "/locations/", "/locations/new",
        f"/locations/{location.id}", f"/locations/{location.id}/edit",
        "/nfc/", "/search?q=drill",
    ]


def test_signed_in_pages(signed_in, alice_item, alice_bin):
    found = {}
    for path in _pages(alice_item, alice_bin):
        response = signed_in.get(path, follow_redirects=True)
        assert response.status_code == 200, path
        problems = _problems(response.get_data(as_text=True))
        if problems:
            found[path] = problems
    assert found == {}, "\n".join(f"{k}: {v}" for k, v in found.items())


@pytest.mark.parametrize("path", ["/login", "/register", "/t/"])
def test_signed_out_pages(client, path):
    response = client.get(path)
    assert response.status_code in (200, 404), path
    if response.status_code == 200:
        assert _problems(response.get_data(as_text=True)) == []
