"""A list or an upload that stops at its cap says so (#131)."""

from __future__ import annotations

import io

import pytest
from conftest import login
from PIL import Image

from doom.extensions import db
from doom.models import Item, Location


def _items(owner, count: int, prefix: str = "Thing") -> None:
    db.session.add_all(
        Item(owner_id=owner.id, name=f"{prefix} {i:03d}", quantity=1)
        for i in range(count)
    )
    db.session.commit()


def _bins(owner, count: int, prefix: str = "Crate") -> None:
    db.session.add_all(
        Location(owner_id=owner.id, kind="bin", name=f"{prefix} {i:03d}", depth=0)
        for i in range(count)
    )
    db.session.commit()


def _page(client, url: str) -> str:
    """The page with its whitespace collapsed, so wrapping in a template is moot."""
    return " ".join(client.get(url).get_data(as_text=True).split())


class TestItemsList:
    def test_says_how_many_of_how_many_are_shown(self, client, alice):
        _items(alice, 201)
        login(client, "alice")
        assert "Showing 200 of 201 items." in _page(client, "/items/")

    def test_says_nothing_when_everything_fits(self, client, alice):
        _items(alice, 200)
        login(client, "alice")
        assert "Showing" not in _page(client, "/items/")

    def test_total_counts_only_what_the_filter_matched(self, client, alice, bob):
        _items(alice, 201, "Widget")
        _items(alice, 5, "Gadget")
        _items(bob, 7, "Widget")
        login(client, "alice")
        page = _page(client, "/items/?q=Widget")
        assert "Showing 200 of 201 items. Narrow the search" in page

    def test_does_not_suggest_a_search_that_would_drop_the_filter(self, client, alice):
        _items(alice, 201)
        login(client, "alice")
        page = _page(client, "/items/?unassigned=1")
        assert "Showing 200 of 201 items." in page
        assert "find the rest" not in page


class TestSearch:
    def test_says_when_item_results_stop_at_the_cap(self, client, alice):
        _items(alice, 101, "Widget")
        login(client, "alice")
        page = _page(client, "/search?q=Widget")
        assert "Showing 100 of 101 items, 0 locations." in page

    def test_says_when_location_results_stop_at_the_cap(self, client, alice):
        _bins(alice, 102)
        _items(alice, 1, "Crate opener")
        login(client, "alice")
        page = _page(client, "/search?q=Crate")
        assert "1 item, showing 100 of 102 locations." in page

    def test_short_terms_are_counted_too(self, client, alice):
        # Below the full-text threshold the query takes a different path.
        _items(alice, 101, "Ox")
        login(client, "alice")
        assert "Showing 100 of 101 items" in _page(client, "/search?q=Ox")

    def test_says_nothing_when_everything_fits(self, client, alice):
        _items(alice, 100, "Widget")
        login(client, "alice")
        page = _page(client, "/search?q=Widget")
        assert "100 items, 0 locations." in page
        assert "Showing" not in page and "showing" not in page


def _png(filename: str):
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), (120, 80, 40)).save(buffer, format="PNG")
    buffer.seek(0)
    return buffer, filename


def _not_an_image(filename: str):
    return io.BytesIO(b"#!/bin/sh\necho hello\n"), filename


def _post_files(client, url: str, files, **fields) -> str:
    response = client.post(
        url, data={**fields, "file": files},
        content_type="multipart/form-data", follow_redirects=True,
    )
    return " ".join(response.get_data(as_text=True).split())


@pytest.fixture
def clean_scan(monkeypatch):
    """Stand in for ClamAV, which the suite does not run."""
    monkeypatch.setattr("doom.security.av.scan", lambda *a, **k: None)


@pytest.mark.usefixtures("clean_scan")
class TestQuickCapture:
    def test_says_how_many_files_were_kept_and_dropped(self, client, alice):
        login(client, "alice")
        files = [_png(f"p{i}.png") for i in range(6)]
        page = _post_files(client, "/items/quick", files, name="Batch")
        assert "Captured Batch. Kept 5 file(s)." in page
        assert "Dropped 1: only the first 5 files are taken at once." in page

    def test_kept_is_what_was_stored(self, client, alice):
        login(client, "alice")
        files = [_not_an_image("x.png")] + [_png(f"p{i}.png") for i in range(6)]
        page = _post_files(client, "/items/quick", files, name="Batch")
        assert "Kept 4 file(s)." in page
        assert "Dropped 2:" in page

    def test_says_so_even_when_nothing_could_be_captured(self, client, alice):
        login(client, "alice")
        files = [_not_an_image(f"x{i}.png") for i in range(6)]
        page = _post_files(client, "/items/quick", files)
        assert "Captured" not in page
        assert "Dropped 1:" in page

    def test_says_nothing_about_a_upload_that_fits(self, client, alice):
        login(client, "alice")
        files = [_png(f"p{i}.png") for i in range(5)]
        page = _post_files(client, "/items/quick", files, name="Batch")
        assert "Captured Batch." in page
        assert "Dropped" not in page


@pytest.mark.usefixtures("clean_scan")
class TestUpload:
    def test_says_how_many_files_were_kept_and_dropped(self, client, alice_item):
        login(client, "alice")
        files = [_png(f"p{i}.png") for i in range(12)]
        page = _post_files(client, f"/files/upload/item/{alice_item.id}", files)
        assert "Uploaded 10 file(s)." in page
        assert "Dropped 2: only the first 10 files are taken at once." in page

    def test_says_so_even_when_nothing_was_stored(self, client, alice_item):
        login(client, "alice")
        files = [_not_an_image(f"x{i}.png") for i in range(11)]
        page = _post_files(client, f"/files/upload/item/{alice_item.id}", files)
        assert "Uploaded" not in page
        assert "Dropped 1:" in page

    def test_says_nothing_about_a_upload_that_fits(self, client, alice_item):
        login(client, "alice")
        files = [_png(f"p{i}.png") for i in range(10)]
        page = _post_files(client, f"/files/upload/item/{alice_item.id}", files)
        assert "Uploaded 10 file(s)." in page
        assert "Dropped" not in page


def _sheet_url(owner) -> str:
    """A label sheet asking for everything the owner has."""
    pairs = [
        f"{kind}={node.id}"
        for kind, model in (("location", Location), ("item", Item))
        for node in db.session.scalars(
            db.select(model).where(model.owner_id == owner.id)
        )
    ]
    return "/labels/sheet?" + "&".join(pairs)


class TestLabelSheet:
    def test_says_how_many_of_each_kind_were_left_off(self, client, alice):
        _bins(alice, 61)
        _items(alice, 62)
        login(client, "alice")
        page = _page(client, _sheet_url(alice))
        assert "Showing 60 of 61 locations; 1 left off." in page
        assert "Showing 60 of 62 items; 2 left off." in page

    def test_says_nothing_when_everything_fits(self, client, alice):
        _bins(alice, 1)
        _items(alice, 60)
        login(client, "alice")
        page = _page(client, _sheet_url(alice))
        assert "61 labels queued." in page
        assert "left off" not in page
