"""Rate limits as a signed-in person meets them.

``TestConfig`` turns the limiter off, so these tests build a second app with it
on and counting in memory.
"""

from __future__ import annotations

import re

import pytest
from conftest import IsolatedClient, login

from doom import create_app
from doom.config import TestConfig
from doom.extensions import db, limiter
from doom.models import Attachment, Item

#: The most items one list page shows, and so the most thumbnails it asks for.
LIST_PAGE_ITEMS = 200


class LimitedConfig(TestConfig):
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = "memory://"


@pytest.fixture
def limited_app(app, tmp_path):
    limited = create_app(LimitedConfig)
    limited.config["UPLOAD_DIR"] = str(tmp_path)
    limited.test_client_class = IsolatedClient

    yield limited

    # The limiter is one object shared by every app in this process, so it has
    # to be switched off again or later tests inherit this one's limits.
    limiter.enabled = False


@pytest.fixture
def limited_client(limited_app):
    return limited_app.test_client()


def make_photo_items(owner, upload_dir, count: int) -> None:
    """Items that each carry a photo whose thumbnail really is on disk."""
    (upload_dir / "thumb.jpg").write_bytes(b"\xff\xd8\xff\xd9")
    for index in range(count):
        item = Item(owner_id=owner.id, name=f"Thing {index:03d}", quantity=1)
        db.session.add(item)
        db.session.flush()
        db.session.add(
            Attachment(
                owner_id=owner.id, item_id=item.id, kind="photo",
                stored_name="photo.jpg", thumbnail_name="thumb.jpg",
                original_name="photo.jpg", content_type="image/jpeg",
                byte_size=4, sha256="a" * 64,
            )
        )
    db.session.commit()


class TestThumbnailsSurviveBrowsing:
    def test_ten_list_views_load_every_thumbnail(self, limited_client, alice, tmp_path):
        """Thumbnails are never cached, so each view fetches all of them again (#124)."""
        make_photo_items(alice, tmp_path, LIST_PAGE_ITEMS)
        login(limited_client, "alice")

        for view in range(10):
            page = limited_client.get("/items/")
            urls = re.findall(r"/files/[0-9a-f-]+/thumb", page.get_data(as_text=True))
            assert len(urls) == LIST_PAGE_ITEMS

            refused = [
                status for url in urls
                if (status := limited_client.get(url).status_code) != 200
            ]
            assert refused == [], f"list view {view + 1}"

    def test_thumbnails_are_still_limited_just_higher(self, limited_client, alice, tmp_path):
        make_photo_items(alice, tmp_path, 1)
        login(limited_client, "alice")
        page = limited_client.get("/items/").get_data(as_text=True)
        url = re.search(r"/files/[0-9a-f-]+/thumb", page).group()

        response = limited_client.get(url)

        assert response.headers["X-RateLimit-Limit"] == "5000"

    def test_anonymous_thumbnail_requests_are_limited_too(self, limited_client):
        response = limited_client.get("/files/00000000-0000-0000-0000-000000000000/thumb")

        assert response.status_code == 302
        assert response.headers["X-RateLimit-Limit"] == "5000"


class TestOtherLimitsAreUnchanged:
    def test_sign_in(self, limited_client, alice):
        response = login(limited_client, "alice")

        assert response.headers["X-RateLimit-Limit"] == "10"

    def test_writes(self, limited_client, alice, alice_item):
        login(limited_client, "alice")

        response = limited_client.post(f"/items/{alice_item.id}/adjust", data={"delta": "1"})

        assert response.headers["X-RateLimit-Limit"] == "120"

    def test_everything_without_a_limit_of_its_own(self, limited_client, alice):
        login(limited_client, "alice")

        assert limited_client.get("/items/").headers["X-RateLimit-Limit"] == "600"
