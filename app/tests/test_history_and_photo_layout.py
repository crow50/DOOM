"""History rows stay on one line (#369) and attachment captions span the box (#370)."""

from __future__ import annotations

import pathlib
import re

import doom
from conftest import audit, login
from doom import movements
from doom.extensions import db
from doom.models import Attachment
from test_roles import sign_in_as, world  # noqa: F401  (fixture)

CSS = (pathlib.Path(doom.__file__).parent / "static" / "css" / "doom.css").read_text()


def _attachment(owner, *, item=None, location=None, kind="photo", name="1798482306498.jpg",
                content_type="image/jpeg") -> Attachment:
    row = Attachment(
        owner_id=owner.id,
        item_id=item.id if item else None,
        location_id=location.id if location else None,
        kind=kind,
        stored_name=f"{name}.bin",
        original_name=name,
        content_type=content_type,
        byte_size=4,
        sha256="3" * 64,
    )
    db.session.add(row)
    db.session.commit()
    return row


class TestHistoryRowMarkupAndLayout:
    def test_item_and_location_history_rows_carry_time_body_and_actor(self, client, alice, alice_bin):
        item = movements.capture(alice.id, name="Basil seeds", location_id=alice_bin.id).item
        db.session.commit()
        login(client, "alice")

        for url in (f"/items/{item.id}", f"/locations/{alice_bin.id}"):
            html = client.get(url).get_data(as_text=True)
            row = re.search(r'<li class="tl tl-movement">(.*?)</li>', html, re.S)
            assert row, url
            body = row.group(1)
            assert 'class="tl-time"' in body
            assert 'class="tl-body"' in body
            assert 'class="tl-actor muted small"' in body and "by you" in body

    def test_anonymous_history_row_renders_actor_with_ip(self, client, alice, alice_item):
        audit("share_viewed", object_type="item", object_id=str(alice_item.id), ip="203.0.113.9")
        login(client, "alice")
        html = client.get(f"/items/{alice_item.id}").get_data(as_text=True)
        row = re.search(r'<li class="tl tl-audit tl-anon">(.*?)</li>', html, re.S)
        assert row
        assert "anonymous · 203.0.113.9" in row.group(1)

    def test_timeline_css_keeps_rows_on_one_line_without_12rem_floor(self):
        tl = re.search(r"\.tl \{([^}]*)\}", CSS).group(1)
        body = re.search(r"\.tl-body \{([^}]*)\}", CSS).group(1)
        time = re.search(r"\.tl-time \{([^}]*)\}", CSS).group(1)
        delta = re.search(r"\.tl-delta \{([^}]*)\}", CSS).group(1)
        assert "gap: 0.15rem" in tl
        assert "min-width: 0" in body and "min-width: 12rem" not in body
        assert "flex: none" in time and "white-space: nowrap" in time
        assert "white-space: nowrap" in delta
        phone_tl = re.search(r"@media \(max-width: 30rem\) \{\n  \.tl \{(.*?)\n\}", CSS, re.S)
        assert phone_tl and ".tl-body { flex-basis: 6rem; }" in phone_tl.group(1)


class TestPhotoGalleryMarkupAndLayout:
    def test_item_attachments_separate_filename_from_actions(self, client, alice, alice_item):
        cover = _attachment(alice, item=alice_item, name="1798482306498.jpg")
        second = _attachment(alice, item=alice_item, name="seed-packet-back.jpg")
        doc = _attachment(alice, item=alice_item, kind="document", name="growing-guide.pdf",
                          content_type="application/pdf")
        alice_item.primary_photo_id = cover.id
        db.session.commit()
        login(client, "alice")

        html = client.get(f"/items/{alice_item.id}").get_data(as_text=True)
        figures = re.findall(r'<figure class="gallery-item">(.*?)</figure>', html, re.S)
        assert len(figures) == 3

        cover_fig = next(f for f in figures if "1798482306498.jpg" in f)
        assert 'class="gallery-thumb"' in cover_fig
        assert '<span class="filename" title="1798482306498.jpg">1798482306498.jpg</span>' in cover_fig
        assert re.search(
            rf'<span class="gallery-actions">.*?<span class="badge">cover</span>.*?'
            rf'<a class="linkish danger" href="/files/{cover.id}/delete">remove</a>.*?</span>',
            cover_fig, re.S,
        )

        second_fig = next(f for f in figures if "seed-packet-back.jpg" in f)
        assert re.search(
            rf'<span class="gallery-actions">.*?action="/files/{second.id}/cover".*?make cover</button>.*?'
            rf'<a class="linkish danger" href="/files/{second.id}/delete">remove</a>.*?</span>',
            second_fig, re.S,
        )

        doc_fig = next(f for f in figures if "growing-guide.pdf" in f)
        assert 'class="gallery-thumb doc-tile"' in doc_fig
        assert re.search(
            rf'<span class="gallery-actions">.*?<a class="linkish danger" href="/files/{doc.id}/delete">remove</a>.*?</span>',
            doc_fig, re.S,
        )

    def test_location_photo_has_remove_action_and_no_cover_controls(self, client, alice, alice_bin):
        photo = _attachment(alice, location=alice_bin, name="bin-front.jpg")
        login(client, "alice")
        html = client.get(f"/locations/{alice_bin.id}").get_data(as_text=True)
        fig = re.search(r'<figure class="gallery-item">(.*?)</figure>', html, re.S).group(1)
        assert "make cover" not in fig and '<span class="badge">cover</span>' not in fig
        assert f'<a class="linkish danger" href="/files/{photo.id}/delete">remove</a>' in fig

    def test_read_only_member_sees_no_empty_actions_wrapper_on_documents(self, app, client, world):  # noqa: F811
        sign_in_as(client, world, "read_only")
        html = client.get(f"/items/{world['item'].id}").get_data(as_text=True)
        fig = re.search(r'<figure class="gallery-item">(.*?)</figure>', html, re.S).group(1)
        assert 'class="filename"' in fig
        assert 'class="gallery-actions"' not in fig

    def test_gallery_css_prevents_wrapping_actions_and_uses_horizontal_cards_on_phones(self):
        caption = re.search(r"\.gallery-item figcaption \{([^}]*)\}", CSS).group(1)
        actions = re.search(r"\.gallery-actions \{([^}]*)\}", CSS).group(1)
        action_items = re.search(r"\.gallery-actions \.badge, \.gallery-actions \.linkish \{([^}]*)\}", CSS).group(1)
        assert "flex-direction: column" in caption
        assert "justify-content: space-between" in actions
        assert "white-space: nowrap" in action_items
        assert "overflow-wrap: normal" in action_items
        assert "flex: none" in action_items
        assert re.search(
            r"@media \(max-width: 30rem\) \{\s*\.gallery \{ grid-template-columns: 1fr;[^}]*\}\s*"
            r"\.gallery-item \{\s*display: grid; grid-template-columns: 5\.5rem minmax\(0, 1fr\);",
            CSS, re.S,
        )
        coarse = re.search(r"@media \(pointer: coarse\) \{(.*?)\n\}", CSS, re.S)
        assert coarse and ".gallery-actions .linkish { display: inline-flex; align-items: center; }" in coarse.group(1)
