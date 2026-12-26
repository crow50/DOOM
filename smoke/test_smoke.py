"""The one path every owner takes, in a real browser, at phone and desktop size.

Register and sign in, file a location, capture an item with a photo into it,
share the item, open the share link signed out, then put a PIN on it and open
it again. Then look at the pages for the two things a phone showed and the
Flask test client never could: text too faint to read (#207) and a masthead
search squeezed to nothing (#208).
"""

from __future__ import annotations

import re
import secrets
import struct
import zlib

import pytest
from conftest import BASE_URL, Watched, new_context
from playwright.sync_api import TimeoutError as PlaywrightTimeout

# WCAG 2.2 AA for normal text.
MIN_CONTRAST = 4.5
# Below this the masthead search shows two or three letters of what is typed.
MIN_SEARCH_WIDTH = 120


def tiny_png() -> bytes:
    """A real 8x8 PNG, so the upload goes through the scanner and the image checks."""
    width = height = 8
    raw = b"".join(b"\x00" + bytes([200, 90, 40]) * width for _ in range(height))

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


# Contrast of every visible link and button against the colour actually behind
# it: the nearest ancestor with a non-transparent background.
CONTRAST_JS = """
(min) => {
  const parse = (c) => {
    const m = c.match(/rgba?\\(([^)]+)\\)/);
    if (!m) return null;
    const p = m[1].split(/[ ,\\/]+/).filter(Boolean).map(Number);
    return {r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1};
  };
  const lum = ({r, g, b}) => {
    const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  const behind = (el) => {
    for (let n = el; n; n = n.parentElement) {
      const bg = parse(getComputedStyle(n).backgroundColor);
      if (bg && bg.a > 0) return bg;
    }
    return parse(getComputedStyle(document.documentElement).backgroundColor)
        || {r: 255, g: 255, b: 255, a: 1};
  };
  const out = [];
  for (const el of document.querySelectorAll("a, button, input[type=submit]")) {
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    if (box.width < 2 || box.height < 2 || style.visibility === "hidden" || el.disabled) continue;
    const text = (el.innerText || el.value || "").trim();
    // An emoji-only control (the search button) draws in its own colours,
    // whatever CSS color says; its name comes from aria-label.
    if (!/[\\p{L}\\p{N}]/u.test(text)) continue;
    const fg = parse(style.color);
    const bg = behind(el);
    const a = lum(fg), b = lum(bg);
    const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    if (ratio < min) out.push(`${text.slice(0, 40)} (${ratio.toFixed(2)}:1, ${style.color} on rgb(${bg.r}, ${bg.g}, ${bg.b}))`);
  }
  return out;
}
"""


def open_shared(visitor: Watched, link: str) -> None:
    """Open a share link as a scan does and wait for the page it leads to."""
    visitor.page.goto(link)
    try:
        visitor.page.wait_for_url(re.compile(r"/t/v/"), timeout=10_000)
    except PlaywrightTimeout:
        pytest.fail(
            "the share link stayed on the opening page"
            + (": " + "; ".join(visitor.problems) if visitor.problems else "")
        )


def assert_readable(watched: Watched, what: str) -> None:
    faint = watched.page.evaluate(CONTRAST_JS, MIN_CONTRAST)
    assert not faint, f"{what}: links or buttons below {MIN_CONTRAST}:1 - " + "; ".join(faint)


def test_capture_share_and_open(browser, owner, size):
    page = owner.page
    stamp = secrets.token_hex(3)
    place = f"Smoke garage {stamp}"
    thing = f"Smoke drill {stamp}"

    # A location.
    page.goto(f"{BASE_URL}/locations/new")
    page.fill("#name", place)
    page.get_by_role("button", name="Save").click()
    page.wait_for_url(re.compile(r"/locations/[0-9a-f-]{36}$"))
    location_id = page.url.rsplit("/", 1)[1]
    # The heading carries a kind badge after the name.
    assert page.locator("h1").first.inner_text().strip().startswith(place)
    assert_readable(owner, "location page")

    # The masthead search keeps room to type on every size (#208).
    search = page.locator(".masthead-search input").first
    assert search.bounding_box()["width"] >= MIN_SEARCH_WIDTH, (
        f"masthead search is {search.bounding_box()['width']:.0f}px wide"
    )

    # Capture an item with a photo, filed in that location.
    page.goto(f"{BASE_URL}/items/quick")
    page.set_input_files(
        "#capture-file",
        files=[{"name": "drill.png", "mimeType": "image/png", "buffer": tiny_png()}],
    )
    page.fill("#name", thing)
    page.locator("details.capture-more summary").click()
    page.select_option("#location_id", value=location_id)
    if size == "phone":
        # Focusing a form control in Chromium's phone emulation can leave the
        # page zoomed, and a pointer click then lands beside the button. On a
        # phone the keyboard's Go key sends the form, so do that.
        page.locator("#name").press("Enter")
    else:
        page.get_by_role("button", name="Add item").click()
    page.wait_for_load_state()
    assert page.locator(".flash-success").filter(has_text=thing).count() == 1, (
        page.locator(".flashes").inner_text() if page.locator(".flashes").count() else page.content()[:2000]
    )

    # Its page, then sharing.
    page.goto(f"{BASE_URL}/items/")
    page.get_by_role("link", name=thing).first.click()
    page.wait_for_url(re.compile(r"/items/[0-9a-f-]{36}$"))
    assert_readable(owner, "item page")

    # Add a second photo from the item page. It uploads the moment it is
    # chosen, with no Upload click, and the page reloads with both (#47).
    page.locator("form[data-photo-add] input[data-photo-input]").first.set_input_files(
        files=[{"name": "front.png", "mimeType": "image/png", "buffer": tiny_png()}],
    )
    page.locator(".gallery-item").nth(1).wait_for()
    assert page.locator(".gallery-item").count() == 2

    page.get_by_role("link", name="Label & share").click()
    page.check("#enabled")
    # Turning a link on asks for the password again (CONTROL-7.5.3).
    page.fill("#current_password", owner.password)
    page.get_by_role("button", name="Save sharing").click()
    page.wait_for_load_state()
    assert_readable(owner, "label page")
    share_link = page.locator("p.break").first.inner_text().strip()
    assert "#" in share_link, share_link
    owner.check()

    # Opened signed out, in a fresh browser, as a scanned label is (#206).
    visitor = Watched(new_context(browser, size).new_page())
    open_shared(visitor, share_link)
    assert visitor.page.locator("h1").inner_text().strip() == thing
    assert_readable(visitor, "shared item")
    visitor.check()

    # Add a PIN; the same link now asks for it first.
    pin = f"{secrets.randbelow(10**6):06d}"
    page.fill("#pin", pin)
    page.get_by_role("button", name="Save sharing").click()
    page.wait_for_load_state()
    share_link = page.locator("p.break").first.inner_text().strip()
    owner.check()

    visitor = Watched(new_context(browser, size).new_page())
    open_shared(visitor, share_link)
    assert visitor.page.locator("h1").inner_text().strip() == "PIN required"
    visitor.page.fill("#pin", pin)
    visitor.page.get_by_role("button", name="Unlock").click()
    visitor.page.wait_for_load_state()
    assert visitor.page.locator("h1").inner_text().strip() == thing
    visitor.check()
