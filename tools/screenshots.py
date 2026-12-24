"""Review screenshots, not tests: a fixed set of pages at a phone and a desktop size.

    pip install --require-hashes -r smoke/requirements.txt && python -m playwright install chromium   # once
    PREVIEW_PORT=8444 python tools/screenshots.py --fresh     # make preview-down, make preview, then capture
    make preview-down

Without --fresh it uses a preview that is already up (--base-url, default https://localhost:$PREVIEW_PORT). Port
8444 by default, because the live stack's Caddy holds 8443. Writes screenshots/latest/ (or --label NAME).
docs/screenshots.md says what is pinned and why two runs on a fresh preview give the same bytes.

It drives the preview's demo account, which `flask seed` makes with a fixed warehouse tree. The password is
random per preview and is read from the migrate container's log (or DOOM_DEMO_PASSWORD), never written anywhere.
It is a script, not a test: pytest does not collect it and CI does not run it.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from playwright.sync_api import Browser, Page, expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 6, 15, 14, 0, tzinfo=timezone.utc)
COMPOSE = ["docker", "compose", "-p", "doom-preview", "-f", "preview/compose.yml"]

VIEWPORTS = {
    "phone": {
        "viewport": {"width": 390, "height": 844},
        "device_scale_factor": 2,
        "is_mobile": True,
        "has_touch": True,
    },
    "desktop": {"viewport": {"width": 1280, "height": 800}, "device_scale_factor": 1},
}


@dataclass
class Shot:
    id: str
    what: str
    ready: str
    signed_in: bool
    run: Callable[[Page, str], None]


SHOTS: list[Shot] = []


def shot(id: str, what: str, ready: str, signed_in: bool = True):
    """Add the page below to the list, in order. `ready` is text that must show before the picture is taken."""

    def add(run: Callable[[Page, str], None]):
        SHOTS.append(Shot(id, what, ready, signed_in, run))
        return run

    return add


def go(path: str) -> Callable[[Page, str], None]:
    return lambda page, base: page.goto(base + path)


shot("home", "The landing page, signed out.", "Know what you have", False)(go("/"))
shot("sign-in", "The sign-in page.", "Sign in", False)(go("/login"))
shot("register", "The register page.", "Create", False)(go("/register"))
shot("locations", "Locations: the warehouse tree (Elm Street Yard, Workshop Store).", "Elm Street Yard")(
    go("/locations/"))


@shot("location", "One location (Tote A1) with its items and history.", "Cordless drill")
def _location(page, base):
    page.goto(base + "/locations/")
    page.get_by_role("link", name=re.compile(r"Tote A1")).first.click()


shot("items", "Items: every item, with where it is.", "Cordless drill")(go("/items/"))


@shot("item", "One item (Cordless drill): where it is, quantity, history, actions.", "Cordless drill")
def _item(page, base):
    page.goto(base + "/items/")
    page.get_by_role("link", name="Cordless drill").first.click()


shot("capture", "Quick capture: photo and a name, filed later.", "Capture")(go("/items/quick"))
shot("item-new", "The new item form.", "New item")(go("/items/new"))
shot("location-new", "The new location form.", "New location")(go("/locations/new"))
shot("search", "Search results for 'drill'.", "Cordless drill")(go("/search?q=drill"))
shot("account", "Account: profile, sessions, recent activity (build info and audit hash masked).",
     "About this build")(go("/account/"))
shot("activity", "Account > Activity: the audit trail.", "Activity")(go("/account/activity"))
shot("two-factor", "Account > two-factor sign-in, not set up.", "two-factor")(go("/account/two-factor"))
shot("not-found", "The not-found page, signed in.", "")(go("/no-such-page"))


def demo_password() -> str:
    if os.environ.get("DOOM_DEMO_PASSWORD"):
        return os.environ["DOOM_DEMO_PASSWORD"]
    logs = subprocess.run([*COMPOSE, "logs", "--no-color", "--no-log-prefix", "migrate"], cwd=ROOT, check=True,
                          capture_output=True, text=True).stdout
    found = re.search(r"[Pp]assword[^\n]*?:\s*(\S+)", logs)
    if not found:
        raise SystemExit("no demo password in the preview's migrate log; is the preview up and freshly seeded?")
    return found.group(1)


def masks(page: Page) -> list:
    """Whatever the build or the audit chain decides: the chain's head hash and the build block."""
    return [
        page.get_by_text(re.compile(r"^[0-9a-f]{64}$")),
        page.locator("section, div", has=page.get_by_role("heading", name="About this build")).last,
    ]


# The server stamps pages with the real time and shows the address a sign-in came from (the Docker bridge, whose
# subnet changes with each new stack). A mask would leave a box whose width follows the text and shift the pixels
# beside it, so both are rewritten instead: times to the run's fixed clock (same format), addresses to 192.0.2.1.
FIX_VOLATILE = """
(stamp) => {
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    node.nodeValue = node.nodeValue.replace(/\\d{4}-\\d{2}-\\d{2}( \\d{2}:\\d{2}(:\\d{2})?)?/g,
      (found) => stamp.slice(0, found.length))
      .replace(/\\b\\d{1,3}(\\.\\d{1,3}){3}\\b/g, '192.0.2.1');
  }
}
"""


def pin_places(page: Page) -> None:
    """The app lists places in no fixed order, so a place menu's first choice changes between runs. Pick one."""
    for menu in page.locator("select[name='location_id'], form[action$='/move'] select").all():
        option = menu.locator("option", has_text="Workshop Store")
        if menu.is_visible() and option.count():  # a menu folded away in a closed <details> cannot be set
            menu.select_option(option.first.get_attribute("value"))


def take(page: Page, base: str, step: Shot, path: Path) -> None:
    step.run(page, base)
    if step.ready:
        expect(page.get_by_text(re.compile(step.ready, re.I)).first, step.id).to_be_visible()
    page.evaluate("document.fonts.ready")
    pin_places(page)
    page.evaluate(FIX_VOLATILE, NOW.strftime("%Y-%m-%d %H:%M:%S"))
    page.screenshot(path=path, full_page=True, animations="disabled", caret="hide", mask=masks(page))


def new_context(browser: Browser, size: str, **extra):
    context = browser.new_context(locale="en-US", timezone_id="America/New_York", color_scheme="light",
                                  reduced_motion="reduce", service_workers="block",
                                  ignore_https_errors=True,  # the preview's certificate is self-signed
                                  **VIEWPORTS[size], **extra)
    page = context.new_page()
    page.clock.set_fixed_time(NOW)
    return context, page


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--label", default="latest", help="folder under screenshots/ (default: latest)")
    port = os.environ.get("PREVIEW_PORT", "8444")
    parser.add_argument("--base-url", default=f"https://localhost:{port}")
    parser.add_argument("--fresh", action="store_true", help="make preview-down, then make preview, first")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    if args.fresh:
        env = {**os.environ, "PREVIEW_PORT": port}
        subprocess.run(["make", "preview-down"], cwd=ROOT, check=True, env=env)
        subprocess.run(["make", "preview"], cwd=ROOT, check=True, env=env)
    password = demo_password()

    out = ROOT / "screenshots" / args.label
    shutil.rmtree(out, ignore_errors=True)
    names = {s.id: f"{i:02d}-{s.id}.png" for i, s in enumerate(SHOTS, 1)}
    for size in VIEWPORTS:
        (out / size).mkdir(parents=True)
    (out / "manifest.json").write_text(json.dumps({
        "app": "DOOM",
        "label": out.name,
        "clock": NOW.isoformat(),
        "viewports": {"phone": "390x844 at 2x, touch, full page", "desktop": "1280x800 at 1x, full page"},
        "shots": [{"file": names[s.id], "what": s.what, "signed_in": s.signed_in} for s in SHOTS],
    }, indent=2) + "\n")

    with sync_playwright() as p:
        # Hinting and subpixel text vary with how Chromium rasterises a tile; these make it the same every time.
        browser = p.chromium.launch(args=["--font-render-hinting=none", "--disable-lcd-text"])
        # Signed out first, at each size: nothing here changes the preview.
        for size in VIEWPORTS:
            context, page = new_context(browser, size)
            for step in (s for s in SHOTS if not s.signed_in):
                take(page, base, step, out / size / names[step.id])
            context.close()
        # One sign-in, shared by both sizes, so the audit trail the pages show is the same for each.
        context, page = new_context(browser, "desktop")
        page.goto(base + "/login")
        page.fill("#username", "demo")
        page.fill("#password", password)
        page.get_by_role("button", name="Sign in").click()
        page.wait_for_url(lambda url: "/login" not in url)
        state = context.storage_state()
        context.close()
        contexts = []
        for size in VIEWPORTS:
            context, page = new_context(browser, size, storage_state=state)
            contexts.append((context, page))
            for step in (s for s in SHOTS if s.signed_in):
                take(page, base, step, out / size / names[step.id])
        contexts[-1][1].goto(base + "/")
        contexts[-1][1].get_by_role("button", name="Sign out").click()
        for context, _ in contexts:
            context.close()
        browser.close()
    print(f"wrote {len(SHOTS)} shots x {len(VIEWPORTS)} viewports to {out}")


if __name__ == "__main__":
    main()
