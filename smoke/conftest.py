"""Fixtures for the browser smoke test.

It drives a real Chromium against a running instance (make preview by
default) at two sizes: a phone and a desktop. Every page fails the test if it
throws a script error or the browser refuses something under the CSP, because
both are invisible to the Flask test client and both have broken the app
before (#206).
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

import pytest
from playwright.sync_api import Browser, Page, sync_playwright

BASE_URL = os.environ.get("SMOKE_BASE_URL", "https://localhost:8443").rstrip("/")

VIEWPORTS = {
    "phone": {
        "viewport": {"width": 390, "height": 844},
        "device_scale_factor": 3,
        "is_mobile": True,
        "has_touch": True,
    },
    "desktop": {
        "viewport": {"width": 1280, "height": 800},
    },
}


@pytest.fixture(scope="session")
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


class Watched:
    """A page plus the problems the browser reported while it was open."""

    def __init__(self, page: Page):
        self.page = page
        OPEN_PAGES.append(page)
        self.problems: list[str] = []
        page.on("pageerror", lambda exc: self.problems.append(f"script error: {exc}"))
        page.on("console", self._console)

    def _console(self, msg) -> None:
        text = msg.text
        # CSP violations arrive as console errors that start "Refused to".
        if msg.type == "error" and ("Refused" in text or "Content Security Policy" in text):
            self.problems.append(f"CSP: {text}")

    def check(self) -> None:
        assert not self.problems, "\n".join(self.problems)


OPEN_CONTEXTS: list = []


def new_context(browser: Browser, size: str):
    """A fresh browser profile; closed after the test, once any screenshot is taken."""
    # The preview uses a self-signed certificate made for each run.
    context = browser.new_context(ignore_https_errors=True, **VIEWPORTS[size])
    OPEN_CONTEXTS.append(context)
    return context


SHOTS = Path(__file__).parent / "artifacts"
OPEN_PAGES: list[Page] = []


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """On a failure, keep a full-page screenshot of every page still open."""
    outcome = yield
    report = outcome.get_result()
    if report.when == "call" and report.failed:
        SHOTS.mkdir(exist_ok=True)
        for n, page in enumerate(OPEN_PAGES):
            try:
                page.screenshot(path=SHOTS / f"{item.name}-{n}.png", full_page=True)
            except Exception:  # a closed page has nothing to show
                pass


@pytest.fixture(params=sorted(VIEWPORTS))
def size(request) -> str:
    return request.param


@pytest.fixture
def owner(browser, size):
    """A signed-in owner, registered fresh for this run."""
    context = new_context(browser, size)
    watched = Watched(context.new_page())
    username = f"smoke{size}{secrets.token_hex(3)}"
    password = "smoke test " + secrets.token_urlsafe(12)

    watched.password = password        # the smoke steps that ask for it again (#7.5.3)
    page = watched.page
    page.goto(f"{BASE_URL}/register")
    page.fill("#username", username)
    page.fill("#password", password)
    page.fill("#confirm", password)
    page.get_by_role("button", name="Create account").click()
    # Registering signs you in (#90): no second trip through the sign-in page.
    page.wait_for_url(lambda url: "/register" not in url and "/login" not in url)

    yield watched
    for opened in OPEN_CONTEXTS:
        opened.close()
    OPEN_CONTEXTS.clear()
    OPEN_PAGES.clear()
