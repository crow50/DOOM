"""An on/off state is a word in a pill, and a heading after a form has room above it (#340)."""

from __future__ import annotations

import pathlib
import re

import doom
from conftest import login

CSS = (pathlib.Path(doom.__file__).parent / "static/css/doom.css").read_text()


def contrast(fg: str, bg: str) -> float:
    def lum(h: str) -> float:
        c = [int(h.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4)]
        c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
    hi, lo = sorted((lum(fg), lum(bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def token(name: str) -> str:
    return re.search(rf"--{re.escape(name)}:\s*(#[0-9a-fA-F]{{6}})", CSS).group(1)


def test_the_macro_says_on_or_off_in_words(app):
    render = app.jinja_env.from_string(
        '{% from "_macros.html" import state_badge %}{{ state_badge(a) }}|{{ state_badge(b) }}')
    on, off = render.render(a=True, b=False).split("|")
    assert 'class="state state-on">On<' in on
    assert 'class="state state-off">Off<' in off


def test_the_two_factor_page_shows_the_state_as_a_badge(app, client, alice):
    login(client, "alice")
    page = client.get("/account/two-factor").get_data(as_text=True)
    assert 'class="state state-off">Off<' in page
    assert "<strong>Off.</strong>" not in page


def test_the_badge_text_meets_the_contrast_floor_in_both_states():
    assert contrast(token("state-on-ink"), token("state-on-bg")) >= 4.53
    assert contrast(token("state-off-ink"), token("state-off-bg")) >= 4.53


def test_a_heading_after_a_form_has_a_gap_above_it():
    assert re.search(r"form \+ h2, form \+ h3 \{ margin-top: 1\.75rem; \}", CSS)
