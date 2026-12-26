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


def test_a_panel_after_a_form_has_a_gap_above_it():
    assert re.search(r"form \+ \.policy, form \+ \.panel, form \+ \.panel-danger \{ margin-top: 1\.5rem; \}", CSS)


def test_controls_in_a_row_do_not_carry_the_stacked_top_margin():
    rule = re.search(r"([^{}]*\.search \.button[^{}]*)\{ margin-top: 0; \}", CSS)
    assert rule, "a row of controls must not inherit .button's margin-top"
    for selector in (".actions .button", ".page-head .button", ".search .button"):
        assert selector in rule.group(1)
    assert re.search(r"\.search \{[^}]*align-items: stretch", CSS), "the Search button must match the box's height"


def test_the_page_head_stacks_on_a_phone():
    assert re.search(r"@media \(max-width: 30rem\) \{\s*\.page-head \{ flex-direction: column", CSS)


def test_the_items_list_actions_are_an_actions_row(app, client, alice):
    login(client, "alice")
    page = client.get("/items/").get_data(as_text=True)
    head = page.split('<div class="page-head">', 1)[1].split("</div>", 1)[0]
    assert '<div class="actions">' in page.split('<div class="page-head">', 1)[1][:300]
    assert "Trash" in head


def test_stacked_panels_keep_a_gap_including_after_a_grid_of_panels():
    assert re.search(r"\.panel \+ \.panel, \.columns \+ \.panel \{ margin-top: 1\.25rem; \}", CSS)


def test_a_panel_head_balances_the_gaps_around_its_buttons():
    head = re.search(r"\.panel-head \{([^}]*)\}", CSS).group(1)
    assert "margin-bottom: 1rem" in head
    assert re.search(r"\.panel-head > h2 \{ margin: 0; \}", CSS), "the heading's own margin made the gap under it"


def test_the_last_child_of_a_panel_adds_no_bottom_margin_to_its_padding():
    assert re.search(r"\.panel > :last-child \{ margin-bottom: 0; \}", CSS)


def test_stacked_form_controls_share_one_gap():
    rule = re.search(r"\.stack-form \{([^}]*)\}", CSS).group(1)
    assert "display: grid" in rule and "gap: 0.5rem" in rule
    assert re.search(r"\.stack-form \.button \{ margin-top: 0; \}", CSS), "the button's stacked margin would add a second gap"


def test_a_note_under_a_button_is_on_its_own_line():
    assert re.search(r"\.form-note \{[^}]*display: block", CSS)


def test_a_button_that_cannot_be_used_looks_unavailable_in_a_checked_colour():
    rule = re.search(r"\.button:disabled, \.button:disabled:hover \{([^}]*)\}", CSS).group(1)
    assert "var(--surface-2)" in rule and "var(--ink-muted)" in rule and "dashed" in rule and "not-allowed" in rule


def test_the_members_role_form_is_a_stack_and_the_leave_note_is_plain(app, client, alice):
    login(client, "alice")
    page = client.get("/workspaces/").get_data(as_text=True)
    assert "You're the only owner. Make someone else an owner before you leave." in page
    assert "so you cannot leave" not in page
    assert re.search(r'<button class="button button-quiet" type="submit" disabled aria-describedby="leave-note">Leave this workspace', page)
    assert '<p class="form-note muted small" id="leave-note">' in page
