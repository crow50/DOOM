"""The theme is tokens, both themes keep every pair at 4.53:1, and the icons are one set (#343).

The ratios are computed from the colour tokens in doom.css, the dark set (the default) and the light set that
follows prefers-color-scheme. Add a pair to PAIRS when a new text-on-background combination appears.
Run ``python tests/test_theme_contrast.py`` to print every ratio (the pull request lists them).
"""

from __future__ import annotations

import pathlib
import re

import pytest

APP = pathlib.Path(__file__).resolve().parents[1] / "doom"
STATIC = APP / "static"
CSS = (STATIC / "css/doom.css").read_text()
TEXT_MIN = 4.53   # EJ's number, a little above WCAG AA
EDGE_MIN = 3.0    # a border, or a mark that is not text (WCAG 1.4.11)

BACKGROUNDS = ("bg", "surface", "surface-2")
KINDS = ("site", "zone", "shelf", "bin", "shared", "unfiled", "overdue", "plain")

# (foreground token, background tokens): text that is drawn on each background.
TEXT_PAIRS = (
    [(fg, bg) for fg in ("ink", "ink-muted", "accent", "accent-hover", "ok", "warn", "danger") for bg in BACKGROUNDS]
    + [("button-ink", "button-bg"), ("button-ink", "button-hover")]
    + [("danger", "danger-bg"), ("ink", "warn-bg"), ("ink-muted", "warn-bg"), ("ink", "anon-bg"), ("ink-muted", "anon-bg")]
    + [("state-on-ink", "state-on-bg"), ("state-off-ink", "state-off-bg")]
    + [(f"badge-{k}-ink", f"badge-{k}-bg") for k in KINDS]
)
# (mark token, background tokens): borders and rings, which need 3:1.
EDGE_PAIRS = (
    [(f"badge-{k}-line", bg) for k in KINDS for bg in ("bg", "surface")]
    + [("line-strong", bg) for bg in BACKGROUNDS]
    + [("accent-dim", bg) for bg in BACKGROUNDS]
    + [("state-off-line", "bg"), ("state-off-line", "surface")]
)


def _blocks():
    """Token values of the dark set, and the light set (the dark set with the light block laid over it)."""
    root = re.search(r":root \{(.*?)\n\}", CSS, re.S).group(1)
    light = re.search(r"@media \(prefers-color-scheme: light\) \{\s*:root \{(.*?)\n  \}", CSS, re.S).group(1)
    read = lambda block: dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\s*;", block))
    dark = read(root)
    return dark, {**dark, **read(light)}, read(light)


DARK, LIGHT, LIGHT_OWN = _blocks()
THEMES = {"dark": DARK, "light": LIGHT}


def luminance(colour: str) -> float:
    channels = [int(colour.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    channels = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast(fg: str, bg: str) -> float:
    hi, lo = sorted((luminance(fg), luminance(bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def ratios():
    for theme, tokens in THEMES.items():
        for fg, bg in TEXT_PAIRS:
            yield theme, "text", fg, bg, contrast(tokens[fg], tokens[bg]), TEXT_MIN
        for fg, bg in EDGE_PAIRS:
            yield theme, "edge", fg, bg, contrast(tokens[fg], tokens[bg]), EDGE_MIN


@pytest.mark.parametrize("theme", THEMES)
def test_every_text_pair_is_at_least_453_to_1(theme):
    failing = [f"{fg} on {bg}: {r:.2f}" for t, kind, fg, bg, r, floor in ratios() if t == theme and kind == "text" and r < floor]
    assert failing == [], f"{theme} theme, below {TEXT_MIN}:1\n" + "\n".join(failing)


@pytest.mark.parametrize("theme", THEMES)
def test_every_border_and_ring_is_at_least_3_to_1(theme):
    failing = [f"{fg} on {bg}: {r:.2f}" for t, kind, fg, bg, r, floor in ratios() if t == theme and kind == "edge" and r < floor]
    assert failing == [], f"{theme} theme, below {EDGE_MIN}:1\n" + "\n".join(failing)


def test_the_floor_is_the_one_asked_for():
    assert TEXT_MIN == 4.53 and EDGE_MIN == 3.0
    assert contrast("#000000", "#ffffff") == pytest.approx(21.0)
    assert contrast("#777777", "#ffffff") < 4.53   # the checker can fail a pair


def test_the_light_theme_restates_every_colour_it_changes():
    """A token left out of the light block would carry its dark value into the light theme."""
    kept = {"qr-bg", "video-bg", "scan-ink", "scan-bracket"}   # the same in both, on purpose: a camera view is not themed
    missing = sorted(set(DARK) - set(LIGHT_OWN) - kept)
    assert missing == []


def test_the_dark_theme_is_lighter_than_the_old_one():
    # It was #12131a on #1b1d26: the page and the panels were close to black (EJ's phone test).
    assert luminance(DARK["bg"]) > luminance("#12131a") * 1.5
    assert luminance(DARK["surface"]) > luminance("#1b1d26") * 1.5


def test_the_light_theme_has_a_light_page():
    assert luminance(LIGHT["bg"]) > 0.85 and luminance(LIGHT["surface"]) > 0.85 and luminance(LIGHT["ink"]) < 0.05


def test_the_light_theme_follows_the_device_setting():
    assert re.search(r"@media \(prefers-color-scheme: light\)", CSS)
    assert "color-scheme: dark;" in CSS and "color-scheme: light;" in CSS


def test_no_rule_names_a_colour_outside_the_token_blocks():
    body = re.sub(r"/\*.*?\*/", "", CSS, flags=re.S)
    start = body.index(":root {")
    end = body.index("\n}\n", body.index("@media (prefers-color-scheme: light)")) + 3
    rest = body[:start] + body[end:]
    assert re.findall(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(", rest) == []


def test_every_kind_has_a_badge_with_tokens():
    from doom import validation as v

    for kind in v.LOCATION_KINDS:
        assert re.search(rf"\.badge-{kind}\b", CSS), kind
        assert f"badge-{kind}-bg" in DARK and f"badge-{kind}-bg" in LIGHT


def test_a_badge_beside_a_title_is_centred_on_it_and_wraps_whole():
    rule = re.search(r"\.title-with-badge \{([^}]*)\}", CSS).group(1)
    assert "display: flex" in rule and "align-items: center" in rule and "flex-wrap: wrap" in rule
    assert re.search(r"\.title-with-badge > \.badge[^{]*\{[^}]*flex: none", CSS)


def test_the_location_page_title_and_badge_share_one_centred_line(app, client, alice, alice_bin):
    from conftest import login

    login(client, "alice")
    page = client.get(f"/locations/{alice_bin.id}").get_data(as_text=True)
    assert re.search(r'<h1 class="title-with-badge">[^<]*<span class="badge badge-bin">', page)


def test_pages_say_which_themes_they_support(app, client, alice):
    from conftest import login

    login(client, "alice")
    page = client.get("/").get_data(as_text=True)
    assert '<meta name="color-scheme" content="dark light">' in page
    assert page.count('name="theme-color"') == 2


# ---- icons: one set, our own files, no emoji --------------------------------------------------------------

def test_every_icon_the_css_names_is_a_file_in_our_static_folder():
    urls = re.findall(r'url\("\.\./icons/([a-z-]+\.svg)"\)', CSS)
    assert urls, "no icons"
    for name in set(urls):
        assert (STATIC / "icons" / name).is_file(), name


def test_the_icons_are_one_open_licensed_set():
    licence = (STATIC / "icons/LICENSE-lucide.txt").read_text()
    assert licence.startswith("ISC License")
    for svg in (STATIC / "icons").glob("*.svg"):
        text = svg.read_text()
        assert "lucide" in text and 'stroke="currentColor"' in text and "<script" not in text, svg.name


def test_no_template_uses_an_emoji_as_an_icon():
    templates = APP / "templates"
    emoji = re.compile("[\U0001F300-\U0001FAFF☀-➿⬀-⯿←-⇿]|&#1[0-9]{5};")
    found = {p.name: emoji.findall(p.read_text()) for p in templates.rglob("*.html") if emoji.search(p.read_text())}
    assert found == {}


if __name__ == "__main__":
    for theme, kind, fg, bg, ratio, floor in ratios():
        print(f"{theme:5} {kind:4} {fg:>20} on {bg:<10} {ratio:6.2f}  {'ok' if ratio >= floor else 'BELOW ' + str(floor)}")
