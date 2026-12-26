"""Guards over the templates themselves.

Two bug classes the behavioural tests are structurally blind to, because the
test configuration hides them:

* ``TestConfig`` sets ``WTF_CSRF_ENABLED = False``, so a form that forgot its
  token passes every route test and fails with a 400 in production.
* The test client ignores the Content-Security-Policy, so an inline style the
  browser would refuse renders fine here.

Both are cheap to check by reading the source.
"""

from __future__ import annotations

import pathlib
import re

import doom
from doom.security.headers import CSP

TEMPLATES = pathlib.Path(doom.__file__).parent / "templates"

FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.S | re.I)
POSTS = re.compile(r"""method\s*=\s*["']?post""", re.I)
HAS_TOKEN = re.compile(r"hidden_tag\(\)|csrf_token\(\)|form\.csrf_token")

#: ``style=`` as an attribute: preceded by whitespace, as it must be inside a
#: tag, so ``list-style=`` or prose in a comment about the word does not match.
INLINE_STYLE = re.compile(r"""\sstyle\s*=\s*["']""", re.I)


def _lineno(source: str, offset: int) -> int:
    return source.count("\n", 0, offset) + 1


def test_the_template_directory_is_found():
    """A guard that scans nothing passes forever; make sure it scans something."""
    assert len(list(TEMPLATES.rglob("*.html"))) > 10


def test_every_post_form_has_a_csrf_token():
    bad = []
    for path in sorted(TEMPLATES.rglob("*.html")):
        source = path.read_text()
        for match in FORM.finditer(source):
            attrs, body = match.groups()
            if POSTS.search(attrs) and not HAS_TOKEN.search(body):
                bad.append(f"{path.relative_to(TEMPLATES)}:{_lineno(source, match.start())}")
    assert not bad, f"POST forms with no CSRF token: {bad}"


def test_no_template_sets_an_inline_style():
    """style-src is 'self' with no 'unsafe-inline', so the browser refuses a
    style attribute and whatever it was meant to do silently does not happen.
    Put the rule in doom.css instead (#114)."""
    assert "style-src 'self'" in CSP and "unsafe-inline" not in CSP, (
        "the CSP changed; revisit whether this guard still protects anything"
    )
    bad = []
    for path in sorted(TEMPLATES.rglob("*.html")):
        source = path.read_text()
        for match in INLINE_STYLE.finditer(source):
            bad.append(f"{path.relative_to(TEMPLATES)}:{_lineno(source, match.start())}")
    assert not bad, f"inline style attributes (blocked by the CSP): {bad}"


#: ``form.submit()`` called on a form element.  A control named ``submit``
#: inside the form replaces that method with the control, so the call throws
#: and the page silently stops (#206).  The prototype's method cannot be
#: shadowed, so scripts call ``HTMLFormElement.prototype.submit.call(form)``.
SHADOWABLE_SUBMIT = re.compile(r"(?<!prototype)\.submit\(\s*\)")

SCRIPTS = TEMPLATES.parent / "static" / "js"


def test_no_script_calls_a_shadowable_form_submit():
    scripts = sorted(SCRIPTS.rglob("*.js"))
    assert scripts, "no scripts found; the guard would pass forever"
    bad = []
    for path in scripts:
        source = path.read_text()
        for match in SHADOWABLE_SUBMIT.finditer(source):
            bad.append(f"{path.relative_to(SCRIPTS)}:{_lineno(source, match.start())}")
    assert not bad, (
        f"form.submit() can be shadowed by a control named 'submit': {bad}. "
        "Use HTMLFormElement.prototype.submit.call(form)."
    )


def test_the_script_submitted_share_form_has_no_control_named_submit():
    from doom.forms import ShareTokenForm

    assert not hasattr(ShareTokenForm, "submit"), (
        "share-unlock.js submits this form; a field named 'submit' shadows "
        "the form's submit method in the browser (#206)"
    )


STYLESHEET = TEMPLATES.parent / "static" / "css" / "doom.css"


def test_links_without_a_class_have_a_theme_colour():
    """Otherwise they fall back to the browser's blue, 1.6:1 on the dark theme (#208).
    Contrast itself needs a browser to measure; that is #217."""
    css = STYLESHEET.read_text()
    assert re.search(r":where\(a\)[^{]*\{[^}]*color:\s*var\(--accent\)", css)
    assert re.search(r":where\(a:visited\)", css)


def test_buttons_in_the_nav_keep_their_button_text():
    """``.nav a`` outranks ``.button`` and turned the Add item label grey on orange (#207).

    The button's text colour is a token now (#343), whose contrast is checked in test_theme_contrast.py.
    """
    css = STYLESHEET.read_text()
    assert re.search(r"\.nav a\.button[^{]*\{[^}]*color:\s*var\(--button-ink\)", css)
