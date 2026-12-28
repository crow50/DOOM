"""The scanner is a full-screen camera view with aiming brackets, and it reads letters as well as digits (D-76).

The camera itself cannot run in the test suite, so these hold the parts that can drift: the browser's rule
matching the server's, what is and is not a format worth reading, nothing ever being navigated to, and the
markup both forms share.
"""

from __future__ import annotations

import pathlib
import re

import doom
from conftest import login
from doom import validation as v

STATIC = pathlib.Path(doom.__file__).parent / "static"
SCRIPT = (STATIC / "js" / "scan.js").read_text()
CSS = (STATIC / "css" / "doom.css").read_text()


class TestTheBrowserAgreesWithTheServer:
    def test_the_two_allowlists_are_the_same_pattern(self):
        js = re.search(r"var CODE = /(.+?)/;", SCRIPT).group(1)
        server = v.BARCODE_RE.pattern.replace("\\Z", "$")
        assert js == server, "scan.js and validation.BARCODE_RE have drifted apart"

    def test_the_script_accepts_and_refuses_what_the_server_does(self):
        js = re.compile(re.search(r"var CODE = /(.+?)/;", SCRIPT).group(1))
        for code in ("AB-1234-C", "4006381333931", "a1b2", "X" * 40):
            assert js.match(code) and v.BARCODE_RE.match(code)
        for code in ("abc", "AB 1234", "AB:1234", "AB/1234", "<b>1234</b>", "A" * 41):
            assert not js.match(code) and not v.BARCODE_RE.match(code)


class TestWhatIsRead:
    def test_letters_are_read_so_the_linear_formats_that_carry_them_are_listed(self):
        formats = re.search(r"var WANTED = \[(.+?)\];", SCRIPT).group(1)
        for wanted in ("code_128", "code_39", "code_93", "codabar", "ean_13", "upc_a", "itf"):
            assert f'"{wanted}"' in formats

    def test_a_qr_code_is_never_read_so_our_own_labels_cannot_be_scanned_as_a_barcode(self):
        formats = re.search(r"var WANTED = \[(.+?)\];", SCRIPT).group(1)
        assert "qr_code" not in formats and "data_matrix" not in formats

    def test_a_scanned_value_is_never_navigated_to(self):
        for forbidden in ("location.href", "location.assign", "location.replace", "window.open", "innerHTML"):
            assert forbidden not in SCRIPT, forbidden

    def test_only_what_is_inside_the_brackets_is_read(self):
        assert "aimedRegion" in SCRIPT and "drawImage(video, region.x, region.y, region.w, region.h" in SCRIPT


class TestTheMarkup:
    def test_add_item_and_edit_item_share_one_scanner(self, client, alice, alice_item):
        login(client, "alice")
        pages = {
            "add": client.get("/items/quick").get_data(as_text=True),
            "edit": client.get(f"/items/{alice_item.id}/edit").get_data(as_text=True),
        }
        for name, html in pages.items():
            assert html.count('id="scan-dialog"') == 1, name
            assert html.count('class="scan-corner') == 4, name           # four brackets
            assert 'id="scan-reticle"' in html and 'id="scan-cancel"' in html, name
            assert 'id="scan-live"' in html and "js/scan.js" in html, name
            assert 'inputmode="text"' in html and 'inputmode="numeric"' not in html, name

    def test_the_field_says_what_it_takes(self, client, alice):
        login(client, "alice")
        html = client.get("/items/quick").get_data(as_text=True)
        assert "Letters, digits, - . _" in html


class TestTheStyling:
    def test_the_scanner_covers_the_screen_and_the_picture_fills_it(self):
        assert re.search(r"\.scan-dialog \{[^}]*position: fixed; inset: 0", CSS)
        assert re.search(r"\.scan-live \{[^}]*object-fit: cover", CSS)

    def test_the_brackets_are_four_corners_in_a_token_colour(self):
        for corner in ("tl", "tr", "bl", "br"):
            assert f".scan-{corner} " in CSS
        assert "var(--scan-bracket)" in CSS
