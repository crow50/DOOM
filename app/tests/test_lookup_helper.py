"""The egress helper and web's use of it (#92): web asks, the helper alone reaches out."""

from __future__ import annotations

import http.server
import json
import threading
from unittest import mock

import pytest

from conftest import login
from doom.security import lookup as web_lookup
from doom.security.lookup import LookupUnavailable
from egress import helper
from egress.lookup import ProductSuggestion

BARCODE = "4006381333931"


@pytest.fixture
def helper_server(monkeypatch):
    monkeypatch.setenv("BARCODE_LOOKUP_PROVIDER", "openfoodfacts")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), helper.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _get(url, path):
    import urllib.error
    import urllib.request
    try:
        with urllib.request.urlopen(url + path, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def _found():
    return mock.patch("egress.helper.lookup_barcode",
                      return_value=ProductSuggestion("Baked Beans", "Acme", "openfoodfacts"))


# --- the helper --------------------------------------------------------------------------

def test_a_known_barcode_resolves_through_the_helper(helper_server):
    with _found() as called:
        status, body = _get(helper_server, f"/lookup?barcode={BARCODE}")
    assert status == 200 and body == {"name": "Baked Beans", "brand": "Acme", "provider": "openfoodfacts"}
    called.assert_called_once_with(BARCODE, "openfoodfacts")


@pytest.mark.parametrize("query", ["", "?barcode=", "?barcode=abc", "?barcode=123", "?barcode=1'%3B--",
                                   f"?barcode={BARCODE}&barcode={BARCODE}", "?barcode=http://evil.example/"])
def test_anything_but_one_valid_barcode_never_reaches_the_network(helper_server, query):
    with _found() as called:
        status, _ = _get(helper_server, "/lookup" + query)
    assert status == 400
    called.assert_not_called()


def test_the_provider_is_the_operators_never_the_requests(helper_server):
    with _found() as called:
        _get(helper_server, f"/lookup?barcode={BARCODE}&provider=upcitemdb&url=http://evil.example/")
    called.assert_called_once_with(BARCODE, "openfoodfacts")


def test_with_no_provider_configured_it_says_so_and_does_nothing(helper_server, monkeypatch):
    monkeypatch.setenv("BARCODE_LOOKUP_PROVIDER", "http://evil.example/")      # not a key in the dict
    with _found() as called:
        status, _ = _get(helper_server, f"/lookup?barcode={BARCODE}")
    assert status == 503
    called.assert_not_called()


def test_failures_are_statuses_not_crashes(helper_server):
    with mock.patch("egress.helper.lookup_barcode", side_effect=LookupUnavailable("that barcode was not found")):
        assert _get(helper_server, f"/lookup?barcode={BARCODE}")[0] == 404
    with mock.patch("egress.helper.lookup_barcode", side_effect=LookupUnavailable("the lookup provider did not respond")):
        assert _get(helper_server, f"/lookup?barcode={BARCODE}")[0] == 502


def test_other_paths_are_404_and_health_works(helper_server):
    assert _get(helper_server, "/admin")[0] == 404
    assert _get(helper_server, "/healthz")[1]["ok"] is True


def test_the_barcode_is_not_logged(helper_server, caplog):
    import logging
    with caplog.at_level(logging.DEBUG), _found():
        _get(helper_server, f"/lookup?barcode={BARCODE}")
    assert BARCODE not in caplog.text


def test_the_helper_imports_nothing_from_doom():
    import subprocess, sys
    code = ("import sys; import egress.helper; "
            "print(sorted(m for m in sys.modules if m == 'doom' or m.startswith('doom.')))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         cwd=__import__("os").path.dirname(__import__("os").path.dirname(__file__)))
    assert out.stdout.strip() == "[]", out.stderr


# --- web's side ---------------------------------------------------------------------------

def test_with_the_helper_on_web_asks_it_and_does_not_look_up_itself(app, helper_server, monkeypatch):
    monkeypatch.setitem(app.config, "BARCODE_LOOKUP_HELPER_URL", helper_server)
    with mock.patch("doom.security.lookup._lookup_in_process", side_effect=AssertionError("looked up in web")), \
         _found():
        result = web_lookup.lookup_barcode(BARCODE, "openfoodfacts")
    assert (result.name, result.brand, result.provider) == ("Baked Beans", "Acme", "openfoodfacts")


def test_with_the_helper_off_web_uses_the_old_in_process_path(app, monkeypatch):
    monkeypatch.setitem(app.config, "BARCODE_LOOKUP_HELPER_URL", None)
    with mock.patch("doom.security.lookup._lookup_in_process", return_value="in-process") as local:
        assert web_lookup.lookup_barcode(BARCODE, "openfoodfacts") == "in-process"
    local.assert_called_once()


@pytest.mark.parametrize("status,reason", [(404, "not found"), (502, "helper returned 502"), (503, "helper returned 503")])
def test_helper_errors_become_lookup_unavailable(app, helper_server, monkeypatch, status, reason):
    monkeypatch.setitem(app.config, "BARCODE_LOOKUP_HELPER_URL", helper_server)
    failure = {404: "that barcode was not found", 502: "the lookup provider did not respond"}.get(status)
    if status == 503:
        monkeypatch.setenv("BARCODE_LOOKUP_PROVIDER", "")
        patch = _found()
    else:
        patch = mock.patch("egress.helper.lookup_barcode", side_effect=LookupUnavailable(failure))
    with patch, pytest.raises(LookupUnavailable, match=reason):
        web_lookup.lookup_barcode(BARCODE, "openfoodfacts")


def test_a_helper_that_is_down_is_a_failed_lookup_not_an_error(app, monkeypatch):
    monkeypatch.setitem(app.config, "BARCODE_LOOKUP_HELPER_URL", "http://127.0.0.1:9")
    with pytest.raises(LookupUnavailable, match="did not respond"):
        web_lookup.lookup_barcode(BARCODE, "openfoodfacts")


def test_an_oversized_or_malformed_helper_answer_is_refused(app, monkeypatch):
    class Big(http.server.BaseHTTPRequestHandler):
        body = b"x" * 40_000

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(self.body)))
            self.end_headers()
            self.wfile.write(self.body)

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Big)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setitem(app.config, "BARCODE_LOOKUP_HELPER_URL", f"http://127.0.0.1:{server.server_address[1]}")
        with pytest.raises(LookupUnavailable, match="too large"):
            web_lookup.lookup_barcode(BARCODE, "openfoodfacts")
        Big.body = b"not json"
        with pytest.raises(LookupUnavailable, match="not valid JSON"):
            web_lookup.lookup_barcode(BARCODE, "openfoodfacts")
    finally:
        server.shutdown()
        server.server_close()


def test_the_scan_route_resolves_a_known_isbn_through_the_helper(app, client, alice, helper_server, monkeypatch):
    monkeypatch.setitem(app.config, "BARCODE_LOOKUP_PROVIDER", "openfoodfacts")
    monkeypatch.setitem(app.config, "BARCODE_LOOKUP_HELPER_URL", helper_server)
    login(client, "alice")
    with _found():
        response = client.get(f"/items/barcode/{BARCODE}")
    assert response.status_code == 200
    assert response.get_json()["source"] == "remote" and response.get_json()["name"] == "Baked Beans"


def test_with_no_provider_it_returns_nothing_as_before(app, client, alice, monkeypatch):
    monkeypatch.setitem(app.config, "BARCODE_LOOKUP_PROVIDER", None)
    login(client, "alice")
    assert client.get(f"/items/barcode/{BARCODE}").get_json() == {"source": "none"}


def test_the_helpers_name_limit_matches_the_apps():
    from doom import validation
    from egress import settings
    assert settings.ITEM_NAME_MAX == validation.ITEM_NAME_MAX
