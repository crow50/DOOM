"""Telemetry is opt-in, carries no identity or content, and cannot hurt a request.

Nothing here talks to a network: the Umami POST is replaced and the Sentry
transport is a list. What is asserted is what *would* have left the process.
"""

from __future__ import annotations

import json

import pytest
import sentry_sdk
from flask import Blueprint, Flask, redirect
from sentry_sdk.transport import Transport

from doom import telemetry
from doom.telemetry import FEATURES, UsageCounter, scrub_event


# --- the feature table --------------------------------------------------------

class TestFeatureTable:
    def test_every_endpoint_in_the_table_exists(self, app):
        """A renamed view would silently stop being counted."""
        endpoints = {rule.endpoint for rule in app.url_map.iter_rules()}
        assert set(FEATURES) <= endpoints

    def test_each_endpoint_is_listed_with_the_method_it_serves(self, app):
        for endpoint, (method, _, _) in FEATURES.items():
            methods = {m for r in app.url_map.iter_rules() if r.endpoint == endpoint for m in r.methods}
            assert method in methods, endpoint

    def test_names_are_plain_snake_case_words(self):
        for _, _, name in FEATURES.values():
            assert name.replace("_", "").isalpha() and name == name.lower()

    def test_names_are_unique(self):
        names = [name for _, _, name in FEATURES.values()]
        assert len(names) == len(set(names))


# --- feature-use counts -------------------------------------------------------

class Recorder:
    def __init__(self, raises: Exception | None = None):
        self.calls: list[tuple[str, dict]] = []
        self.raises = raises

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.raises:
            raise self.raises


class TestUsageCounter:
    def test_sends_one_event_with_only_the_feature_name(self):
        post = Recorder()
        counter = UsageCounter("http://umami.invalid:3000/", "site-id", post=post)
        counter.track("label_opened")
        counter.drain()

        (url, kwargs), = post.calls
        assert url == "http://umami.invalid:3000/api/send"
        assert kwargs["json"] == {
            "type": "event",
            "payload": {
                "website": "site-id",
                "hostname": "doom",
                "url": "/feature/label_opened",
                "name": "label_opened",
            },
        }
        assert kwargs["headers"] == {"User-Agent": "Mozilla/5.0 (compatible; DOOM-server)"}
        assert kwargs["allow_redirects"] is False
        assert kwargs["timeout"] <= 5

    def test_a_name_outside_the_list_is_never_sent(self):
        post = Recorder()
        counter = UsageCounter("http://umami.invalid", "site-id", post=post)
        counter.track("Cordless drill")           # an item name must not travel
        counter.track("/items/abc/edit")
        counter.drain()
        assert post.calls == []

    def test_a_failing_receiver_is_swallowed_and_the_thread_survives(self):
        post = Recorder(raises=ConnectionError("no route"))
        counter = UsageCounter("http://umami.invalid", "site-id", post=post)
        counter.track("item_created")
        counter.track("item_moved")
        counter.drain()
        assert len(post.calls) == 2

    def test_a_full_queue_drops_counts_instead_of_blocking(self, monkeypatch):
        monkeypatch.setattr(telemetry, "_QUEUE_MAX", 1)
        post = Recorder()
        counter = UsageCounter("http://umami.invalid", "site-id", post=post)
        # Keep the worker from draining so the queue can fill.
        monkeypatch.setattr(counter, "_ensure_thread", lambda: None)
        counter.track("item_created")
        counter.track("item_moved")               # dropped, and did not block
        assert counter._queue.qsize() == 1


def _app_with(rules, **config) -> tuple[Flask, Recorder]:
    """A minimal app whose endpoints carry the names the real table uses."""
    app = Flask("telemetry-test")
    app.config.update(UMAMI_URL="http://umami.invalid", UMAMI_WEBSITE_ID="site-id", **config)

    items = Blueprint("items", __name__)

    @items.route("/created", methods=["GET", "POST"])
    def create():
        return redirect("/elsewhere") if rules["create"] == "redirect" else ("form again", 200)

    @items.route("/barcode")
    def barcode_lookup():
        return ("nope", rules["barcode"])

    app.register_blueprint(items, url_prefix="/items")

    post = Recorder()
    # Build the counter exactly as init_app does, then swap in the recorder.
    telemetry.init_app(app, version="test")
    counter = app.extensions["doom_usage_counter"]
    counter._post = post
    return app, post


class TestAfterRequestHook:
    def test_a_good_post_is_counted(self):
        app, post = _app_with({"create": "redirect", "barcode": 200})
        app.test_client().post("/items/created")
        app.extensions["doom_usage_counter"].drain()
        assert [c[1]["json"]["payload"]["name"] for c in post.calls] == ["item_created"]

    def test_a_form_that_failed_validation_is_not_counted(self):
        app, post = _app_with({"create": "rerender", "barcode": 200})
        app.test_client().post("/items/created")
        app.extensions["doom_usage_counter"].drain()
        assert post.calls == []

    def test_opening_the_form_is_not_counted_as_creating(self):
        app, post = _app_with({"create": "redirect", "barcode": 200})
        app.test_client().get("/items/created")
        app.extensions["doom_usage_counter"].drain()
        assert post.calls == []

    def test_a_read_counts_only_when_it_returns_a_page(self):
        app, post = _app_with({"create": "redirect", "barcode": 404})
        app.test_client().get("/items/barcode")
        app.extensions["doom_usage_counter"].drain()
        assert post.calls == []

        app, post = _app_with({"create": "redirect", "barcode": 200})
        app.test_client().get("/items/barcode")
        app.extensions["doom_usage_counter"].drain()
        assert [c[1]["json"]["payload"]["name"] for c in post.calls] == ["barcode_lookup"]

    def test_the_request_is_not_part_of_what_is_sent(self):
        app, post = _app_with({"create": "redirect", "barcode": 200})
        app.test_client().post(
            "/items/created?token=SECRET", data={"name": "Cordless drill"},
            headers={"X-Forwarded-For": "203.0.113.9", "User-Agent": "Phone/1.0"},
        )
        app.extensions["doom_usage_counter"].drain()
        sent = json.dumps(post.calls)
        for private in ("SECRET", "Cordless", "203.0.113.9", "Phone/1.0", "/items"):
            assert private not in sent

    def test_off_by_default(self):
        app = Flask("off")
        telemetry.init_app(app, version="test")
        assert "doom_usage_counter" not in app.extensions
        assert not app.after_request_funcs

    def test_needs_both_settings(self):
        for config in ({"UMAMI_URL": "http://u.invalid"}, {"UMAMI_WEBSITE_ID": "x"}):
            app = Flask("half")
            app.config.update(config)
            telemetry.init_app(app, version="test")
            assert "doom_usage_counter" not in app.extensions

    def test_a_non_http_url_is_refused(self):
        app = Flask("scheme")
        app.config.update(UMAMI_URL="file:///etc/passwd", UMAMI_WEBSITE_ID="x")
        telemetry.init_app(app, version="test")
        assert "doom_usage_counter" not in app.extensions


# --- error reports ------------------------------------------------------------

class TestScrubEvent:
    def leaky_event(self) -> dict:
        return {
            "message": "boom for bob",
            "logentry": {"message": "boom for bob"},
            "user": {"id": "7", "username": "bob", "ip_address": "203.0.113.9"},
            "request": {"url": "https://doom.example/t/SHARETOKEN", "headers": {"Cookie": "s=1"},
                        "data": {"password": "hunter2"}},
            "breadcrumbs": {"values": [{"message": "SELECT ... 'bob'"}]},
            "extra": {"item": "Cordless drill"},
            "tags": {"user": "bob"},
            "server_name": "pi-host-7",
            "contexts": {"runtime": {"name": "CPython"}, "os": {"name": "Linux"},
                         "device": {"name": "pi-host-7"}},
            "exception": {"values": [{
                "type": "UniqueViolation",
                "value": "Key (username)=(bob) already exists.",
                "stacktrace": {"frames": [{
                    "filename": "doom/blueprints/auth.py", "function": "register", "lineno": 41,
                    "vars": {"password": "hunter2"}, "context_line": "x = secret",
                    "pre_context": ["a"], "post_context": ["b"],
                }]},
            }]},
        }

    def test_nothing_identifying_survives(self):
        out = json.dumps(scrub_event(self.leaky_event()))
        for private in ("bob", "203.0.113.9", "SHARETOKEN", "hunter2", "Cookie", "Cordless",
                        "pi-host-7", "Linux", "secret", "already exists"):
            assert private not in out, private

    def test_the_stack_and_the_exception_type_survive(self):
        event = scrub_event(self.leaky_event())
        entry = event["exception"]["values"][0]
        frame = entry["stacktrace"]["frames"][0]
        assert entry["type"] == "UniqueViolation"
        assert (frame["filename"], frame["function"], frame["lineno"]) == (
            "doom/blueprints/auth.py", "register", 41)
        assert event["contexts"] == {"runtime": {"name": "CPython"}}
        assert event["server_name"] == "doom"


class ListTransport(Transport):
    """Collects error events instead of sending anything."""

    def __init__(self, events: list[dict]):
        super().__init__()
        self.events = events

    def capture_envelope(self, envelope):
        event = envelope.get_event()
        if event is not None:
            self.events.append(event)


class TestErrorReporting:
    @pytest.fixture
    def captured(self):
        yield ListTransport([])
        sentry_sdk.init()            # no DSN: leaves the SDK disabled for later tests

    def test_no_dsn_means_not_started(self):
        assert telemetry.init_error_reporting("", release="doom@t", environment="test") is False
        assert not sentry_sdk.is_initialized()

    @pytest.mark.parametrize("dsn", ["not a dsn", "ftp://k@host/1", "file:///etc/passwd", "https:///1"])
    def test_a_bad_dsn_does_not_stop_the_app(self, dsn):
        assert telemetry.init_error_reporting(dsn, release="doom@t", environment="test") is False

    def test_a_reported_exception_carries_the_stack_and_nothing_else(self, captured):
        started = telemetry.init_error_reporting(
            "https://abc@glitchtip.invalid/9", release="doom@t", environment="test",
            transport=captured,
        )
        assert started
        try:
            raise ValueError("Key (username)=(bob) already exists")
        except ValueError as exc:
            telemetry.report_exception(exc)
        sentry_sdk.flush()

        (event,) = captured.events
        assert event["release"] == "doom@t" and event["environment"] == "test"
        assert event["exception"]["values"][0]["type"] == "ValueError"
        assert "bob" not in json.dumps(event)
        assert not {"user", "request", "breadcrumbs"} & set(event)
        assert event["server_name"] == "doom"

    def test_the_sdk_is_told_to_collect_nothing_by_itself(self, captured):
        telemetry.init_error_reporting(
            "https://abc@glitchtip.invalid/9", release="doom@t", environment="test",
            transport=captured,
        )
        options = sentry_sdk.get_client().options
        collected = options["data_collection"]
        assert collected["user_info"] is False
        assert collected["http_bodies"] == []
        assert collected["stack_frame_variables"] is False
        assert collected["frame_context_lines"] == 0
        assert collected["database_query_data"] is False and collected["queues"] is False
        for kv in (collected["cookies"], collected["http_headers"]["request"],
                   collected["url_query_params"]):
            assert kv["mode"] == "off"
        assert options["max_breadcrumbs"] == 0
        assert options["traces_sample_rate"] == 0.0
        # Only the two the app asked for: no Flask, logging, SQLAlchemy or requests.
        assert {type(i).__name__ for i in sentry_sdk.get_client().integrations.values()} <= {
            "AtexitIntegration", "DedupeIntegration"}

    def test_reporting_off_is_a_no_op(self):
        telemetry.report_exception(RuntimeError("anything"))   # must not raise


class TestErrorHandlerReports:
    def test_an_unhandled_error_is_reported_and_the_user_sees_the_generic_page(
        self, client, monkeypatch
    ):
        reported: list[BaseException] = []
        monkeypatch.setattr(telemetry, "report_exception", reported.append)

        def explode(*_a, **_k):
            raise RuntimeError("Key (username)=(bob)")

        monkeypatch.setattr("doom.blueprints.main.render_template", explode)
        response = client.get("/")

        assert response.status_code == 500
        assert b"bob" not in response.data
        assert [type(e) for e in reported] == [RuntimeError]
