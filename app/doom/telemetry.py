"""Opt-in operational telemetry: error reports and feature-use counts.

Two things leave this process, and both are off until an operator configures
them (nothing is sent, and no thread is started, when the settings are empty):

* **Error reports** go to a Sentry-compatible receiver (GlitchTip) when
  ``SENTRY_DSN`` is set.
* **Feature-use counts** go to Umami when ``UMAMI_URL`` and
  ``UMAMI_WEBSITE_ID`` are both set. One event per use of a feature in
  :data:`FEATURES`, carrying the feature's name and nothing else.

What is never sent, by construction rather than by filtering:

* No request data. The Sentry SDK's Flask integration is not enabled, so the
  SDK never sees a URL, header, cookie, form field or query string. URLs here
  carry object ids and share tokens (``/t/<token>``).
* No identity. No user id or name, no IP address, no user agent. The Umami
  call is made by the server itself, so the receiver sees the server's address
  only. The SDK's ``data_collection`` is switched off for every category.
* No content. Item names, notes, locations, barcodes and search terms never
  reach this module: :func:`track` takes a feature name from a fixed list.
* No exception messages. Database errors quote the offending row
  (``Key (username)=(...) already exists``), so only the exception *type* and
  the stack (file, function, line) are kept. Local variables are off.

The application container has no route off the host (docker-compose.yml, ASVS
5.0.0-13.2.4 and 13.2.5). Turning this on means giving it one, which is a
decision for the operator; docs/TELEMETRY.md lays out the options. With no
route, the sends fail quietly and the app is unaffected.

Every send is best effort. A slow or unreachable receiver costs the request
nothing: counts go through a small bounded queue to a background thread, and a
failure is dropped after one short attempt.
"""

from __future__ import annotations

import logging
import queue
import threading
from typing import Any
from urllib.parse import urlsplit

from flask import Flask, Response, request

logger = logging.getLogger(__name__)

#: Endpoint -> (HTTP method, outcome that counts, feature name).
#:
#: ``redirect`` is a successful form post (these views answer a good POST with
#: a redirect and re-render the form with a 200 when validation fails, so a 200
#: on a POST is *not* a use). ``ok`` is a read that returned a page.
#: A feature is counted when somebody used it, not when somebody asked for it:
#: an item that failed validation is not an "item created".
FEATURES: dict[str, tuple[str, str, str]] = {
    "items.create": ("POST", "redirect", "item_created"),
    "items.quick": ("POST", "redirect", "quick_capture"),
    "items.move": ("POST", "redirect", "item_moved"),
    "items.file_item": ("POST", "redirect", "item_filed"),
    "items.adjust": ("POST", "redirect", "count_adjusted"),
    "items.checkout": ("POST", "redirect", "item_checked_out"),
    "items.check_in": ("POST", "redirect", "item_returned"),
    "items.barcode_lookup": ("GET", "ok", "barcode_lookup"),
    "locations.create": ("POST", "redirect", "location_created"),
    "labels.label": ("GET", "ok", "label_opened"),
    "labels.sheet": ("GET", "ok", "label_sheet_opened"),
    "files.upload": ("POST", "redirect", "photo_uploaded"),
    "nfc.register": ("POST", "redirect", "nfc_tag_registered"),
    "account.export_csv": ("GET", "ok", "activity_exported"),
    "account.two_factor_confirm": ("POST", "redirect", "two_factor_enabled"),
    "share.open_share": ("POST", "redirect", "share_scanned"),
}

_FEATURE_NAMES = frozenset(name for _, _, name in FEATURES.values())

#: Umami drops requests whose User-Agent does not look like a browser (it
#: answers 200 and stores nothing). Ours is fixed and says what we are.
_USER_AGENT = "Mozilla/5.0 (compatible; DOOM-server)"

#: Counts waiting to be sent. Full means the receiver is slow or gone: drop.
_QUEUE_MAX = 200
_SEND_TIMEOUT_SECONDS = 2.0

#: The one hostname every count is filed under, so the Umami site can tell
#: these apart from anything else sent to it.
_UMAMI_HOSTNAME = "doom"


# ---------------------------------------------------------------------------
# Error reports
# ---------------------------------------------------------------------------

def scrub_event(event: dict[str, Any], hint: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """``before_send`` for the Sentry SDK: keep the stack, drop everything else.

    The SDK is initialised so that most of this is never collected. This is the
    second lock: it runs on whatever the SDK did collect, so a future SDK
    default or a new integration cannot widen what leaves.
    """
    # Identity and request: none should be present, remove them regardless.
    for key in ("user", "request", "breadcrumbs", "extra", "tags", "modules",
                "logentry", "message", "sdk_modules"):
        event.pop(key, None)
    event["server_name"] = "doom"

    contexts = event.get("contexts")
    if isinstance(contexts, dict):
        # Runtime (Python version) is useful and says nothing about a person.
        event["contexts"] = {k: v for k, v in contexts.items() if k == "runtime"}

    # Exception messages can quote database rows or user input. Keep the type.
    exception = event.get("exception")
    if isinstance(exception, dict):
        for entry in exception.get("values") or []:
            entry["value"] = ""
            for frame in (entry.get("stacktrace") or {}).get("frames") or []:
                for noisy in ("vars", "pre_context", "context_line", "post_context"):
                    frame.pop(noisy, None)
    return event


#: What the SDK may collect on its own: nothing beyond the stack. This is
#: sentry-sdk 3's replacement for ``send_default_pii=False`` (the old flag and
#: ``include_local_variables`` no longer exist), and 3.x collects most
#: categories unless told otherwise, so every one is switched off by name.
DATA_COLLECTION: dict[str, Any] = {
    "user_info": False,
    "cookies": {"mode": "off"},
    "http_headers": {"request": {"mode": "off"}},
    "http_bodies": [],
    "url_query_params": {"mode": "off"},
    "database_query_data": False,
    "queues": False,
    "stack_frame_variables": False,
    "frame_context_lines": 0,
}


def init_error_reporting(
    dsn: str, *, release: str, environment: str, transport: Any = None
) -> bool:
    """Start the Sentry SDK against ``dsn``. Returns whether it was started."""
    if not dsn:
        return False
    parts = urlsplit(dsn)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        # A bad DSN must not stop the app starting; it just means no reports.
        logger.warning("telemetry_dsn_invalid")
        return False

    import sentry_sdk
    from sentry_sdk.integrations.atexit import AtexitIntegration
    from sentry_sdk.integrations.dedupe import DedupeIntegration

    options: dict[str, Any] = {
        "dsn": dsn,
        "release": release,
        "environment": environment,
        "data_collection": DATA_COLLECTION,
        "max_breadcrumbs": 0,
        # No session (release-health) or client-report envelopes: errors only.
        "auto_session_tracking": False,
        "send_client_reports": False,
        "traces_sample_rate": 0.0,
        "server_name": "doom",
        # No Flask, logging, SQLAlchemy or requests integrations: each one
        # attaches request or query data. Errors are captured explicitly by
        # report_exception(), from the app's own error handlers.
        "default_integrations": False,
        "integrations": [AtexitIntegration(), DedupeIntegration()],
        "before_send": scrub_event,
    }
    if transport is not None:
        options["transport"] = transport
    sentry_sdk.init(**options)
    return True


def report_exception(exc: BaseException) -> None:
    """Send one exception to the receiver, if error reporting is on."""
    try:
        import sentry_sdk

        if sentry_sdk.is_initialized():
            sentry_sdk.capture_exception(exc)
    except Exception:  # pragma: no cover - reporting must never raise
        logger.debug("telemetry_report_failed", exc_info=True)


# ---------------------------------------------------------------------------
# Feature-use counts
# ---------------------------------------------------------------------------

class UsageCounter:
    """Sends one Umami event per feature use from a background thread."""

    def __init__(self, base_url: str, website_id: str, *, post: Any = None) -> None:
        self._endpoint = base_url.rstrip("/") + "/api/send"
        self._website_id = website_id
        self._post = post
        self._queue: queue.Queue[str] = queue.Queue(maxsize=_QUEUE_MAX)
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def track(self, feature: str) -> None:
        if feature not in _FEATURE_NAMES:
            return  # only names from the fixed list ever leave
        self._ensure_thread()
        try:
            self._queue.put_nowait(feature)
        except queue.Full:
            pass  # receiver is behind; a count is not worth a backlog

    def drain(self, timeout: float = 5.0) -> None:
        """Block until everything queued has been attempted (tests)."""
        done = threading.Event()
        threading.Thread(target=lambda: (self._queue.join(), done.set()), daemon=True).start()
        done.wait(timeout)

    def _ensure_thread(self) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._run, name="doom-usage-counter", daemon=True
                )
                self._thread.start()

    def _run(self) -> None:
        while True:
            feature = self._queue.get()
            try:
                self._send(feature)
            except Exception:
                logger.debug("telemetry_count_dropped", exc_info=True)
            finally:
                self._queue.task_done()

    def _send(self, feature: str) -> None:
        post = self._post
        if post is None:
            import requests

            post = requests.post
        post(
            self._endpoint,
            json={
                "type": "event",
                "payload": {
                    "website": self._website_id,
                    "hostname": _UMAMI_HOSTNAME,
                    "url": f"/feature/{feature}",
                    "name": feature,
                },
            },
            headers={"User-Agent": _USER_AGENT},
            timeout=_SEND_TIMEOUT_SECONDS,
            allow_redirects=False,
        )


def _is_use(method: str, outcome: str, response: Response) -> bool:
    if request.method != method:
        return False
    if outcome == "redirect":
        return 300 <= response.status_code < 400
    return response.status_code == 200


def init_app(app: Flask, *, version: str) -> None:
    """Wire telemetry from ``app.config``. Does nothing when nothing is set."""
    init_error_reporting(
        app.config.get("SENTRY_DSN", ""),
        release=f"doom@{version}",
        environment=app.config.get("SENTRY_ENVIRONMENT", "production"),
    )

    base_url = app.config.get("UMAMI_URL", "")
    website_id = app.config.get("UMAMI_WEBSITE_ID", "")
    if not (base_url and website_id):
        return
    if urlsplit(base_url).scheme not in {"http", "https"}:
        logger.warning("telemetry_umami_url_invalid")
        return

    counter = UsageCounter(base_url, website_id)
    app.extensions["doom_usage_counter"] = counter

    @app.after_request
    def count_feature_use(response: Response) -> Response:
        rule = FEATURES.get(request.endpoint or "")
        if rule is not None and _is_use(rule[0], rule[1], response):
            counter.track(rule[2])
        return response
