"""The egress-only lookup helper (#92): the one part of DOOM with a route to the internet.

``web`` has no route off the host, which is what makes a request-forgery bug in it harmless.
Barcode lookup needs outbound HTTPS, so instead of giving ``web`` that route, a separate small
container has it and ``web`` asks it, over the internal network, what a barcode is.

What this process can do is deliberately narrow:

* It answers one question: ``GET /lookup?barcode=<8-14 digits>``. The provider is fixed by the
  operator's ``BARCODE_LOOKUP_PROVIDER`` in this container's environment, never by the request,
  and is a key into a dict in code (``egress.settings``), never a URL.
* It makes one kind of request: HTTPS GET to that provider's host, to an address that was
  resolved once and checked to be public, with timeouts, a size cap and redirects refused
  (``egress.lookup``).
* It holds no secrets, no database, no session and no user data. It imports nothing from
  ``doom``. It logs the provider and a status, never the barcode.

Plain HTTP on the internal network, like the telemetry receivers (D-57): ``internal`` has no
route off the host and holds only DOOM's own containers.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import settings
from .lookup import LookupUnavailable, lookup_barcode

logger = logging.getLogger("egress.helper")

PORT = 8081


def _provider() -> str | None:
    key = os.environ.get("BARCODE_LOOKUP_PROVIDER", "").strip()
    return key if key in settings.BARCODE_PROVIDERS else None


class Handler(BaseHTTPRequestHandler):
    server_version = "doom-egress"
    sys_version = ""

    def _send(self, status: int, body: dict) -> None:
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802 (http.server's name)
        parts = urlsplit(self.path)
        if parts.path == "/healthz":
            return self._send(200, {"ok": True, "provider": _provider()})
        if parts.path != "/lookup":
            return self._send(404, {"error": "not found"})

        provider = _provider()
        if provider is None:
            return self._send(503, {"error": "no provider is configured"})
        values = parse_qs(parts.query).get("barcode", [])
        barcode = values[0] if len(values) == 1 else ""
        if not settings.BARCODE_RE.match(barcode):
            return self._send(400, {"error": "not a valid barcode"})

        try:
            suggestion = lookup_barcode(barcode, provider)
        except LookupUnavailable as exc:
            logger.info("lookup_failed provider=%s reason=%s", provider, str(exc)[:80])
            return self._send(404 if "not found" in str(exc) else 502, {"error": str(exc)[:120]})
        logger.info("lookup_ok provider=%s", provider)
        return self._send(200, {
            "name": suggestion.name, "brand": suggestion.brand, "provider": suggestion.provider,
        })

    def log_message(self, *args):  # the default writes the request line, which holds the barcode
        pass


def main() -> None:
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)    # nosec B104: internal network only
    logger.info("egress helper listening on %s, provider=%s", PORT, _provider())
    server.serve_forever()


if __name__ == "__main__":
    main()
