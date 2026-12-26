"""Barcode lookup as the web app sees it (#92).

The implementation, and every control on the outbound request, lives in ``egress.lookup`` so
that it can run in a separate container. This module chooses where to run it:

* ``BARCODE_LOOKUP_HELPER_URL`` set: ask the egress helper over the internal network. ``web``
  then needs no route off the host, which is the intended deployment.
* Not set: call it in this process, which needs outbound HTTPS and therefore ``edge`` on ``web``
  (the older, discouraged route).

Either way a failure is ``LookupUnavailable`` and never blocks capture.
"""

from __future__ import annotations

import requests
from flask import current_app

from egress.lookup import LookupUnavailable, ProductSuggestion
from egress.lookup import lookup_barcode as _lookup_in_process
from egress import settings as _settings

__all__ = ["LookupUnavailable", "ProductSuggestion", "lookup_barcode"]

_HELPER_TIMEOUT = (2.0, _settings.LOOKUP_READ_TIMEOUT + _settings.LOOKUP_CONNECT_TIMEOUT + 2.0)
_HELPER_MAX_BYTES = 16 * 1024


def lookup_barcode(barcode: str, provider_key: str) -> ProductSuggestion:
    helper = current_app.config.get("BARCODE_LOOKUP_HELPER_URL")
    if not helper:
        return _lookup_in_process(barcode, provider_key)
    return _lookup_via_helper(helper, barcode, provider_key)


def _lookup_via_helper(helper_url: str, barcode: str, provider_key: str) -> ProductSuggestion:
    if not _settings.BARCODE_RE.match(barcode or ""):
        raise LookupUnavailable("not a valid barcode")
    if provider_key not in _settings.BARCODE_PROVIDERS:
        raise LookupUnavailable(f"unknown lookup provider {provider_key!r}")
    session = requests.Session()
    session.trust_env = False        # no proxy: this is a call to a container on our own network
    try:
        response = session.get(
            helper_url.rstrip("/") + "/lookup", params={"barcode": barcode},
            timeout=_HELPER_TIMEOUT, allow_redirects=False, stream=True,
            headers={"Accept": "application/json"},
        )
        try:
            body = response.raw.read(_HELPER_MAX_BYTES + 1, decode_content=True)
            status = response.status_code
        finally:
            response.close()
    except requests.RequestException as exc:
        raise LookupUnavailable("the lookup helper did not respond") from exc
    if len(body) > _HELPER_MAX_BYTES:
        raise LookupUnavailable("the lookup helper's answer was too large")
    if status != 200:
        raise LookupUnavailable("that barcode was not found" if status == 404 else f"the lookup helper returned {status}")
    try:
        import json
        data = json.loads(body.decode("utf-8", errors="replace"))
    except ValueError as exc:
        raise LookupUnavailable("the lookup helper's answer was not valid JSON") from exc
    # Treated as untrusted like any third-party answer: only these fields, bounded.
    from egress.lookup import _clean
    name = _clean(data.get("name") if isinstance(data, dict) else None, 200)
    if not name:
        raise LookupUnavailable("that barcode was not found")
    return ProductSuggestion(
        name=name, brand=_clean(data.get("brand"), 120), provider=provider_key,
    )
