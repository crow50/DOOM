"""Logs carry identifiers and outcomes, never what a person typed (#283).

Drives representative flows with a distinctive marker in every field a person can
fill in (names, descriptions, notes, reasons, holders, link labels and URLs,
filenames, search terms, share PINs) while capturing everything the application
logs, formatted exactly as in production. The test fails if a marker appears in
any record.

The markers are long and unusual so that a hit cannot be an accident. The proxy's
access log is covered by a check on the Caddyfile: it has none, and one that
appears must be reviewed against this test. Gunicorn's access log is driven
directly with a request carrying markers in its path and query.
"""

from __future__ import annotations

import io
import logging
import pathlib

import pytest
from PIL import Image

from conftest import login, make_user
from doom.extensions import db
from doom.models import Item, Location
from doom.security import av
from doom.security.gunicorn_logging import JsonAccessLogger
from doom.security.logging import JsonFormatter

PASSWORD = "a-long-enough-passphrase"
TAG = "qz7kvx"          # unlikely in any word, UUID, hex digest or route


def mark(what: str) -> str:
    return f"MK{TAG}{what}"


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.setFormatter(JsonFormatter())
        self.lines: list[str] = []

    def emit(self, record):
        self.lines.append(self.format(record))


@pytest.fixture
def logs(app, tmp_path, monkeypatch):
    monkeypatch.setitem(app.config, "UPLOAD_DIR", str(tmp_path))
    monkeypatch.setattr(av, "scan", lambda *a, **k: None)
    # Another test's alembic fileConfig can leave application loggers disabled.
    for existing in logging.root.manager.loggerDict.values():
        if isinstance(existing, logging.Logger):
            existing.disabled = False
    handler = Capture()
    root = logging.getLogger()
    previous = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    yield handler
    root.removeHandler(handler)
    root.setLevel(previous)


def _png(colour="red"):
    buf = io.BytesIO()
    Image.new("RGB", (8, 8), colour).save(buf, "PNG")
    buf.seek(0)
    return buf


def _assert_no_markers(handler: Capture):
    joined = "\n".join(handler.lines)
    assert handler.lines, "nothing was logged, so this test proves nothing"
    leaked = sorted({line for line in joined.splitlines() if f"MK{TAG}" in line})
    assert not leaked, "content reached the log:\n" + "\n".join(leaked[:5])


def test_the_flows_log_no_content(app, client, logs):
    # Register and sign in, and fail to.
    name = mark("user")
    client.post("/register", data={"username": name, "password": PASSWORD,
                                   "confirm": PASSWORD})
    client.post("/login", data={"username": mark("nobody"), "password": "wrong-password-1"})
    client.post("/login", data={"username": name, "password": "wrong-password-2"})

    # make_user rather than the register form: registering is covered above and
    # its form may change; the rest of the flows need a signed-in account.
    user = make_user("flowuser")
    login(client, "flowuser")

    # Locations and items, with a marker in every text field.
    client.post("/locations/new", data={"name": mark("shed"), "kind": "bin", "parent_id": ""})
    place = Location.query.filter_by(owner_id=user.id).first()
    client.post("/items/new", data={
        "name": mark("drill"), "description": mark("description"), "quantity": "3",
        "location_id": str(place.id), "barcode": "",
    })
    item = Item.query.filter_by(owner_id=user.id).first()
    client.post(f"/items/{item.id}/edit", data={
        "name": mark("drill2"), "description": mark("description2"), "quantity": "3",
        "location_id": str(place.id), "barcode": "",
    })
    client.post(f"/items/{item.id}/adjust", data={"delta": "2", "reason": mark("reason")})
    client.post(f"/items/{item.id}/move", data={"location_id": str(place.id),
                                                "reason": mark("movereason")})
    client.post("/items/quick", data={"name": mark("captured")})

    # A file with a marker in its name, and one that is rejected.
    client.post(f"/files/upload/item/{item.id}", data={"file": (_png(), mark("photo") + ".png")},
                content_type="multipart/form-data")
    client.post(f"/files/upload/item/{item.id}",
                data={"file": (io.BytesIO(b"not an image"), mark("bad") + ".png")},
                content_type="multipart/form-data")
    client.post(f"/links/item/{item.id}", data={
        "label": mark("label"), "url": f"https://example.com/{mark('path')}",
    })

    # Sharing with a PIN, then checking out and returning.
    client.post(f"/labels/item/{item.id}", data={"enabled": "y", "pin": mark("pin") + "1",
                                                  "expires": "keep"})
    client.post(f"/items/{item.id}/checkout", data={
        "holder_name": mark("holder"), "quantity": "1", "note": mark("note"),
    })


    # Search and listing with a marker in the query string.
    client.get(f"/search?q={mark('term')}")
    client.get(f"/items/?q={mark('filter')}")

    # A denial: someone else's item.
    other = make_user("intruder")
    login(client, "intruder")
    client.get(f"/items/{item.id}")
    client.post(f"/items/{item.id}/edit", data={"name": mark("intrusion")})

    # Every flow above must have actually run, or the absence of a marker in the
    # log would only mean the request was refused before it did anything.
    from doom.models import Attachment, Checkout, DocLink
    db.session.expire_all()
    assert db.session.get(Item, item.id).name == mark("drill2")
    assert db.session.get(Item, item.id).quantity == 5
    assert Attachment.query.filter_by(item_id=item.id).count() == 1
    assert DocLink.query.filter_by(item_id=item.id).count() == 1
    assert Checkout.query.filter_by(item_id=item.id).count() >= 1
    assert db.session.get(Item, item.id).share_pin_hash
    assert Item.query.filter_by(name=mark("captured")).count() == 1

    _assert_no_markers(logs)


def test_gunicorn_access_log_drops_the_query_string_and_the_referer_query():
    import datetime

    class Cfg:
        accesslog = "-"
        logconfig = None
        logconfig_dict = {}
        logconfig_json = None
        syslog = False
        disable_redirect_access_to_syslog = True
        errorlog = "-"
        loglevel = "info"
        capture_output = False
        access_log_format = "%(h)s"

        def __getattr__(self, name):
            return None

    class Resp:
        status = "200 OK"
        sent = 10

    buffer = io.StringIO()
    logger = JsonAccessLogger(Cfg())
    logger.access_log.handlers = [logging.StreamHandler(buffer)]
    logger.access_log.setLevel(logging.INFO)
    logger.access(
        Resp(), None,
        {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/search",
            "QUERY_STRING": f"q={mark('query')}",
            "RAW_URI": f"/search?q={mark('query')}",
            "SERVER_PROTOCOL": "HTTP/1.1",
            "REMOTE_ADDR": "10.0.0.9",
            "HTTP_REFERER": f"https://doom.example/search?q={mark('refq')}",
            "HTTP_USER_AGENT": "pytest",
        },
        datetime.timedelta(microseconds=1000),
    )
    line = buffer.getvalue()
    assert "/search" in line, "the access record was not written, so this proves nothing"
    assert f"MK{TAG}" not in line


def test_the_checker_catches_a_deliberate_leak(logs):
    """The acceptance check: logging content makes _assert_no_markers fail."""
    logging.getLogger("doom.test").warning("item named %s was edited", mark("leaked"))
    with pytest.raises(AssertionError, match="content reached the log"):
        _assert_no_markers(logs)


def test_the_proxy_has_no_access_log_to_leak_a_path():
    """Caddy writes no access log unless a log directive asks for one. If one is
    added, it has to be reviewed against this test before it ships."""
    caddyfile = pathlib.Path(__file__).resolve().parents[2] / "caddy" / "Caddyfile"
    directives = [
        line.strip() for line in caddyfile.read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert not any(d == "log" or d.startswith("log ") or d.startswith("log{") for d in directives), (
        "the Caddyfile now has a log directive: make sure it records no path or query "
        "string, then extend this test to cover it"
    )
