"""The egress-only mail relay helper (#371): sends outbound email without giving ``web`` egress.

Follows the same isolation boundary as ``egress.helper`` (D-63):

* ``web`` stays off the ``edge`` network and POSTs a small JSON message to this helper
  over ``internal`` (``http://mail:8082/send``).
* This helper connects to the operator's **existing** SMTP submission relay (no mail
  server to run) using STARTTLS or SMTPS with verified TLS certificates.
* It imports nothing from ``doom``, holds no database access, no session key and no user
  records, and never logs message bodies, tokens or recipient addresses.
"""

from __future__ import annotations

import email.policy
import hmac
import json
import logging
import os
import smtplib
import ssl
import sys
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

logger = logging.getLogger("egress.mail_helper")

PORT = 8082
MAX_BODY_BYTES = 16 * 1024
MAX_SUBJECT_LEN = 200
MAX_EMAIL_LEN = 254
MAX_TEXT_LEN = 8192
SMTP_TIMEOUT = 10.0


class MailConfigError(RuntimeError):
    """SMTP relay configuration is incomplete or invalid."""


def _read_secret(name: str) -> str:
    path = os.environ.get(f"{name}_FILE", "").strip()
    if path:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return handle.read().strip()
        except OSError as exc:
            raise MailConfigError(f"{name}_FILE could not be read: {exc}") from exc
    return os.environ.get(name, "").strip()


def _smtp_config() -> dict[str, object]:
    host = os.environ.get("SMTP_HOST", "").strip()
    sender = os.environ.get("SMTP_FROM", "").strip()
    if not host or not sender:
        raise MailConfigError("SMTP_HOST and SMTP_FROM are required")
    if any(ch in host for ch in ("\r", "\n", "\x00")) or any(ch in sender for ch in ("\r", "\n", "\x00")):
        raise MailConfigError("SMTP_HOST and SMTP_FROM must not contain control characters")

    tls_mode = os.environ.get("SMTP_TLS", "starttls").strip().lower() or "starttls"
    if tls_mode not in {"starttls", "smtps"}:
        raise MailConfigError(f"SMTP_TLS must be 'starttls' or 'smtps', got {tls_mode!r}")

    default_port = 465 if tls_mode == "smtps" else 587
    raw_port = os.environ.get("SMTP_PORT", "").strip()
    try:
        port = int(raw_port) if raw_port else default_port
    except ValueError as exc:
        raise MailConfigError(f"SMTP_PORT must be an integer, got {raw_port!r}") from exc
    if not 1 <= port <= 65535:
        raise MailConfigError(f"SMTP_PORT out of range: {port}")

    return {
        "host": host,
        "port": port,
        "tls": tls_mode,
        "sender": sender,
        "user": os.environ.get("SMTP_USER", "").strip() or None,
        "password": _read_secret("SMTP_PASSWORD") or None,
    }


def _helper_token() -> str | None:
    return _read_secret("MAIL_HELPER_TOKEN") or None


def validate_payload(data: object) -> tuple[str, str, str]:
    """Validate incoming JSON payload and return ``(to, subject, text)``."""
    if not isinstance(data, dict):
        raise ValueError("payload must be a JSON object")

    to = data.get("to")
    subject = data.get("subject")
    text = data.get("text")

    if not isinstance(to, str) or not to.strip():
        raise ValueError("recipient is required")
    to = to.strip()
    if len(to) > MAX_EMAIL_LEN or any(ch in to for ch in ("\r", "\n", "\x00")) or any(ch.isspace() for ch in to) or "@" not in to:
        raise ValueError("recipient is invalid")

    if not isinstance(subject, str) or not subject.strip():
        raise ValueError("subject is required")
    subject = subject.strip()
    if len(subject) > MAX_SUBJECT_LEN or any(ch in subject for ch in ("\r", "\n", "\x00")):
        raise ValueError("subject is invalid")

    if not isinstance(text, str) or not text.strip() or "\x00" in text or len(text) > MAX_TEXT_LEN:
        raise ValueError("text is invalid")

    return to, subject, text


def send_via_smtp(to: str, subject: str, text: str, cfg: dict[str, object] | None = None) -> None:
    """Send one plain-text email through the configured SMTP submission relay."""
    config = cfg or _smtp_config()
    msg = EmailMessage(policy=email.policy.SMTP)
    msg["From"] = str(config["sender"])
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(text, subtype="plain", charset="utf-8")

    context = ssl.create_default_context()
    host = str(config["host"])
    port = int(config["port"])  # type: ignore[arg-type]

    if config["tls"] == "smtps":
        client: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=SMTP_TIMEOUT, context=context)
    else:
        client = smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT)

    with client:
        client.ehlo()
        if config["tls"] == "starttls":
            client.starttls(context=context)
            client.ehlo()
        if config["user"]:
            client.login(str(config["user"]), str(config["password"] or ""))
        client.send_message(msg)


class Handler(BaseHTTPRequestHandler):
    server_version = "doom-mail-egress"
    sys_version = ""

    def _send(self, status: int, body: dict) -> None:
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _configured(self) -> bool:
        try:
            _smtp_config()
            return True
        except MailConfigError:
            return False

    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        if parts.path == "/healthz":
            return self._send(200, {"ok": True, "configured": self._configured()})
        return self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        parts = urlsplit(self.path)
        if parts.path != "/send":
            return self._send(404, {"error": "not found"})

        try:
            expected_token = _helper_token()
        except MailConfigError:
            logger.error("mail_failed reason=token_file_unreadable")
            return self._send(503, {"error": "mail helper token could not be loaded"})

        if expected_token:
            auth = self.headers.get("Authorization", "")
            prefix = "Bearer "
            supplied = auth[len(prefix):] if auth.startswith(prefix) else ""
            if not hmac.compare_digest(supplied, expected_token):
                return self._send(401, {"error": "unauthorized"})

        raw_length = self.headers.get("Content-Length", "")
        try:
            length = int(raw_length)
        except ValueError:
            return self._send(400, {"error": "content-length required"})
        if length <= 0 or length > MAX_BODY_BYTES:
            return self._send(413 if length > MAX_BODY_BYTES else 400, {"error": "invalid body size"})

        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            to, subject, text = validate_payload(data)
        except (UnicodeDecodeError, ValueError) as exc:
            return self._send(400, {"error": str(exc)[:120]})

        try:
            cfg = _smtp_config()
        except MailConfigError as exc:
            logger.warning("mail_failed reason=unconfigured")
            return self._send(503, {"error": str(exc)[:120]})

        try:
            send_via_smtp(to, subject, text, cfg)
        except (smtplib.SMTPException, OSError) as exc:
            logger.warning("mail_failed reason=%s", type(exc).__name__)
            return self._send(502, {"error": "smtp delivery failed"})

        logger.info("mail_sent")
        return self._send(200, {"ok": True})

    def log_message(self, *args):  # never log request lines or payloads
        pass


def main() -> None:
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)  # nosec B104: internal network only
    logger.info("mail egress helper listening on %s", PORT)
    server.serve_forever()


if __name__ == "__main__":
    main()
