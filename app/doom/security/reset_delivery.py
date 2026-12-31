"""Opt-in email dispatch for verification codes and password resets (#371).

DOOM does not run a mail server, and ``web`` has no route off the host (D-63).
When ``PASSWORD_RESET_DELIVERY`` is unset (the default), nothing is ever
dispatched and email-based reset stays off.

When configured, two process-friendly backends are supported:

* ``spool``: writes one atomic JSON file (mode 0600) per message into
  ``PASSWORD_RESET_OUTBOX_DIR`` so an external host process (cron, systemd path
  unit, ``msmtp``, or a custom script) can deliver it and remove the file.
* ``webhook``: POSTs a JSON payload over the internal network to
  ``PASSWORD_RESET_WEBHOOK_URL`` (for example a local sidecar or the opt-in
  ``egress.mail_helper`` container at ``http://mail:8082/send``).

Security invariants:
* Header/SMTP injection defence: ``to`` and ``subject`` reject CR, LF and NUL.
* Secret hygiene (#283): tokens, reset links, message bodies and recipient
  addresses are never written to application logs.
"""

from __future__ import annotations

import json
import logging
import os
import uuid

import requests
from flask import current_app

from .. import validation as v
from ..models import utcnow

logger = logging.getLogger(__name__)

_WEBHOOK_TIMEOUT = (2.0, 10.0)
_MAX_SUBJECT_LEN = 200
_MAX_TEXT_LEN = 8192


class DeliveryError(RuntimeError):
    """Message could not be handed off to the configured delivery process."""


def is_enabled() -> bool:
    """True when an email delivery backend is configured."""
    return current_app.config.get("PASSWORD_RESET_DELIVERY") in v.PASSWORD_RESET_DELIVERY_MODES


def _reject_control_chars(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DeliveryError(f"{field_name} is empty")
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise DeliveryError(f"{field_name} contains forbidden control characters")
    return value.strip()


def _validate_recipient(raw: str) -> str:
    addr = _reject_control_chars(raw, "recipient")
    if len(addr) > v.EMAIL_MAX or any(ch.isspace() for ch in addr) or "@" not in addr:
        raise DeliveryError("recipient is not a valid email address")
    return addr


def send_message(
    *,
    to: str,
    subject: str,
    text: str,
    kind: str,
    metadata: dict[str, object] | None = None,
) -> None:
    """Deliver one outbound message through the configured backend.

    Raises :class:`DeliveryError` when delivery is disabled, inputs are invalid,
    or the backend fails.
    """
    mode = current_app.config.get("PASSWORD_RESET_DELIVERY")
    if mode not in v.PASSWORD_RESET_DELIVERY_MODES:
        raise DeliveryError("email delivery is not configured")

    recipient = _validate_recipient(to)
    clean_subject = _reject_control_chars(subject, "subject")
    if len(clean_subject) > _MAX_SUBJECT_LEN:
        raise DeliveryError("subject exceeds maximum length")
    if not isinstance(text, str) or not text.strip() or "\x00" in text or len(text) > _MAX_TEXT_LEN:
        raise DeliveryError("message body is invalid")

    payload: dict[str, object] = {
        "kind": kind,
        "to": recipient,
        "subject": clean_subject,
        "text": text,
        "created_at": utcnow().isoformat(),
    }
    if metadata:
        payload.update(metadata)

    if mode == "spool":
        _deliver_spool(payload, kind=kind)
        backend = "spool"
    else:
        _deliver_webhook(payload, kind=kind)
        backend = "webhook"

    logger.info(
        "mail_dispatched",
        extra={"extra_fields": {"kind": kind, "backend": backend}},
    )


def _deliver_spool(payload: dict[str, object], *, kind: str) -> None:
    outbox = current_app.config.get("PASSWORD_RESET_OUTBOX_DIR")
    if not outbox:
        raise DeliveryError("outbox directory is not configured")

    try:
        os.makedirs(outbox, mode=0o700, exist_ok=True)
    except OSError as exc:
        logger.warning(
            "mail_delivery_failed",
            extra={"extra_fields": {"kind": kind, "backend": "spool", "reason": "mkdir_failed"}},
        )
        raise DeliveryError("could not prepare outbox directory") from exc

    stamp = utcnow().strftime("%Y%m%dT%H%M%S%fZ")
    token_id = uuid.uuid4().hex
    tmp_path = os.path.join(outbox, f".tmp-{token_id}.json")
    final_path = os.path.join(outbox, f"{stamp}-{kind}-{token_id}.json")
    encoded = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")

    fd: int | None = None
    try:
        fd = os.open(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = None
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, final_path)
    except OSError as exc:
        if fd is not None:
            os.close(fd)
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        logger.warning(
            "mail_delivery_failed",
            extra={"extra_fields": {"kind": kind, "backend": "spool", "reason": "write_failed"}},
        )
        raise DeliveryError("could not write outbox message") from exc


def _deliver_webhook(payload: dict[str, object], *, kind: str) -> None:
    url = current_app.config.get("PASSWORD_RESET_WEBHOOK_URL")
    if not url:
        raise DeliveryError("webhook URL is not configured")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    token = current_app.config.get("PASSWORD_RESET_WEBHOOK_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    session = requests.Session()
    session.trust_env = False  # internal network / explicit target; never follow env proxy
    try:
        response = session.post(
            url,
            json=payload,
            headers=headers,
            timeout=_WEBHOOK_TIMEOUT,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        logger.warning(
            "mail_delivery_failed",
            extra={"extra_fields": {"kind": kind, "backend": "webhook", "reason": "request_error"}},
        )
        raise DeliveryError("delivery webhook did not respond") from exc

    if not 200 <= response.status_code < 300:
        logger.warning(
            "mail_delivery_failed",
            extra={
                "extra_fields": {
                    "kind": kind,
                    "backend": "webhook",
                    "status": response.status_code,
                }
            },
        )
        raise DeliveryError(f"delivery webhook returned {response.status_code}")
