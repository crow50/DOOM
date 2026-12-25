"""The second factor's seed, sealed with the app's TOTP key (#65).

A thin layer over :mod:`doom.security.secretbox` that knows where the keys live
(``TOTP_KEY``, ``TOTP_KEY_PREVIOUS`` in the app config) and what an unreadable
seed means for sign-in. The model's ``User.totp_secret`` property is the only
caller on the request path.
"""

from __future__ import annotations

import logging
import uuid

from flask import current_app

from . import secretbox

logger = logging.getLogger(__name__)


def current_key() -> bytes:
    return secretbox.parse_key(current_app.config["TOTP_KEY"])


def keys() -> list[bytes]:
    """Current key first, then the previous one, if any."""
    found = [current_key()]
    previous = current_app.config.get("TOTP_KEY_PREVIOUS")
    if previous:
        found.append(secretbox.parse_key(previous))
    return found


def seal(plaintext: str, user_id: uuid.UUID) -> str:
    return secretbox.seal(plaintext, user_id, key=current_key())


def read(user) -> str | None:
    """The user's seed, or None when it cannot be opened (logged, never raised).

    Raising here would turn a lost key into a server error on every page that
    asks whether the user has a second factor. None means "cannot verify a
    code": sign-in then accepts only a recovery code, and the operator can
    clear the factor with ``flask reset-totp``.
    """
    try:
        return secretbox.open_(user.totp_secret_enc, user.id, keys=keys())
    except secretbox.SecretBoxError as exc:
        logger.error(
            "totp_seed_unreadable",
            extra={"extra_fields": {"user_id": str(user.id), "reason": str(exc)}},
        )
        return None


def sealed_with_current_key(token: str) -> bool:
    return secretbox.token_key_id(token) == secretbox.key_id(current_key())
