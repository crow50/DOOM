"""Encrypt a small secret before it is stored, with a key that is not in the database (#65).

Used for one thing today: the second factor's seed (``users.totp_secret``). A
seed in plain text means anyone who can read the ``users`` table, or a dump of
it (``make backup`` writes one), can generate every enrolled account's codes.
Here the database holds only ciphertext, and the key is a file secret
(``secrets/totp_key``, read like ``SECRET_KEY``), so a dump alone is not enough.

**Not a defence against a compromised ``web`` process**, which holds the key and
the database credentials. It narrows who can read the seed: a database dump,
a backup, a read-only SQL account or SQL injection that reads but does not run
code. See docs/THREAT-MODEL.md T-59.

**Format.** ``v1.<key id>.<base64url(nonce || ciphertext || tag)>``. AES-256-GCM
with a fresh 96-bit random nonce per encryption. The user's id is the
associated data, so a ciphertext copied onto another account's row does not
decrypt (and an attacker who can write the table cannot give themselves
someone else's factor). The key id is the first eight hex digits of SHA-256 of
the key: it says which key sealed a value, so a rotation can find what is still
under the old one and a wrong key is reported as such. It is not secret.

**Keys.** ``TOTP_KEY`` seals new values. ``TOTP_KEY_PREVIOUS`` (optional) only
opens values sealed before a rotation; ``flask totp-reencrypt`` moves everything
to the current key. Each is 64 hex characters (``openssl rand -hex 32``).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import secrets
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = "v1"
_NONCE_BYTES = 12
_PURPOSE = b"doom:totp-seed:v1:"


class SecretBoxError(Exception):
    """A key is unusable, or a stored value cannot be opened with the keys held."""


class UnknownKey(SecretBoxError):
    """The value was sealed with a key this process does not have."""


def parse_key(value: str) -> bytes:
    """A key from its file form: exactly 64 hex characters."""
    text = (value or "").strip()
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise SecretBoxError("The TOTP key must be 64 hexadecimal characters.") from exc
    if len(raw) != 32 or len(text) != 64:
        raise SecretBoxError("The TOTP key must be 64 hexadecimal characters (32 bytes).")
    return raw


def key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:8]


def _aad(user_id: uuid.UUID) -> bytes:
    return _PURPOSE + user_id.bytes


def seal(plaintext: str, user_id: uuid.UUID, *, key: bytes) -> str:
    nonce = secrets.token_bytes(_NONCE_BYTES)
    sealed = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), _aad(user_id))
    body = base64.urlsafe_b64encode(nonce + sealed).decode("ascii").rstrip("=")
    return f"{VERSION}.{key_id(key)}.{body}"


def open_(token: str, user_id: uuid.UUID, *, keys: list[bytes]) -> str:
    """The plaintext, or a :class:`SecretBoxError` saying why not."""
    try:
        version, wanted, body = token.split(".", 2)
    except ValueError as exc:
        raise SecretBoxError("The stored value is not in a known format.") from exc
    if version != VERSION:
        raise SecretBoxError(f"The stored value uses format {version!r}, which this build cannot read.")

    candidates = [k for k in keys if key_id(k) == wanted]
    if not candidates:
        raise UnknownKey(f"The value was sealed with key {wanted}, which is not configured.")
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError) as exc:
        raise SecretBoxError("The stored value is damaged.") from exc
    nonce, sealed = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
    try:
        return AESGCM(candidates[0]).decrypt(nonce, sealed, _aad(user_id)).decode("utf-8")
    except InvalidTag as exc:
        # Wrong row (the id is bound in), or the value was altered.
        raise SecretBoxError("The stored value does not belong to this account or was altered.") from exc


def token_key_id(token: str) -> str | None:
    """The key id inside a stored value, or None when it is not in the format."""
    parts = token.split(".", 2)
    return parts[1] if len(parts) == 3 and parts[0] == VERSION else None
