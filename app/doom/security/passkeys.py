"""WebAuthn / FIDO2 passkey ceremonies built on Yubico ``fido2`` (#372).

Security invariants enforced here:
* Relying Party identity (``WEBAUTHN_RP_ID``) and allowed origins
  (``WEBAUTHN_ORIGINS``) come from configuration derived from ``PUBLIC_BASE_URL``,
  never from the inbound ``Host`` header (T-14).
* Cross-origin framed ceremonies are refused (``verify_top_origin=reject_cross_origin``).
* Registration requests discoverable credentials (``residentKey="required"``) with
  ``userVerification="required"`` and ``attestation="none"`` (privacy-preserving).
* Authentication uses discoverable credentials (empty ``allowCredentials`` -> zero
  username enumeration, T-02) with ``userVerification="required"`` so a passkey sign-in
  proves both key possession and user verification (phishing-resistant MFA).
* Signature counter regression (when either stored or reported counter is non-zero)
  raises :class:`PasskeyCloneError` so cloned authenticators are refused and audited.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fido2 import cbor
from fido2.cose import CoseKey
from fido2.server import Fido2Server, reject_cross_origin
from fido2.utils import websafe_decode
from fido2.webauthn import (
    AttestationConveyancePreference,
    AttestedCredentialData,
    AuthenticatorData,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from flask import current_app

from .. import validation as v
from ..models import User, UserPasskey


class PasskeyError(Exception):
    """A WebAuthn registration or authentication ceremony failed verification."""


class PasskeyCloneError(PasskeyError):
    """Authenticator sign counter failed to advance, suggesting a cloned key."""


@dataclass(frozen=True)
class RegisteredPasskey:
    credential_id: bytes
    public_key: bytes
    sign_count: int
    transports: str | None
    backup_eligible: bool
    backup_state: bool


@dataclass(frozen=True)
class VerifiedAssertion:
    sign_count: int
    backup_eligible: bool
    backup_state: bool


def _server() -> Fido2Server:
    rp_id = current_app.config["WEBAUTHN_RP_ID"]
    rp_name = current_app.config["WEBAUTHN_RP_NAME"]
    allowed_origins = frozenset(current_app.config["WEBAUTHN_ORIGINS"])

    return Fido2Server(
        PublicKeyCredentialRpEntity(id=rp_id, name=rp_name),
        attestation=AttestationConveyancePreference.NONE,
        verify_origin=lambda origin: origin in allowed_origins,
        verify_top_origin=reject_cross_origin,
        timeout=v.PASSKEY_CHALLENGE_SECONDS * 1000,
    )


def _plain_state(state: dict[str, Any]) -> dict[str, Any]:
    """Convert ``Fido2Server`` state to plain JSON-safe primitives for the session cookie."""
    uv = state.get("user_verification")
    out: dict[str, Any] = {
        "challenge": str(state["challenge"]),
        "user_verification": uv.value if hasattr(uv, "value") else (str(uv) if uv else None),
    }
    if "allowed_algorithms" in state:
        out["allowed_algorithms"] = [int(a) for a in state["allowed_algorithms"]]
    return out


def as_attested_credential_data(passkey: UserPasskey) -> AttestedCredentialData:
    """Reconstruct ``AttestedCredentialData`` from a stored :class:`UserPasskey` row."""
    cose_key = CoseKey.parse(cbor.decode(passkey.public_key))
    return AttestedCredentialData.create(b"\x00" * 16, passkey.credential_id, cose_key)


def _sanitize_transports(raw: Any) -> str | None:
    if not isinstance(raw, list):
        return None
    clean: list[str] = []
    for item in raw:
        if isinstance(item, str) and item in v.PASSKEY_TRANSPORTS and item not in clean:
            clean.append(item)
    return ",".join(clean) if clean else None


def begin_registration(user: User, existing: list[UserPasskey]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Create ``PublicKeyCredentialCreationOptions`` and session state for ``user``."""
    server = _server()
    user_entity = PublicKeyCredentialUserEntity(
        id=user.id.bytes,
        name=user.username,
        display_name=user.label,
    )
    credentials = [as_attested_credential_data(p) for p in existing]
    options, state = server.register_begin(
        user_entity,
        credentials=credentials,
        resident_key_requirement=ResidentKeyRequirement.REQUIRED,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return dict(options), _plain_state(state)


def complete_registration(state: dict[str, Any], response_data: Any) -> RegisteredPasskey:
    """Verify a browser ``navigator.credentials.create`` JSON response."""
    if not isinstance(response_data, dict):
        raise PasskeyError("registration response must be a JSON object")

    server = _server()
    try:
        auth_data = server.register_complete(state, response_data)
    except Exception as exc:
        raise PasskeyError(f"registration verification failed: {exc}") from exc

    cred_data = auth_data.credential_data
    if cred_data is None:
        raise PasskeyError("authenticator returned no credential data")
    if not (auth_data.flags & AuthenticatorData.FLAG.UP) or not (
        auth_data.flags & AuthenticatorData.FLAG.UV
    ):
        raise PasskeyError("user verification is required")

    inner = response_data.get("response") if isinstance(response_data.get("response"), dict) else {}
    transports = _sanitize_transports(inner.get("transports"))

    return RegisteredPasskey(
        credential_id=bytes(cred_data.credential_id),
        public_key=cbor.encode(cred_data.public_key),
        sign_count=int(auth_data.counter),
        transports=transports,
        backup_eligible=bool(auth_data.flags & AuthenticatorData.FLAG.BE),
        backup_state=bool(auth_data.flags & AuthenticatorData.FLAG.BS),
    )


def begin_authentication() -> tuple[dict[str, Any], dict[str, Any]]:
    """Create discoverable ``PublicKeyCredentialRequestOptions`` (no username required)."""
    server = _server()
    options, state = server.authenticate_begin(
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return dict(options), _plain_state(state)


def extract_credential_id(response_data: Any) -> bytes:
    """Extract and base64url-decode the raw credential identifier from an assertion payload."""
    if not isinstance(response_data, dict):
        raise PasskeyError("authentication response must be a JSON object")
    raw_id = response_data.get("rawId") or response_data.get("id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise PasskeyError("missing credential id")
    try:
        decoded = websafe_decode(raw_id.strip())
    except Exception as exc:
        raise PasskeyError("invalid credential id encoding") from exc
    if not decoded or len(decoded) > 1024:
        raise PasskeyError("invalid credential id length")
    return decoded


def complete_authentication(
    state: dict[str, Any],
    passkey: UserPasskey,
    response_data: Any,
) -> VerifiedAssertion:
    """Verify a browser ``navigator.credentials.get`` JSON response against ``passkey``."""
    if not isinstance(response_data, dict):
        raise PasskeyError("authentication response must be a JSON object")

    server = _server()
    cred = as_attested_credential_data(passkey)
    try:
        server.authenticate_complete(state, [cred], response_data)
    except Exception as exc:
        raise PasskeyError(f"assertion verification failed: {exc}") from exc

    try:
        raw_auth_data = websafe_decode(response_data["response"]["authenticatorData"])
        auth_data = AuthenticatorData(raw_auth_data)
    except Exception as exc:
        raise PasskeyError("could not parse authenticator data") from exc

    if not (auth_data.flags & AuthenticatorData.FLAG.UP) or not (
        auth_data.flags & AuthenticatorData.FLAG.UV
    ):
        raise PasskeyError("user verification is required")

    old_count = int(passkey.sign_count or 0)
    new_count = int(auth_data.counter)
    # WebAuthn Level 2 §7.2 step 21: synced passkeys may keep sign_count at 0,
    # so only a non-advancing counter when either value is non-zero flags a clone.
    if (old_count > 0 or new_count > 0) and new_count <= old_count:
        raise PasskeyCloneError("authenticator sign counter did not advance")

    return VerifiedAssertion(
        sign_count=new_count,
        backup_eligible=bool(auth_data.flags & AuthenticatorData.FLAG.BE),
        backup_state=bool(auth_data.flags & AuthenticatorData.FLAG.BS),
    )
