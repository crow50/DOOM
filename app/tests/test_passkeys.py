"""WebAuthn / FIDO2 passkey registration, sign-in, management and recovery (#372, D-79).

Uses a genuine software ECDSA P-256 authenticator that constructs real WebAuthn
``clientDataJSON``, ``authenticatorData``, CBOR ``attestationObject`` and DER
signatures, exercising ``fido2.server.Fido2Server`` verification end to end
without mocking any cryptographic check.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import struct
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.cose import ES256
from fido2.utils import websafe_encode
from fido2.webauthn import AttestedCredentialData, AuthenticatorData

from conftest import login
from doom import validation as v
from doom.extensions import db
from doom.models import AuditLog, User, UserPasskey, UserSession, utcnow
from doom.security import totp
from doom.security.account_deletion import delete_account

PASSWORD = "a-long-enough-passphrase"


def _origin_for(app) -> str:
    return app.config["WEBAUTHN_ORIGINS"][0]


def _rp_id_for(app) -> str:
    return app.config["WEBAUTHN_RP_ID"]


class SoftAuthenticator:
    """Minimal software WebAuthn authenticator (ES256 / P-256) for real ceremony tests."""

    def __init__(self, *, credential_id: bytes | None = None, sign_count: int = 0):
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = credential_id or secrets.token_bytes(32)
        self.sign_count = sign_count

    def _cose_public_key(self) -> ES256:
        return ES256.from_cryptography_key(self.private_key.public_key())

    def make_credential(
        self,
        options: dict,
        *,
        origin: str,
        rp_id: str | None = None,
        uv: bool = True,
        be: bool = True,
        bs: bool = True,
        transports: list[str] | None = None,
    ) -> dict:
        pk = options["publicKey"]
        effective_rp_id = rp_id or pk["rp"]["id"]
        client_data = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": pk["challenge"],
                "origin": origin,
                "crossOrigin": False,
            }
        ).encode("utf-8")

        flags = AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.AT
        if uv:
            flags |= AuthenticatorData.FLAG.UV
        if be:
            flags |= AuthenticatorData.FLAG.BE
        if bs:
            flags |= AuthenticatorData.FLAG.BS

        cred_data = AttestedCredentialData.create(
            b"\x00" * 16, self.credential_id, self._cose_public_key()
        )
        rp_hash = hashlib.sha256(effective_rp_id.encode("utf-8")).digest()
        auth_data = rp_hash + struct.pack(">BI", flags, self.sign_count) + bytes(cred_data)
        att_obj = cbor.encode({"fmt": "none", "attStmt": {}, "authData": auth_data})

        encoded_id = websafe_encode(self.credential_id)
        return {
            "id": encoded_id,
            "rawId": encoded_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": websafe_encode(client_data),
                "attestationObject": websafe_encode(att_obj),
                "transports": transports if transports is not None else ["internal", "hybrid"],
            },
        }

    def get_assertion(
        self,
        options: dict,
        *,
        origin: str,
        rp_id: str | None = None,
        uv: bool = True,
        be: bool = True,
        bs: bool = True,
        counter: int | None = None,
        tamper_signature: bool = False,
        user_handle: bytes | None = None,
    ) -> dict:
        pk = options["publicKey"]
        effective_rp_id = rp_id or pk["rpId"]
        client_data = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": pk["challenge"],
                "origin": origin,
                "crossOrigin": False,
            }
        ).encode("utf-8")

        flags = AuthenticatorData.FLAG.UP
        if uv:
            flags |= AuthenticatorData.FLAG.UV
        if be:
            flags |= AuthenticatorData.FLAG.BE
        if bs:
            flags |= AuthenticatorData.FLAG.BS

        count = self.sign_count if counter is None else counter
        rp_hash = hashlib.sha256(effective_rp_id.encode("utf-8")).digest()
        auth_data = rp_hash + struct.pack(">BI", flags, count)
        client_hash = hashlib.sha256(client_data).digest()
        sig = self.private_key.sign(auth_data + client_hash, ec.ECDSA(hashes.SHA256()))
        if tamper_signature:
            sig = bytes([sig[0] ^ 0xFF]) + sig[1:]

        encoded_id = websafe_encode(self.credential_id)
        return {
            "id": encoded_id,
            "rawId": encoded_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": websafe_encode(client_data),
                "authenticatorData": websafe_encode(auth_data),
                "signature": websafe_encode(sig),
                "userHandle": websafe_encode(user_handle) if user_handle else None,
            },
        }


def _enrol(
    client,
    auth: SoftAuthenticator,
    *,
    name: str = "Test Key",
    password: str = PASSWORD,
    code: str = "",
    sign_out_others: bool = False,
):
    begin = client.post(
        "/account/passkeys/register/begin",
        json={
            "name": name,
            "current_password": password,
            "code": code,
            "sign_out_others": sign_out_others,
        },
    )
    assert begin.status_code == 200, begin.get_json()
    payload = auth.make_credential(begin.get_json()["options"], origin=_origin_for(client.application))
    complete = client.post("/account/passkeys/register/complete", json=payload)
    assert complete.status_code == 200, complete.get_json()
    return complete.get_json()


class TestPasskeyRegistration:
    def test_enrol_passkey_requires_password_and_stores_credential(self, client, alice):
        login(client, "alice")
        assert client.get("/account/passkeys").status_code == 200

        # Wrong password refused and audited.
        bad = client.post(
            "/account/passkeys/register/begin",
            json={"name": "MacBook", "current_password": "wrong-password-1234"},
        )
        assert bad.status_code == 403
        assert AuditLog.query.filter_by(action="passkey_register_denied", actor_user_id=alice.id).count() == 1

        # Valid ceremony stores passkey and shows it on /account/ and /account/passkeys.
        auth = SoftAuthenticator()
        _enrol(client, auth, name="MacBook Touch ID")

        row = UserPasskey.query.filter_by(user_id=alice.id).one()
        assert row.name == "MacBook Touch ID"
        assert row.credential_id == auth.credential_id
        assert row.backup_eligible and row.backup_state
        assert row.transport_list == ["internal", "hybrid"]
        assert AuditLog.query.filter_by(action="passkey_registered", actor_user_id=alice.id).count() == 1
        assert "1 added" in client.get("/account/").get_data(as_text=True)
        assert "MacBook Touch ID" in client.get("/account/passkeys").get_data(as_text=True)

    def test_enrol_requires_totp_code_when_two_factor_is_enabled(self, app, client, alice):
        secret = totp.new_secret()
        alice.totp_secret = secret
        alice.totp_confirmed_at = utcnow()
        db.session.commit()

        client.post("/login", data={"username": "alice", "password": PASSWORD})
        import time
        client.post("/login/verify", data={"code": totp.code_at(secret, at=time.time() - totp.STEP_SECONDS)})

        # Password alone is refused when TOTP is on.
        missing = client.post(
            "/account/passkeys/register/begin",
            json={"name": "YubiKey", "current_password": PASSWORD, "code": ""},
        )
        assert missing.status_code == 403

        # Password + fresh TOTP code succeeds and advances totp_last_step.
        auth = SoftAuthenticator()
        _enrol(client, auth, name="YubiKey", code=totp.code_at(secret))
        assert UserPasskey.query.filter_by(user_id=alice.id).count() == 1

    def test_sign_out_others_on_enrolment_ends_other_sessions(self, app, client, alice):
        other = app.test_client()
        login(other, "alice")
        login(client, "alice")
        assert other.get("/items/").status_code == 200

        _enrol(client, SoftAuthenticator(), name="New Key", sign_out_others=True)
        assert other.get("/items/").status_code == 302
        assert client.get("/items/").status_code == 200

    def test_registration_rejects_replay_wrong_origin_unverified_and_duplicates(self, client, alice):
        login(client, "alice")
        auth = SoftAuthenticator()

        # Wrong origin refused.
        begin = client.post(
            "/account/passkeys/register/begin",
            json={"name": "Bad Origin", "current_password": PASSWORD},
        )
        bad_origin = auth.make_credential(begin.get_json()["options"], origin="https://evil.invalid")
        assert client.post("/account/passkeys/register/complete", json=bad_origin).status_code == 400

        # Challenge was popped: replaying a valid response against the same session fails.
        valid_after_pop = auth.make_credential(begin.get_json()["options"], origin=_origin_for(client.application))
        assert client.post("/account/passkeys/register/complete", json=valid_after_pop).status_code == 400

        # UV=0 refused.
        begin2 = client.post(
            "/account/passkeys/register/begin",
            json={"name": "No UV", "current_password": PASSWORD},
        )
        no_uv = auth.make_credential(begin2.get_json()["options"], origin=_origin_for(client.application), uv=False)
        assert client.post("/account/passkeys/register/complete", json=no_uv).status_code == 400

        # Duplicate credential_id refused.
        _enrol(client, auth, name="First")
        begin3 = client.post(
            "/account/passkeys/register/begin",
            json={"name": "Duplicate", "current_password": PASSWORD},
        )
        dup_payload = auth.make_credential(begin3.get_json()["options"], origin=_origin_for(client.application))
        assert client.post("/account/passkeys/register/complete", json=dup_payload).status_code == 409


class TestPasskeySignIn:
    def test_discoverable_passkey_signs_in_directly_even_with_totp_enabled(self, app, client, alice):
        login(client, "alice")
        auth = SoftAuthenticator(sign_count=0)
        _enrol(client, auth, name="Phone Passkey")

        # Enable TOTP after enrolment: UV passkey still completes sign-in directly.
        alice.totp_secret = totp.new_secret()
        alice.totp_confirmed_at = utcnow()
        db.session.commit()

        fresh = app.test_client()
        begin = fresh.post("/login/passkey/begin", json={"next": "/items/"})
        assert begin.status_code == 200
        opts = begin.get_json()["options"]
        # Empty allowCredentials: zero username enumeration.
        assert "allowCredentials" not in opts["publicKey"] or not opts["publicKey"]["allowCredentials"]

        assertion = auth.get_assertion(opts, origin=_origin_for(app), counter=0, user_handle=alice.id.bytes)
        done = fresh.post("/login/passkey/complete", json=assertion)
        assert done.status_code == 200
        assert done.get_json()["redirect"] == "/items/"
        assert fresh.get("/items/").status_code == 200
        assert AuditLog.query.filter_by(action="login_passkey", actor_user_id=alice.id).count() == 1
        assert UserSession.query.filter_by(user_id=alice.id, revoked_at=None).count() >= 1

        # Replaying the exact same assertion fails because the challenge was popped.
        replay = app.test_client().post("/login/passkey/complete", json=assertion)
        assert replay.status_code == 400

    def test_unsafe_next_redirect_is_ignored(self, app, client, alice):
        login(client, "alice")
        auth = SoftAuthenticator()
        _enrol(client, auth)

        fresh = app.test_client()
        begin = fresh.post("/login/passkey/begin", json={"next": "https://evil.invalid/phish"})
        assertion = auth.get_assertion(begin.get_json()["options"], origin=_origin_for(app))
        done = fresh.post("/login/passkey/complete", json=assertion)
        assert done.status_code == 200
        assert done.get_json()["redirect"] == "/"

    def test_clone_counter_regression_refused_and_audited(self, app, client, alice):
        login(client, "alice")
        auth = SoftAuthenticator(sign_count=5)
        _enrol(client, auth, name="Hardware Key")

        # Advancing counter (5 -> 6) succeeds.
        fresh = app.test_client()
        begin = fresh.post("/login/passkey/begin", json={})
        ok = fresh.post(
            "/login/passkey/complete",
            json=auth.get_assertion(begin.get_json()["options"], origin=_origin_for(app), counter=6),
        )
        assert ok.status_code == 200
        db.session.expire_all()
        assert UserPasskey.query.filter_by(user_id=alice.id).one().sign_count == 6

        # Non-advancing counter (6 -> 6 or 6 -> 4) refused as suspected clone.
        for bad_count in (6, 4):
            c = app.test_client()
            b = c.post("/login/passkey/begin", json={})
            res = c.post(
                "/login/passkey/complete",
                json=auth.get_assertion(b.get_json()["options"], origin=_origin_for(app), counter=bad_count),
            )
            assert res.status_code == 401
        assert AuditLog.query.filter_by(action="passkey_clone_suspected", object_id=str(alice.id)).count() == 2

    def test_rejects_bad_origin_tampered_sig_no_uv_locked_and_inactive_accounts(self, app, client, alice):
        login(client, "alice")
        auth = SoftAuthenticator()
        _enrol(client, auth)

        def attempt(**kwargs):
            kwargs.setdefault("origin", _origin_for(app))
            c = app.test_client()
            b = c.post("/login/passkey/begin", json={})
            return c.post("/login/passkey/complete", json=auth.get_assertion(b.get_json()["options"], **kwargs))

        assert attempt(origin="https://phish.invalid").status_code == 401
        assert attempt(rp_id="phish.invalid").status_code == 401
        assert attempt(tamper_signature=True).status_code == 401
        assert attempt(uv=False).status_code == 401

        # Locked account refused with the same generic message.
        alice.locked_until = utcnow() + timedelta(minutes=5)
        db.session.commit()
        locked_resp = attempt()
        assert locked_resp.status_code == 401
        assert AuditLog.query.filter_by(action="login_blocked", object_id=str(alice.id)).count() == 1

        # Inactive account refused.
        alice.locked_until = None
        alice.is_active_flag = False
        db.session.commit()
        assert attempt().status_code == 401


class TestPasskeyManagementAndRecovery:
    def test_rename_delete_and_cross_account_isolation(self, app, client, alice, bob):
        login(client, "alice")
        _enrol(client, SoftAuthenticator(), name="Old Name")
        pk = UserPasskey.query.filter_by(user_id=alice.id).one()

        # Bob cannot rename or delete Alice's passkey (404).
        bob_client = app.test_client()
        login(bob_client, "bob")
        assert bob_client.post(f"/account/passkeys/{pk.id}/rename", data={"name": "Hijacked"}).status_code == 404
        assert bob_client.post(
            f"/account/passkeys/{pk.id}/delete", data={"current_password": PASSWORD}
        ).status_code == 404

        # Alice can rename it.
        resp = client.post(
            f"/account/passkeys/{pk.id}/rename", data={"name": "Laptop Key"}, follow_redirects=True
        )
        assert resp.status_code == 200
        db.session.refresh(pk)
        assert pk.name == "Laptop Key"

        # Deleting requires the right password.
        client.post(f"/account/passkeys/{pk.id}/delete", data={"current_password": "wrong-password-999"})
        assert UserPasskey.query.filter_by(user_id=alice.id).count() == 1
        assert AuditLog.query.filter_by(action="passkey_delete_denied", actor_user_id=alice.id).count() == 1

        client.post(f"/account/passkeys/{pk.id}/delete", data={"current_password": PASSWORD})
        assert UserPasskey.query.filter_by(user_id=alice.id).count() == 0
        assert AuditLog.query.filter_by(action="passkey_deleted", actor_user_id=alice.id).count() == 1

    def test_account_deletion_and_cli_reset_passkeys(self, app, client, alice, bob):
        login(client, "alice")
        _enrol(client, SoftAuthenticator(), name="Alice Key")
        assert client.get("/items/").status_code == 200

        # Operator CLI removes passkeys and ends active sessions.
        res = app.test_cli_runner().invoke(args=["reset-passkeys", "alice"])
        assert res.exit_code == 0, res.output
        assert "Removed 1 passkey(s)" in res.output
        assert UserPasskey.query.filter_by(user_id=alice.id).count() == 0
        assert client.get("/items/").status_code == 302
        assert AuditLog.query.filter_by(action="passkeys_reset_by_operator", object_id=str(alice.id)).count() == 1

        # Account deletion also erases passkeys.
        bob_client = app.test_client()
        login(bob_client, "bob")
        _enrol(bob_client, SoftAuthenticator(), name="Bob Key")
        assert UserPasskey.query.filter_by(user_id=bob.id).count() == 1
        delete_account(bob, how="by the person")
        assert UserPasskey.query.filter_by(user_id=bob.id).count() == 0

    def test_webauthn_config_derivation_and_validation(self, monkeypatch):
        from doom.config import ConfigError, _webauthn_config

        monkeypatch.delenv("WEBAUTHN_RP_ID", raising=False)
        monkeypatch.delenv("WEBAUTHN_ORIGINS", raising=False)
        rp_id, rp_name, origins = _webauthn_config("https://doom.example:8443")
        assert rp_id == "doom.example"
        assert rp_name == "DOOM"
        assert origins == ("https://doom.example:8443",)

        monkeypatch.setenv("WEBAUTHN_ORIGINS", "https://tailnet.example")
        _, _, origins2 = _webauthn_config("https://doom.example")
        assert origins2 == ("https://doom.example", "https://tailnet.example")

        monkeypatch.setenv("WEBAUTHN_ORIGINS", "http://insecure.example")
        with pytest.raises(ConfigError):
            _webauthn_config("https://doom.example")
