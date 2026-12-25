"""The second factor's seed is sealed at rest (#65).

What these prove: the raw column holds no plain seed, a sealed seed is bound to
its row, a lost key fails closed (recovery codes still work, the factor is not
switched off), an account enrolled before the upgrade keeps working and is
sealed by the deploy step, and a rotation moves seeds to the new key.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid

import pytest
from sqlalchemy import text

from conftest import login
from doom.extensions import db
from doom.models import AuditLog, User, utcnow
from doom.security import mfa, secretbox, totp

KEY_A = "a" * 64
KEY_B = "b" * 64
PASSWORD = "a-long-enough-passphrase"


def _raw(user_id) -> tuple[str | None, str | None]:
    row = db.session.execute(
        text("SELECT totp_secret, totp_secret_enc FROM users WHERE id = :i"), {"i": user_id}
    ).one()
    return row[0], row[1]


def _enrol(user, secret: str | None = None) -> str:
    secret = secret or totp.new_secret()
    user.totp_secret = secret
    user.totp_confirmed_at = utcnow()
    db.session.commit()
    return secret


class TestSecretBox:
    def _key(self, hexkey=KEY_A):
        return secretbox.parse_key(hexkey)

    def test_round_trip(self):
        uid = uuid.uuid4()
        token = secretbox.seal("JBSWY3DPEHPK3PXP", uid, key=self._key())
        assert "JBSWY3DPEHPK3PXP" not in token
        assert secretbox.open_(token, uid, keys=[self._key()]) == "JBSWY3DPEHPK3PXP"

    def test_two_seals_of_one_value_differ(self):
        uid = uuid.uuid4()
        a = secretbox.seal("same", uid, key=self._key())
        b = secretbox.seal("same", uid, key=self._key())
        assert a != b

    def test_it_is_bound_to_its_row(self):
        token = secretbox.seal("seed", uuid.uuid4(), key=self._key())
        with pytest.raises(secretbox.SecretBoxError):
            secretbox.open_(token, uuid.uuid4(), keys=[self._key()])

    def test_a_changed_byte_is_refused(self):
        uid = uuid.uuid4()
        token = secretbox.seal("seed", uid, key=self._key())
        head, last = token[:-2], token[-2]
        flipped = head + ("A" if last != "A" else "B") + token[-1]
        with pytest.raises(secretbox.SecretBoxError):
            secretbox.open_(flipped, uid, keys=[self._key()])

    def test_another_key_is_named_as_such(self):
        uid = uuid.uuid4()
        token = secretbox.seal("seed", uid, key=self._key())
        with pytest.raises(secretbox.UnknownKey):
            secretbox.open_(token, uid, keys=[self._key(KEY_B)])

    @pytest.mark.parametrize("bad", ["", "abc", "zz" * 32, "00" * 31, "00" * 33])
    def test_a_key_must_be_64_hex_characters(self, bad):
        with pytest.raises(secretbox.SecretBoxError):
            secretbox.parse_key(bad)

    @pytest.mark.parametrize("junk", ["", "x", "v9.abcd1234.AAAA", "v1.abcd1234"])
    def test_junk_is_an_error_not_a_crash(self, junk):
        with pytest.raises(secretbox.SecretBoxError):
            secretbox.open_(junk, uuid.uuid4(), keys=[self._key()])


class TestStoredSealed:
    def test_the_column_holds_no_plain_seed(self, alice):
        secret = _enrol(alice)
        legacy, sealed = _raw(alice.id)
        assert legacy is None
        assert sealed and secret not in sealed
        # Not in the dump either: every column of the row, as text.
        dump = db.session.execute(
            text("SELECT u::text FROM users u WHERE id = :i"), {"i": alice.id}
        ).scalar_one()
        assert secret not in dump

    def test_the_property_still_reads_it_back(self, alice):
        secret = _enrol(alice)
        db.session.expire_all()
        assert db.session.get(User, alice.id).totp_secret == secret

    def test_clearing_it_clears_both_columns(self, alice):
        _enrol(alice)
        alice.totp_secret = None
        db.session.commit()
        assert _raw(alice.id) == (None, None)

    def test_a_new_user_can_be_given_a_seed_before_it_is_saved(self, app):
        user = User(username="carol", password_hash="x")
        user.totp_secret = "JBSWY3DPEHPK3PXP"
        db.session.add(user)
        db.session.commit()
        assert db.session.get(User, user.id).totp_secret == "JBSWY3DPEHPK3PXP"

    def test_a_sealed_seed_copied_to_another_account_does_not_open(self, alice, bob):
        _enrol(alice)
        _enrol(bob)
        _, alice_sealed = _raw(alice.id)
        db.session.execute(
            text("UPDATE users SET totp_secret_enc = :s WHERE id = :i"),
            {"s": alice_sealed, "i": bob.id},
        )
        db.session.commit()
        db.session.expire_all()
        refreshed = db.session.get(User, bob.id)
        assert refreshed.totp_secret is None
        assert refreshed.has_totp  # still required, just unreadable


class TestAccountsEnrolledBeforeTheUpgrade:
    def _legacy(self, user, secret):
        db.session.execute(
            text("UPDATE users SET totp_secret = :s, totp_secret_enc = NULL, "
                 "totp_confirmed_at = now() WHERE id = :i"),
            {"s": secret, "i": user.id},
        )
        db.session.commit()
        db.session.expire_all()

    def test_a_plain_seed_still_works_until_it_is_sealed(self, client, alice, alice_item):
        secret = totp.new_secret()
        self._legacy(alice, secret)
        client.post("/login", data={"username": "alice", "password": PASSWORD})
        response = client.post("/login/verify", data={"code": totp.code_at(secret)},
                               follow_redirects=True)
        assert b"Cordless drill" in client.get("/items/").data
        assert response.status_code == 200

    def test_the_deploy_step_seals_it_and_the_factor_keeps_working(self, app, client, alice, alice_item):
        secret = totp.new_secret()
        self._legacy(alice, secret)
        result = app.test_cli_runner().invoke(args=["totp-reencrypt"])
        assert result.exit_code == 0, result.output
        assert "1 sealed" in result.output
        legacy, sealed = _raw(alice.id)
        assert legacy is None and sealed
        db.session.expire_all()
        client.post("/login", data={"username": "alice", "password": PASSWORD})
        client.post("/login/verify", data={"code": totp.code_at(secret)})
        assert b"Cordless drill" in client.get("/items/").data

    def test_running_it_twice_changes_nothing(self, app, alice):
        _enrol(alice)
        _, before = _raw(alice.id)
        result = app.test_cli_runner().invoke(args=["totp-reencrypt"])
        assert "0 sealed, 0 moved" in result.output
        assert _raw(alice.id)[1] == before


class TestALostKeyFailsClosed:
    @pytest.fixture
    def wrong_key(self, app, monkeypatch):
        monkeypatch.setitem(app.config, "TOTP_KEY", KEY_B)

    def test_the_second_factor_is_still_required(self, client, alice, app, monkeypatch):
        _enrol(alice)
        monkeypatch.setitem(app.config, "TOTP_KEY", KEY_B)
        db.session.expire_all()
        response = client.post("/login", data={"username": "alice", "password": PASSWORD})
        assert "/login/verify" in response.headers["Location"]
        assert client.get("/locations/").status_code == 302

    def test_no_code_is_accepted_and_the_seed_is_not_logged(self, client, alice, app, monkeypatch, caplog):
        secret = _enrol(alice)
        monkeypatch.setitem(app.config, "TOTP_KEY", KEY_B)
        db.session.expire_all()
        client.post("/login", data={"username": "alice", "password": PASSWORD})
        client.post("/login/verify", data={"code": totp.code_at(secret)})
        assert client.get("/locations/").status_code == 302
        assert secret not in caplog.text

    def test_a_recovery_code_still_signs_in(self, client, alice, alice_item, app, monkeypatch):
        _enrol(alice)
        codes = mfa.issue(alice)
        db.session.commit()
        monkeypatch.setitem(app.config, "TOTP_KEY", KEY_B)
        db.session.expire_all()
        client.post("/login", data={"username": "alice", "password": PASSWORD})
        client.post("/login/verify", data={"recovery_code": codes[0]})
        assert b"Cordless drill" in client.get("/items/").data

    def test_the_operator_can_clear_it(self, app, alice):
        _enrol(alice)
        mfa.issue(alice)
        db.session.commit()
        result = app.test_cli_runner().invoke(args=["reset-totp", "alice"])
        assert result.exit_code == 0, result.output
        db.session.expire_all()
        user = db.session.get(User, alice.id)
        assert not user.has_totp and _raw(alice.id) == (None, None)
        assert mfa.remaining(user) == 0
        assert AuditLog.query.filter_by(action="totp_reset_by_operator").count() == 1


class TestRotation:
    def test_seeds_move_to_the_new_key_and_the_old_one_can_be_dropped(self, app, alice, monkeypatch):
        secret = _enrol(alice)
        old_token = _raw(alice.id)[1]
        monkeypatch.setitem(app.config, "TOTP_KEY", KEY_B)
        monkeypatch.setitem(app.config, "TOTP_KEY_PREVIOUS", KEY_A)
        db.session.expire_all()
        assert db.session.get(User, alice.id).totp_secret == secret   # still readable

        result = app.test_cli_runner().invoke(args=["totp-reencrypt"])
        assert result.exit_code == 0, result.output
        assert "1 moved" in result.output
        assert _raw(alice.id)[1] != old_token

        monkeypatch.setitem(app.config, "TOTP_KEY_PREVIOUS", None)
        db.session.expire_all()
        assert db.session.get(User, alice.id).totp_secret == secret

    def test_an_unreadable_seed_is_reported_and_kept(self, app, alice, monkeypatch):
        _enrol(alice)
        before = _raw(alice.id)[1]
        monkeypatch.setitem(app.config, "TOTP_KEY", KEY_B)
        db.session.expire_all()
        result = app.test_cli_runner().invoke(args=["totp-reencrypt"])
        assert result.exit_code == 1
        assert "1 unreadable" in result.output
        assert _raw(alice.id)[1] == before


class TestStartup:
    def _run(self, **env):
        base = {k: v for k, v in os.environ.items() if k not in ("TOTP_KEY", "TOTP_KEY_FILE")}
        base.update(env)
        return subprocess.run(
            [sys.executable, "-c", "import doom.config"],
            env=base, capture_output=True, text=True, cwd=os.path.dirname(os.path.dirname(__file__)),
        )

    def test_it_refuses_to_start_without_the_key(self):
        done = self._run()
        assert done.returncode != 0
        assert "TOTP_KEY" in done.stderr

    def test_a_placeholder_key_is_refused(self):
        assert self._run(TOTP_KEY="CHANGE_ME").returncode != 0

    def test_a_good_key_starts(self):
        assert self._run(TOTP_KEY=KEY_A).returncode == 0
