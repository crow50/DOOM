"""Opt-in email verification and password reset via pluggable delivery (#371, D-77)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
import time
from datetime import timedelta
from unittest import mock

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from conftest import login
from doom import validation as v
from doom.extensions import db
from doom.models import AuditLog, PasswordResetToken, User, UserSession, utcnow
from doom.security import reset_delivery, totp
from doom.security.account_deletion import delete_account
from egress import mail_helper

OLD_PW = "a-long-enough-passphrase"
NEW_PW = "a-brand-new-long-passphrase-9"


@pytest.fixture
def spool_outbox(app, tmp_path):
    """Enable the atomic spool delivery backend pointing at a temporary directory."""
    outbox = tmp_path / "outbox"
    app.config["PASSWORD_RESET_DELIVERY"] = "spool"
    app.config["PASSWORD_RESET_OUTBOX_DIR"] = str(outbox)
    app.config["PASSWORD_RESET_WEBHOOK_URL"] = None
    app.config["PASSWORD_RESET_WEBHOOK_TOKEN"] = None
    try:
        yield outbox
    finally:
        app.config["PASSWORD_RESET_DELIVERY"] = None
        app.config["PASSWORD_RESET_OUTBOX_DIR"] = None


def _read_spool(outbox) -> list[dict]:
    if not outbox.exists():
        return []
    files = sorted(p for p in outbox.iterdir() if p.suffix == ".json")
    return [json.loads(p.read_text(encoding="utf-8")) for p in files]


def _set_verified_email(user: User, email: str = "alice@example.com") -> None:
    user.email = v.normalize_email(email)
    user.email_verified_at = utcnow()
    db.session.commit()


class TestDisabledByDefault:
    def test_routes_return_404_when_delivery_is_off(self, client, alice):
        assert client.get("/reset/request").status_code == 404
        assert client.post("/reset/request", data={"email": "alice@example.com"}).status_code == 404
        assert client.get("/reset/email").status_code == 404
        assert client.post("/reset/email", data={"token": "x", "new_password": NEW_PW, "confirm": NEW_PW}).status_code == 404

    def test_reset_page_keeps_no_email_wording_when_off(self, client):
        body = client.get("/reset").get_data(as_text=True)
        assert "DOOM sends no email" in body
        assert "/reset/request" not in body


class TestEmailUniquenessAndNormalization:
    def test_email_is_normalized_lowercase_and_unique_case_insensitively(self, client, alice, bob):
        login(client, "alice")
        resp = client.post(
            "/account/",
            data={
                "display_name": "Alice",
                "email": "  Alice@Example.COM  ",
                "timezone": "",
                "current_password": OLD_PW,
            },
            follow_redirects=True,
        )
        assert resp.status_code == 200
        db.session.refresh(alice)
        assert alice.email == "alice@example.com"

        bob_client = client.application.test_client()
        login(bob_client, "bob")
        dup = bob_client.post(
            "/account/",
            data={
                "display_name": "Bob",
                "email": "ALICE@example.com",
                "timezone": "",
                "current_password": OLD_PW,
            },
        )
        assert dup.status_code == 200
        assert b"already in use" in dup.data
        db.session.refresh(bob)
        assert bob.email is None

    def test_partial_unique_index_enforces_uniqueness_at_db_level_while_allowing_nulls(self, alice, bob):
        # Both alice and bob start with NULL email; NULLs never collide.
        assert alice.email is None and bob.email is None
        alice.email = "Shared@Example.com"
        db.session.commit()

        bob.email = "shared@example.com"
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


class TestEmailVerificationByCode:
    def test_saving_email_dispatches_code_and_user_verifies_it(self, client, alice, spool_outbox, caplog):
        caplog.set_level(logging.DEBUG)
        login(client, "alice")

        resp = client.post(
            "/account/",
            data={
                "display_name": "",
                "email": "Alice@Example.com",
                "timezone": "",
                "current_password": OLD_PW,
            },
            follow_redirects=True,
        )
        assert resp.status_code == 200
        db.session.refresh(alice)
        assert alice.email == "alice@example.com"
        assert not alice.has_verified_email

        files = sorted(spool_outbox.iterdir())
        assert len(files) == 1
        assert stat.S_IMODE(files[0].stat().st_mode) == 0o600
        msg = json.loads(files[0].read_text(encoding="utf-8"))
        assert msg["kind"] == "email_verification"
        assert msg["to"] == "alice@example.com"
        code = msg["code"]
        assert code in msg["text"]

        # Secret hygiene: code must never appear in logs or audit details.
        assert code not in caplog.text
        row = db.session.execute(
            text("SELECT email_verify_code_hash FROM users WHERE username = 'alice'")
        ).scalar_one()
        assert row and code not in row and row.startswith("$argon2")

        # Verify by entering the code on the account page (no unauthenticated callback).
        verify = client.post("/account/email/verify", data={"code": code}, follow_redirects=True)
        assert verify.status_code == 200
        assert b"Email address verified" in verify.data
        db.session.refresh(alice)
        assert alice.has_verified_email
        assert alice.email_verify_code_hash is None
        assert AuditLog.query.filter_by(action="email_verified", actor_user_id=alice.id).count() == 1

    def test_five_wrong_verification_tries_burn_the_code(self, client, alice, spool_outbox):
        login(client, "alice")
        client.post(
            "/account/",
            data={"display_name": "", "email": "alice@example.com", "timezone": "", "current_password": OLD_PW},
        )
        code = _read_spool(spool_outbox)[0]["code"]

        for _ in range(v.EMAIL_VERIFY_MAX_ATTEMPTS):
            client.post("/account/email/verify", data={"code": "0000-0000-0000-0000"})

        # Even the real code is now refused.
        resp = client.post("/account/email/verify", data={"code": code}, follow_redirects=True)
        assert b"not accepted" in resp.data
        db.session.refresh(alice)
        assert not alice.has_verified_email
        assert alice.email_verify_code_hash is None

    def test_expired_verification_code_is_refused_and_resend_respects_cooldown(self, client, alice, spool_outbox):
        login(client, "alice")
        client.post(
            "/account/",
            data={"display_name": "", "email": "alice@example.com", "timezone": "", "current_password": OLD_PW},
        )
        code = _read_spool(spool_outbox)[0]["code"]

        # Immediate resend is suppressed by cooldown.
        resend = client.post("/account/email/send-verification", follow_redirects=True)
        assert b"sent recently" in resend.data
        assert len(_read_spool(spool_outbox)) == 1

        # Expired code fails.
        alice.email_verify_expires_at = utcnow() - timedelta(seconds=1)
        alice.email_verify_sent_at = utcnow() - timedelta(seconds=v.EMAIL_VERIFY_COOLDOWN_SECONDS + 5)
        db.session.commit()
        resp = client.post("/account/email/verify", data={"code": code}, follow_redirects=True)
        assert b"not accepted" in resp.data

        # Resend after cooldown issues a fresh working code.
        client.post("/account/email/send-verification", follow_redirects=True)
        msgs = _read_spool(spool_outbox)
        assert len(msgs) == 2
        client.post("/account/email/verify", data={"code": msgs[-1]["code"]}, follow_redirects=True)
        db.session.refresh(alice)
        assert alice.has_verified_email

    def test_changing_verified_email_clears_verification_and_pending_reset_tokens(self, client, alice, spool_outbox):
        _set_verified_email(alice, "alice@example.com")
        client.post("/reset/request", data={"email": "alice@example.com"})
        assert PasswordResetToken.query.filter_by(user_id=alice.id).count() == 1

        login(client, "alice")
        client.post(
            "/account/",
            data={
                "display_name": "",
                "email": "alice-new@example.com",
                "timezone": "",
                "current_password": OLD_PW,
            },
        )
        db.session.refresh(alice)
        assert alice.email == "alice-new@example.com"
        assert not alice.has_verified_email
        assert PasswordResetToken.query.filter_by(user_id=alice.id, used_at=None).count() == 0


class TestEmailPasswordResetFlow:
    def test_full_reset_flow_uses_fragment_link_invalidates_sessions_and_preserves_totp(
        self, app, client, alice, spool_outbox, caplog
    ):
        caplog.set_level(logging.DEBUG)
        _set_verified_email(alice, "alice@example.com")
        secret = totp.new_secret()
        alice.totp_secret = secret
        alice.totp_confirmed_at = utcnow()
        db.session.commit()

        # Establish an active session that must die when the reset completes.
        # Use the previous drift step so the post-reset sign-in below can use the
        # current step without hitting TOTP replay protection (T-74).
        active = app.test_client()
        active.post("/login", data={"username": "alice", "password": OLD_PW})
        active.post("/login/verify", data={"code": totp.code_at(secret, at=time.time() - totp.STEP_SECONDS)})
        assert active.get("/items/").status_code == 200
        assert UserSession.query.filter_by(user_id=alice.id, revoked_at=None).count() == 1

        # /reset advertises the email flow when enabled.
        assert "/reset/request" in client.get("/reset").get_data(as_text=True)

        req = client.post("/reset/request", data={"email": "ALICE@example.com"}, follow_redirects=True)
        assert req.status_code == 200
        assert b"verified email address exists" in req.data

        msgs = _read_spool(spool_outbox)
        assert len(msgs) == 1
        msg = msgs[0]
        assert msg["kind"] == "password_reset"
        token = msg["token"]
        assert msg["reset_url"] == f"{app.config['PUBLIC_BASE_URL']}/reset/email#{token}"
        assert "?" not in msg["reset_url"]  # token stays in fragment, never query string (ASVS 14.2.1)

        # Only SHA-256 hash stored; token never logged or in audit detail.
        stored_hash = db.session.execute(
            text("SELECT token_hash FROM password_reset_tokens")
        ).scalar_one()
        assert stored_hash == hashlib.sha256(token.encode("ascii")).hexdigest()
        assert token not in caplog.text
        for entry in AuditLog.query.all():
            assert token not in (entry.detail or "")

        # Complete reset with the token.
        done = client.post(
            "/reset/email",
            data={"token": token, "new_password": NEW_PW, "confirm": NEW_PW},
            follow_redirects=False,
        )
        assert done.status_code == 302
        assert "/login" in done.headers["Location"]

        # Prior session is dead (both session_version and UserSession revoked).
        assert active.get("/items/").status_code == 302
        assert UserSession.query.filter_by(user_id=alice.id, revoked_at=None).count() == 0

        # Old password fails; new password STILL requires TOTP (CONTROL-6.4.3).
        fresh = app.test_client()
        fresh.post("/login", data={"username": "alice", "password": OLD_PW})
        assert fresh.get("/items/").status_code == 302
        step1 = fresh.post("/login", data={"username": "alice", "password": NEW_PW})
        assert "/login/verify" in step1.headers["Location"]
        assert fresh.get("/items/").status_code == 302
        fresh.post("/login/verify", data={"code": totp.code_at(secret)})
        assert fresh.get("/items/").status_code == 200

        # Token is single-use: replaying it is refused.
        replay = app.test_client().post(
            "/reset/email",
            data={"token": token, "new_password": "yet-another-long-passphrase-2", "confirm": "yet-another-long-passphrase-2"},
        )
        assert replay.status_code == 200
        assert b"not accepted" in replay.data
        assert AuditLog.query.filter_by(action="password_reset_by_email", actor_user_id=alice.id).count() == 1

    def test_unverified_unknown_and_inactive_emails_produce_same_response_and_no_mail(
        self, client, alice, bob, spool_outbox
    ):
        # alice has an UNVERIFIED email; bob has a verified but INACTIVE account.
        alice.email = "alice@example.com"
        alice.email_verified_at = None
        bob.email = "bob@example.com"
        bob.email_verified_at = utcnow()
        bob.is_active_flag = False
        db.session.commit()

        responses = [
            client.post("/reset/request", data={"email": addr}, follow_redirects=True).get_data(as_text=True)
            for addr in ("alice@example.com", "bob@example.com", "nobody@example.com")
        ]
        for body in responses:
            assert "verified email address exists" in body
        assert _read_spool(spool_outbox) == []

    def test_cooldown_and_reissue_invalidation(self, client, alice, spool_outbox):
        _set_verified_email(alice, "alice@example.com")

        client.post("/reset/request", data={"email": "alice@example.com"})
        assert len(_read_spool(spool_outbox)) == 1
        first_token = _read_spool(spool_outbox)[0]["token"]

        # Immediate second request hits cooldown: no second email.
        client.post("/reset/request", data={"email": "alice@example.com"})
        assert len(_read_spool(spool_outbox)) == 1

        # After cooldown elapses, a new request replaces the first token.
        row = PasswordResetToken.query.filter_by(user_id=alice.id).one()
        row.created_at = utcnow() - timedelta(seconds=v.PASSWORD_RESET_COOLDOWN_SECONDS + 5)
        db.session.commit()

        client.post("/reset/request", data={"email": "alice@example.com"})
        msgs = _read_spool(spool_outbox)
        assert len(msgs) == 2
        second_token = msgs[1]["token"]

        # First token no longer works; second token works.
        bad = client.post(
            "/reset/email",
            data={"token": first_token, "new_password": NEW_PW, "confirm": NEW_PW},
        )
        assert b"not accepted" in bad.data
        ok = client.post(
            "/reset/email",
            data={"token": second_token, "new_password": NEW_PW, "confirm": NEW_PW},
        )
        assert ok.status_code == 302

    def test_expired_token_policy_rejection_and_reuse_rejection(self, client, alice, spool_outbox):
        _set_verified_email(alice, "alice@example.com")
        client.post("/reset/request", data={"email": "alice@example.com"})
        token = _read_spool(spool_outbox)[0]["token"]

        # Policy failure (contains username) does NOT burn the token.
        weak = client.post(
            "/reset/email",
            data={"token": token, "new_password": "alice-password-1234", "confirm": "alice-password-1234"},
        )
        assert weak.status_code == 200
        assert b"username" in weak.data.lower()

        # Reusing current password does NOT burn the token.
        same = client.post(
            "/reset/email",
            data={"token": token, "new_password": OLD_PW, "confirm": OLD_PW},
        )
        assert same.status_code == 200
        assert b"already your password" in same.data

        # Expiring the token makes it fail.
        row = PasswordResetToken.query.filter_by(user_id=alice.id).one()
        row.expires_at = utcnow() - timedelta(seconds=1)
        db.session.commit()
        expired = client.post(
            "/reset/email",
            data={"token": token, "new_password": NEW_PW, "confirm": NEW_PW},
        )
        assert expired.status_code == 200
        assert b"not accepted" in expired.data

    def test_password_change_and_account_deletion_clear_reset_tokens(self, client, alice, spool_outbox):
        _set_verified_email(alice, "alice@example.com")
        client.post("/reset/request", data={"email": "alice@example.com"})
        assert PasswordResetToken.query.filter_by(user_id=alice.id).count() == 1

        login(client, "alice")
        client.post(
            "/account/password",
            data={"current_password": OLD_PW, "new_password": NEW_PW, "confirm": NEW_PW},
        )
        assert PasswordResetToken.query.filter_by(user_id=alice.id).count() == 0

        # Account deletion erases tokens and verification fields.
        token_row = PasswordResetToken(
            user_id=alice.id,
            token_hash="a" * 64,
            expires_at=utcnow() + timedelta(minutes=30),
        )
        db.session.add(token_row)
        db.session.commit()
        delete_account(alice, how="by the person")
        db.session.refresh(alice)
        assert alice.email is None
        assert alice.email_verified_at is None
        assert PasswordResetToken.query.filter_by(user_id=alice.id).count() == 0


class TestWebhookAndEgressMailHelper:
    def test_webhook_delivery_sends_bearer_token_and_fails_gracefully(self, app, client, alice):
        _set_verified_email(alice, "alice@example.com")
        app.config["PASSWORD_RESET_DELIVERY"] = "webhook"
        app.config["PASSWORD_RESET_WEBHOOK_URL"] = "http://mail:8082/send"
        app.config["PASSWORD_RESET_WEBHOOK_TOKEN"] = "shared-secret-token"
        try:
            ok_resp = mock.Mock(status_code=200)
            with mock.patch("doom.security.reset_delivery.requests.Session.post", return_value=ok_resp) as post:
                resp = client.post("/reset/request", data={"email": "alice@example.com"}, follow_redirects=True)
                assert resp.status_code == 200
                assert post.call_count == 1
                _, kwargs = post.call_args
                assert kwargs["headers"]["Authorization"] == "Bearer shared-secret-token"
                assert kwargs["json"]["to"] == "alice@example.com"
                assert kwargs["json"]["kind"] == "password_reset"
                assert "/reset/email#" in kwargs["json"]["reset_url"]

            # On webhook failure, rollback token and still return generic anti-enumeration response.
            PasswordResetToken.query.delete()
            db.session.commit()
            bad_resp = mock.Mock(status_code=502)
            with mock.patch("doom.security.reset_delivery.requests.Session.post", return_value=bad_resp):
                resp = client.post("/reset/request", data={"email": "alice@example.com"}, follow_redirects=True)
                assert resp.status_code == 200
                assert b"verified email address exists" in resp.data
                assert PasswordResetToken.query.filter_by(user_id=alice.id).count() == 0
        finally:
            app.config["PASSWORD_RESET_DELIVERY"] = None
            app.config["PASSWORD_RESET_WEBHOOK_URL"] = None
            app.config["PASSWORD_RESET_WEBHOOK_TOKEN"] = None

    def test_header_injection_rejected_in_delivery_and_helper(self, app, spool_outbox):
        with app.app_context():
            with pytest.raises(reset_delivery.DeliveryError):
                reset_delivery.send_message(
                    to="alice@example.com\r\nBcc: evil@example.com",
                    subject="Reset",
                    text="body",
                    kind="password_reset",
                )
            with pytest.raises(reset_delivery.DeliveryError):
                reset_delivery.send_message(
                    to="alice@example.com",
                    subject="Reset\nBcc: evil@example.com",
                    text="body",
                    kind="password_reset",
                )

        with pytest.raises(ValueError):
            mail_helper.validate_payload({"to": "a@b.com\nBcc: x@y.com", "subject": "ok", "text": "hi"})
        with pytest.raises(ValueError):
            mail_helper.validate_payload({"to": "a@b.com", "subject": "bad\r\nsub", "text": "hi"})

    def test_egress_mail_helper_sends_starttls_smtp_without_logging_body(self, caplog):
        caplog.set_level(logging.DEBUG)
        fake_smtp = mock.MagicMock()
        fake_smtp.__enter__.return_value = fake_smtp
        cfg = {
            "host": "smtp.example.invalid",
            "port": 587,
            "tls": "starttls",
            "sender": "doom@example.invalid",
            "user": "relay-user",
            "password": "relay-password",
        }
        with mock.patch("egress.mail_helper.smtplib.SMTP", return_value=fake_smtp) as smtp_cls:
            mail_helper.send_via_smtp("alice@example.com", "Reset your DOOM password", "SECRET-TOKEN-123", cfg)

        smtp_cls.assert_called_once_with("smtp.example.invalid", 587, timeout=mail_helper.SMTP_TIMEOUT)
        fake_smtp.starttls.assert_called_once()
        fake_smtp.login.assert_called_once_with("relay-user", "relay-password")
        fake_smtp.send_message.assert_called_once()
        sent_msg = fake_smtp.send_message.call_args[0][0]
        assert sent_msg["To"] == "alice@example.com"
        assert sent_msg["From"] == "doom@example.invalid"
        assert "SECRET-TOKEN-123" not in caplog.text

    def test_config_fails_closed_on_invalid_delivery_mode(self, monkeypatch):
        from doom.config import ConfigError, _reset_delivery_config

        monkeypatch.setenv("PASSWORD_RESET_DELIVERY", "magic")
        with pytest.raises(ConfigError):
            _reset_delivery_config()

        monkeypatch.setenv("PASSWORD_RESET_DELIVERY", "webhook")
        monkeypatch.setenv("PASSWORD_RESET_WEBHOOK_URL", "ftp://not-http.invalid")
        with pytest.raises(ConfigError):
            _reset_delivery_config()
