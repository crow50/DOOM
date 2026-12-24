"""Re-authentication, once (#104).

Six routes ask for the current password again before changing how an account
authenticates. They share one helper, so they share one rule: a refused password
leaves exactly one committed denial row naming the account, and changes nothing.
"""

from __future__ import annotations

import pytest
from conftest import login
from doom.extensions import db
from doom.models import AuditLog, RecoveryCode, User
from doom.security import mfa, totp
from doom.security.reauth import reauthenticate

from test_mfa import PASSWORD, enrol, password_step


def audit_rows(action: str) -> list[AuditLog]:
    return list(db.session.scalars(db.select(AuditLog).where(AuditLog.action == action)))


def sign_in_through_the_factor(client, user) -> None:
    """A session that has passed both steps, as the factor-gated routes need."""
    password_step(client)
    client.post("/login/verify", data={"code": totp.code_at(user.totp_secret)})

WRONG = "definitely-not-the-password"

#: (path, form data, audit action, detail, needs an enrolled factor)
SIX_ROUTES = [
    pytest.param(
        "/account/", {"email": "new@example.com", "current_password": WRONG, "timezone": ""},
        "email_change_denied", "password not confirmed", False, id="email-change",
    ),
    pytest.param(
        "/account/password",
        {"current_password": WRONG, "new_password": "another-long-passphrase",
         "confirm": "another-long-passphrase"},
        "password_change_failed", None, False, id="change-password",
    ),
    pytest.param(
        "/account/sessions/revoke", {"password": WRONG, "session_id": "others"},
        "session_revoke_failed", None, False, id="revoke-session",
    ),
    pytest.param(
        "/account/two-factor/begin", {"current_password": WRONG},
        "totp_enrol_denied", "password not confirmed", False, id="two-factor-begin",
    ),
    pytest.param(
        "/account/two-factor/recovery-codes", {"current_password": WRONG},
        "recovery_codes_regenerate_denied", "password not confirmed", True,
        id="regenerate-recovery-codes",
    ),
    pytest.param(
        "/account/two-factor/disable", {"current_password": WRONG, "code": "000000"},
        "totp_disable_denied", "password or code not accepted", True,
        id="two-factor-disable",
    ),
]


class TestARefusedPassword:
    @pytest.mark.parametrize(
        ("path", "data", "action", "detail", "needs_factor"), SIX_ROUTES
    )
    def test_leaves_one_denial_row_and_changes_nothing(
        self, client, alice, path, data, action, detail, needs_factor
    ):
        if needs_factor:
            enrol(alice)
            mfa.issue(alice)
            db.session.commit()
        if needs_factor:
            sign_in_through_the_factor(client, alice)
        else:
            login(client, "alice")
        before_hash = alice.password_hash
        before_codes = sorted(
            row.code_hash for row in db.session.scalars(
                db.select(RecoveryCode).where(RecoveryCode.user_id == alice.id)
            )
        )

        client.post(path, data=data)

        rows = audit_rows(action)
        assert len(rows) == 1, f"{action}: {len(rows)} rows"
        assert rows[0].actor_user_id == alice.id
        assert rows[0].object_type == "user"
        assert rows[0].object_id == str(alice.id)
        assert rows[0].detail == detail
        db.session.expire_all()
        refreshed = db.session.get(User, alice.id)
        assert refreshed.password_hash == before_hash
        assert refreshed.email is None
        assert sorted(
            row.code_hash for row in db.session.scalars(
                db.select(RecoveryCode).where(RecoveryCode.user_id == alice.id)
            )
        ) == before_codes
        assert refreshed.has_totp == needs_factor

    def test_regenerating_with_the_right_password_still_works_and_writes_no_denial(
        self, client, alice
    ):
        enrol(alice)
        old = mfa.issue(alice)
        db.session.commit()
        sign_in_through_the_factor(client, alice)

        response = client.post(
            "/account/two-factor/recovery-codes", data={"current_password": PASSWORD}
        )

        assert response.status_code == 200
        assert audit_rows("recovery_codes_regenerate_denied") == []
        assert len(audit_rows("recovery_codes_regenerated")) == 1
        db.session.expire_all()
        assert not mfa.consume(alice, old[0])


class TestTheSecondProof:
    def test_the_right_password_with_a_wrong_code_is_still_a_denial(self, client, alice):
        """``also=`` : both halves must hold, and either failing writes the one row."""
        enrol(alice)
        sign_in_through_the_factor(client, alice)

        client.post(
            "/account/two-factor/disable",
            data={"current_password": PASSWORD, "code": "000000"},
        )

        assert len(audit_rows("totp_disable_denied")) == 1
        db.session.expire_all()
        assert db.session.get(User, alice.id).has_totp


def test_both_blueprints_use_the_one_helper():
    from doom.blueprints import account, auth

    assert account.reauthenticate is reauthenticate
    assert auth.reauthenticate is reauthenticate
