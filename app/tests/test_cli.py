"""Operator commands: how they find a user, and which role name they read (#115, #103)."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from doom.config import app_db_role
from doom.extensions import db
from doom.models import User, UserSession, utcnow

MISSING_USER_COMMANDS = [
    pytest.param(["unlock-user", "ghost"], None, id="unlock-user"),
    pytest.param(["set-password", "ghost"], "a-long-enough-passphrase\na-long-enough-passphrase\n",
                 id="set-password"),
    pytest.param(["revoke-sessions", "ghost"], None, id="revoke-sessions"),
    pytest.param(["reset-totp", "ghost"], None, id="reset-totp"),
]


class TestMissingUser:
    @pytest.mark.parametrize(("args", "stdin"), MISSING_USER_COMMANDS)
    def test_every_command_reports_it_the_same_way(self, app, args, stdin):
        """``Error: No such user: ghost`` on stderr and status 1, whichever command."""
        result = app.test_cli_runner().invoke(args=args, input=stdin)

        assert result.exit_code == 1
        assert "Error: No such user: ghost" in result.stderr
        assert "No such user" not in result.stdout

    def test_the_name_is_normalised_before_the_lookup(self, app, alice):
        alice.failed_login_count = 5
        db.session.commit()

        result = app.test_cli_runner().invoke(args=["unlock-user", "  ALICE "])

        assert result.exit_code == 0, result.output
        assert "Unlocked alice." in result.stdout
        db.session.refresh(alice)
        assert alice.failed_login_count == 0


class TestRevokeSessions:
    def test_a_named_user_loses_their_live_sessions(self, app, alice):
        db.session.add(UserSession(user_id=alice.id, ip="127.0.0.1"))
        db.session.commit()
        before = alice.session_version

        result = app.test_cli_runner().invoke(args=["revoke-sessions", "alice"])

        assert result.exit_code == 0, result.output
        assert "Ended 1 session(s) across 1 account(s)." in result.stdout
        db.session.refresh(alice)
        assert alice.session_version == before + 1
        live = db.session.scalars(
            select(UserSession).where(
                UserSession.user_id == alice.id, UserSession.revoked_at.is_(None)
            )
        ).all()
        assert live == []


class TestSetPassword:
    def test_a_known_user_gets_the_new_password(self, app, alice):
        old_hash = alice.password_hash

        result = app.test_cli_runner().invoke(
            args=["set-password", "alice"],
            input="a-different-long-passphrase\na-different-long-passphrase\n",
        )

        assert result.exit_code == 0, result.output
        db.session.refresh(alice)
        assert alice.password_hash != old_hash


class TestAppRole:
    def test_default_and_strip(self, monkeypatch):
        monkeypatch.delenv("APP_DB_USER", raising=False)
        assert app_db_role() == "doom_app"

        monkeypatch.setenv("APP_DB_USER", "  doom_web \n")
        assert app_db_role() == "doom_web"

    def test_the_cli_reads_the_same_definition_as_the_dsn(self):
        """``APP_DB_USER``'s default is written once, in config."""
        from doom import cli, config

        assert cli.app_db_role is config.app_db_role
