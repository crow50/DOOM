"""Sessions end in one place (#107).

``UserSession.end`` is the only code that sets ``revoked_at``, ``live_for`` the only
definition of a live session, and ``end_sessions`` the shared bulk path. The audit
rows each caller writes are pinned here so folding the six sites together cannot
change what the activity feed says.
"""

from __future__ import annotations

import pathlib
import re

import pytest
from conftest import login
from doom import validation as v
from doom.audit_labels import AuditAction
from doom.extensions import db
from doom.models import AuditLog, UserSession, utcnow
from doom.security.revocation import end_sessions
from test_mfa import PASSWORD

REVOKE = "/account/sessions/revoke"


def audit_rows(action: str) -> list[AuditLog]:
    db.session.expire_all()
    return list(db.session.scalars(
        db.select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.seq)
    ))


def sessions_of(user) -> list[UserSession]:
    db.session.expire_all()
    return list(db.session.scalars(
        db.select(UserSession).where(UserSession.user_id == user.id)
        .order_by(UserSession.created_at)
    ))


def live_ids(user) -> set:
    return {row.id for row in sessions_of(user) if row.revoked_at is None}


def extra_sessions(user, count: int) -> list[UserSession]:
    rows = [UserSession(user_id=user.id, ip="127.0.0.1") for _ in range(count)]
    db.session.add_all(rows)
    db.session.commit()
    return rows


class TestTheModel:
    def test_live_for_is_this_users_unended_sessions_only(self, alice, bob):
        mine, gone = extra_sessions(alice, 2)
        extra_sessions(bob, 1)
        gone.end()
        db.session.commit()

        live = db.session.scalars(UserSession.live_for(alice)).all()

        assert [row.id for row in live] == [mine.id]

    def test_end_sets_the_time_once_and_keeps_the_first(self, alice):
        (row,) = extra_sessions(alice, 1)

        assert row.end() is True
        first = row.revoked_at
        assert first is not None and row.end() is False
        assert row.revoked_at == first

    def test_nothing_else_assigns_revoked_at(self):
        import doom

        root = pathlib.Path(doom.__file__).parent
        setters = sorted(
            f"{path.relative_to(root)}:{n}"
            for path in root.rglob("*.py")
            for n, line in enumerate(path.read_text().splitlines(), 1)
            if re.search(r"\.revoked_at\s*=(?!=)", line)
        )
        assert [s.split(":")[0] for s in setters] == ["models.py"]


class TestEndSessions:
    def test_keep_spares_one_and_the_audit_row_counts_the_rest(self, app, alice):
        spared, a, b = extra_sessions(alice, 3)
        with app.test_request_context():
            ended = end_sessions(alice, action=AuditAction.SESSION_REVOKED, keep=spared.id)
        db.session.commit()

        assert ended == 2
        assert live_ids(alice) == {spared.id}
        (row,) = audit_rows("session_revoked")
        assert (row.object_type, row.object_id, row.detail) == (
            "user", str(alice.id), "2 session(s)",
        )

    def test_only_narrows_to_one(self, app, alice):
        first, second = extra_sessions(alice, 2)
        with app.test_request_context():
            assert end_sessions(alice, action=AuditAction.SESSION_REVOKED, only=second.id) == 1
        db.session.commit()

        assert live_ids(alice) == {first.id}

    def test_another_users_session_cannot_be_ended_by_id(self, app, alice, bob):
        (theirs,) = extra_sessions(bob, 1)
        with app.test_request_context():
            assert end_sessions(alice, action=AuditAction.SESSION_REVOKED, only=theirs.id) == 0
        db.session.commit()

        assert sessions_of(bob)[0].revoked_at is None

    def test_an_empty_run_audits_unless_told_not_to(self, app, alice):
        with app.test_request_context():
            end_sessions(alice, action=AuditAction.SESSION_REVOKED)
            end_sessions(alice, action=AuditAction.OTHER_SESSIONS_ENDED, audit_empty=False)
        db.session.commit()

        assert [r.detail for r in audit_rows("session_revoked")] == ["0 session(s)"]
        assert audit_rows("other_sessions_ended") == []

    def test_it_does_not_commit(self, app, alice):
        extra_sessions(alice, 1)
        with app.test_request_context():
            end_sessions(alice, action=AuditAction.SESSION_REVOKED)
        db.session.rollback()

        assert sessions_of(alice)[0].revoked_at is None
        assert audit_rows("session_revoked") == []


class TestEveryCallerKeepsItsAuditRow:
    def test_the_account_page_ending_every_other_device(self, client, alice):
        login(client, "alice")
        (mine,) = live_ids(alice)
        extra_sessions(alice, 2)

        client.post(REVOKE, data={"password": PASSWORD, "session_id": "others"})

        (row,) = audit_rows("session_revoked")
        assert (row.object_id, row.detail) == (str(alice.id), "2 session(s)")
        assert live_ids(alice) == {mine}

    def test_the_account_page_ending_one_device(self, client, alice):
        login(client, "alice")
        (other,) = extra_sessions(alice, 1)

        client.post(REVOKE, data={"password": PASSWORD, "session_id": str(other.id)})

        (row,) = audit_rows("session_revoked")
        assert row.detail == "1 session(s)"

    def test_the_operator_command(self, app, alice):
        extra_sessions(alice, 2)
        before = alice.session_version

        result = app.test_cli_runner().invoke(args=["revoke-sessions", "alice"])

        assert result.exit_code == 0, result.output
        (row,) = audit_rows("sessions_revoked_by_operator")
        assert (row.object_id, row.detail) == (str(alice.id), "2 session(s)")
        db.session.refresh(alice)
        assert alice.session_version == before + 1       # the bump stays in the command
        assert all(s.revoked_at is not None for s in sessions_of(alice))

    def test_the_concurrent_session_cap_writes_a_row_per_session_ended(self, client, alice):
        extra_sessions(alice, v.MAX_CONCURRENT_SESSIONS)

        login(client, "alice")

        rows = audit_rows("session_revoked")
        assert [r.detail for r in rows] == ["concurrent session limit"]
        assert rows[0].object_id == str(alice.id)
        assert rows[0].actor_user_id == alice.id

    def test_signing_out_ends_this_device_and_writes_only_the_logout_row(self, client, alice):
        login(client, "alice")
        client.post("/logout")

        assert [s.revoked_at is not None for s in sessions_of(alice)] == [True]
        assert audit_rows("session_revoked") == []
        assert len(audit_rows("logout")) == 1

    def test_the_idle_timeout_still_audits_its_reason(self, client, alice):
        from datetime import timedelta

        login(client, "alice")
        row = sessions_of(alice)[0]
        row.last_seen_at = utcnow() - timedelta(minutes=v.SESSION_IDLE_MINUTES + 1)
        db.session.commit()

        client.get("/locations/")

        assert [r.detail for r in audit_rows("session_revoked")] == ["idle timeout"]
        assert sessions_of(alice)[0].revoked_at is not None

    def test_a_failed_write_while_ending_an_idle_session_is_not_a_500(
        self, client, alice, monkeypatch
    ):
        from datetime import timedelta

        login(client, "alice")
        row = sessions_of(alice)[0]
        row.last_seen_at = utcnow() - timedelta(minutes=v.SESSION_IDLE_MINUTES + 1)
        db.session.commit()

        def refuse():
            raise RuntimeError("database will not take the write")

        monkeypatch.setattr(UserSession, "end", lambda self: refuse())

        response = client.get("/locations/")

        assert response.status_code == 302          # signed out, not a stack trace


@pytest.mark.parametrize("action", ["session_revoked", "other_sessions_ended",
                                    "sessions_revoked_by_operator"])
def test_each_action_still_has_its_own_label(action):
    from doom.audit_labels import AuditAction

    assert AuditAction.known(action)
