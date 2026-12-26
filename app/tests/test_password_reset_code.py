"""An operator-issued one-time reset code, with the second factor intact (CONTROL-6.4.3)."""

from __future__ import annotations

import re
from datetime import timedelta

import pytest
from sqlalchemy import text

from conftest import login
from doom import validation as v
from doom.extensions import db
from doom.models import AuditLog, User, utcnow
from doom.security import totp

NEW = "a-brand-new-long-passphrase-9"
OLD = "a-long-enough-passphrase"


def _issue(app, username="alice") -> str:
    result = app.test_cli_runner().invoke(args=["issue-reset-code", username])
    assert result.exit_code == 0, result.output
    return re.search(r"Reset code for \w+: ([0-9a-f-]+)", result.output).group(1)


def _reset(client, code, username="alice", password=NEW):
    return client.post("/reset", data={"username": username, "code": code,
                                       "new_password": password, "confirm": password})


def test_the_operator_issues_a_code_once_and_only_its_hash_is_stored(app, alice):
    code = _issue(app)
    row = db.session.execute(text("SELECT reset_code_hash FROM users WHERE username='alice'")).scalar_one()
    assert row and code not in row and row.startswith("$argon2")
    assert AuditLog.query.filter_by(action="password_reset_code_issued").count() == 1


def test_a_code_sets_a_new_password_and_works_exactly_once(app, client, alice):
    code = _issue(app)
    assert _reset(client, code).status_code == 302
    db.session.expire_all()
    assert login(client, "alice", NEW).status_code == 302 and client.get("/items/").status_code == 200
    again = _reset(client.application.test_client(), code, password="another-long-passphrase-7")
    assert again.status_code == 200 and b"That code was not accepted" in again.data
    assert AuditLog.query.filter_by(action="password_reset_by_code").count() == 1


def test_the_old_password_stops_working_and_old_sessions_end(app, client, alice):
    login(client, "alice")
    assert client.get("/items/").status_code == 200
    _reset(app.test_client(), _issue(app))
    assert client.get("/items/").status_code == 302          # signed out by the reset
    fresh = app.test_client()
    fresh.post("/login", data={"username": "alice", "password": OLD})
    assert fresh.get("/items/").status_code == 302


def test_the_second_factor_is_still_required_after_a_reset(app, client, alice):
    secret = totp.new_secret()
    alice.totp_secret = secret
    alice.totp_confirmed_at = utcnow()
    db.session.commit()
    _reset(client, _issue(app))
    fresh = app.test_client()
    response = fresh.post("/login", data={"username": "alice", "password": NEW})
    assert "/login/verify" in response.headers["Location"]
    assert fresh.get("/items/").status_code == 302          # the password alone is not a session
    fresh.post("/login/verify", data={"code": totp.code_at(secret)})
    assert fresh.get("/items/").status_code == 200


def test_every_failure_gets_the_same_answer(app, client, alice, bob):
    code = _issue(app)
    wrong = _reset(client, "0000-0000-0000-0000").get_data(as_text=True)
    unknown = _reset(client, code, username="nobody").get_data(as_text=True)
    nocode = _reset(client, code, username="bob").get_data(as_text=True)   # bob has no code out
    for page in (wrong, unknown, nocode):
        assert "That code was not accepted" in page
    strip = lambda h: re.sub(r'value="[^"]*"', "", h)
    assert strip(wrong).count("not accepted") == strip(unknown).count("not accepted") == strip(nocode).count("not accepted")


def test_an_expired_code_is_refused(app, client, alice):
    code = _issue(app)
    alice.reset_code_expires_at = utcnow() - timedelta(seconds=1)
    db.session.commit()
    assert b"not accepted" in _reset(client, code).data
    db.session.expire_all()
    assert login(client, "alice", OLD).status_code == 302


def test_five_wrong_tries_burn_the_code_even_for_the_right_one(app, client, alice):
    code = _issue(app)
    for _ in range(v.RESET_CODE_MAX_ATTEMPTS):
        _reset(client, "1111-1111-1111-1111")
    assert b"not accepted" in _reset(client, code).data
    db.session.expire_all()
    assert User.query.filter_by(username="alice").one().reset_code_hash is None


def test_the_new_password_must_meet_the_policy(app, client, alice):
    code = _issue(app)
    response = _reset(client, code, password="short")
    assert response.status_code == 200
    db.session.expire_all()
    assert login(client, "alice", OLD).status_code == 302          # unchanged, and the code still works
    assert _reset(app.test_client(), code).status_code == 302


def test_issuing_another_replaces_the_first(app, client, alice):
    first, second = _issue(app), _issue(app)
    assert b"not accepted" in _reset(client, first).data
    assert _reset(app.test_client(), second).status_code == 302


def test_an_unknown_user_is_the_clis_usual_error(app):
    result = app.test_cli_runner().invoke(args=["issue-reset-code", "ghost"])
    assert result.exit_code == 1 and "No such user" in result.stderr


def test_the_page_is_public_and_linked_from_sign_in(app, client):
    assert client.get("/reset").status_code == 200
    assert 'href="/reset"' in client.get("/login").get_data(as_text=True)
