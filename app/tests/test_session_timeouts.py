"""The session limits: cookie flags, and the absolute and idle timeouts (#87).

The idle timeout's behaviour is in test_asvs_l2_closure.py, and the ``__Host-``
prefix and ``Secure`` in test_asvs_l1_gaps.py. This file holds what neither did.
"""

from __future__ import annotations

import datetime

from conftest import login
from doom import validation as v
from doom.extensions import db
from doom.models import UserSession, utcnow


def _record(user) -> UserSession:
    db.session.expire_all()
    return db.session.execute(
        db.select(UserSession).where(UserSession.user_id == user.id)
    ).scalar_one()


def _age_sign_in(user, **age) -> None:
    """Make the sign-in old while leaving the session in use and the cookie new."""
    record = _record(user)
    record.created_at = utcnow() - datetime.timedelta(**age)
    record.last_seen_at = utcnow()
    db.session.commit()


class TestTimeoutValues:
    """The behaviour tests are relative to these, so raising one would pass them."""

    def test_absolute_lifetime_is_twelve_hours(self, app):
        assert v.SESSION_LIFETIME_HOURS == 12
        assert app.config["PERMANENT_SESSION_LIFETIME"] == datetime.timedelta(hours=12)

    def test_idle_timeout_is_sixty_minutes(self):
        assert v.SESSION_IDLE_MINUTES == 60


class TestAbsoluteLifetime:
    """ASVS 7.3.2 - twelve hours after signing in, however busy the session is."""

    def test_a_session_in_constant_use_still_ends(self, client, alice):
        """The cookie's timestamp is not enough: any request that changes the
        session, a flash message included, signs a fresh one."""
        login(client, "alice")
        _age_sign_in(alice, hours=12, minutes=1)

        assert client.get("/locations/").status_code == 302
        assert _record(alice).revoked_at is not None

    def test_a_session_just_inside_it_keeps_working(self, client, alice):
        login(client, "alice")
        _age_sign_in(alice, hours=11, minutes=55)

        assert client.get("/locations/").status_code == 200

    def test_an_old_cookie_is_refused_on_its_own(self, client, alice, monkeypatch):
        """The other half: a cookie nobody has re-signed for twelve hours."""
        import time
        import types

        import itsdangerous.timed

        login(client, "alice")
        later = time.time() + 12 * 3600 + 60
        monkeypatch.setattr(
            itsdangerous.timed, "time", types.SimpleNamespace(time=lambda: later)
        )

        assert client.get("/locations/").status_code == 302


class TestCookieFlags:
    """Read off the cookie the application actually sends."""

    def test_it_is_httponly_and_samesite_lax(self, client, alice):
        response = login(client, "alice")

        name = client.application.config["SESSION_COOKIE_NAME"]
        (cookie,) = [
            c for c in response.headers.getlist("Set-Cookie") if c.startswith(f"{name}=")
        ]
        attributes = [part.strip() for part in cookie.split(";")[1:]]
        assert "HttpOnly" in attributes
        assert "SameSite=Lax" in attributes
