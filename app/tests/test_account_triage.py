"""Account and sign-in gaps from the 25 Dec hands-on test (#293, #301, #309, #310)."""

from __future__ import annotations

import time
from html.parser import HTMLParser
from types import SimpleNamespace

from conftest import login
from doom.blueprints import errors
from doom.extensions import db
from doom.models import AuditLog, User, UserSession
from doom.security import totp
from test_mfa import PASSWORD, enrol


class FormControls(HTMLParser):
    """The controls of the one form whose action contains ``action``, as a browser would send them."""

    def __init__(self, action: str):
        super().__init__()
        self.action = action
        self.inside = False
        self.names: list[str] = []
        self.fields: list[tuple[str, str]] = []
        self._select: str | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.inside = self.action in (a.get("action") or "")
        elif not self.inside:
            return
        elif tag == "input" and a.get("name"):
            self.names.append(a["name"])
            if a.get("type") != "submit":
                self.fields.append((a["name"], a.get("value") or ""))
        elif tag == "select" and a.get("name"):
            self.names.append(a["name"])
            self._select = a["name"]
        elif tag == "option" and self._select:
            # A browser sends the first option when none is marked selected.
            if not any(name == self._select for name, _ in self.fields):
                self.fields.append((self._select, a.get("value") or ""))

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False
        elif tag == "select":
            self._select = None


class TestEndingSessionsFromThePage:
    def test_the_form_sends_one_session_id_and_it_works(self, client, alice):
        """The page posted two session_id values and the server read the empty one (#293)."""
        login(client, "alice")
        other = UserSession(user_id=alice.id, ip="10.0.0.9")
        db.session.add(other)
        db.session.commit()

        page = client.get("/account/").get_data(as_text=True)
        form = FormControls("/account/sessions/revoke")
        form.feed(page)

        assert form.names.count("session_id") == 1
        body = dict(form.fields)
        assert body["session_id"] == "others"
        body["password"] = PASSWORD
        response = client.post("/account/sessions/revoke", data=body, follow_redirects=True)

        text = response.get_data(as_text=True)
        assert "That session was not found" not in text
        assert "Ended 1 session." in text
        db.session.expire_all()
        assert db.session.get(UserSession, other.id).revoked_at is not None

    def test_one_listed_session_can_be_chosen(self, client, alice):
        login(client, "alice")
        other = UserSession(user_id=alice.id, ip="10.0.0.9")
        db.session.add(other)
        db.session.commit()

        response = client.post(
            "/account/sessions/revoke",
            data={"session_id": str(other.id), "password": PASSWORD},
            follow_redirects=True,
        )

        assert "Ended 1 session." in response.get_data(as_text=True)


class TestChangingToTheSamePassword:
    def test_it_is_refused_and_nothing_else_happens(self, client, alice):
        login(client, "alice")
        version = alice.session_version

        response = client.post(
            "/account/password",
            data={"current_password": PASSWORD, "new_password": PASSWORD, "confirm": PASSWORD},
        )

        assert response.status_code == 200
        assert "already your password" in response.get_data(as_text=True)
        db.session.expire_all()
        assert db.session.get(User, alice.id).session_version == version
        assert not db.session.scalars(
            db.select(AuditLog).where(AuditLog.action == "password_changed")
        ).all()


class TestTurningOffTwoFactorWithABadFactor:
    def test_the_message_does_not_say_both_were_missing(self, client, alice):
        enrol(alice)
        login_client = client
        login_client.post("/login", data={"username": "alice", "password": PASSWORD})
        secret = alice.totp_secret
        login_client.post("/login/verify", data={"code": totp.code_at(secret)})

        response = login_client.post(
            "/account/two-factor/disable",
            data={"current_password": PASSWORD, "code": "000000"},
            follow_redirects=True,
        )

        text = response.get_data(as_text=True)
        assert "That did not match" in text
        assert "are required" not in text


class TestTheRateLimitPage:
    def test_it_says_how_long_to_wait(self, app, monkeypatch):
        monkeypatch.setattr(
            errors, "limiter",
            SimpleNamespace(current_limit=SimpleNamespace(reset_at=time.time() + 756)),
        )
        with app.test_request_context():
            title, detail = errors._rate_limit_message()

        assert title == "Too many requests"
        assert "about 13 minutes" in detail
        assert "network address" in detail

    def test_a_short_wait_is_in_seconds(self):
        assert errors._wait_phrase(45) == "45 seconds"
        assert errors._wait_phrase(1) == "1 second"
        assert errors._wait_phrase(120) == "about 2 minutes"

    def test_without_a_limit_to_read_the_page_keeps_its_old_text(self, app, monkeypatch):
        monkeypatch.setattr(errors, "limiter", SimpleNamespace(current_limit=None))
        with app.test_request_context():
            assert errors._rate_limit_message() is None


class TestEnrolmentOnAPhone:
    def test_the_page_offers_a_link_that_opens_the_authenticator(self, client, alice):
        alice.totp_secret = totp.new_secret()
        db.session.commit()
        login(client, "alice")

        text = client.get("/account/two-factor").get_data(as_text=True)

        assert 'href="otpauth://totp/' in text
        assert "Open in your authenticator app" in text
        assert alice.totp_secret in text      # the typed key stays for the other device
        assert "data-copy-target" in text


class TestTheActivityTableOnAPhone:
    def test_the_table_stacks_and_hides_an_empty_detail_column(self, client, alice):
        login(client, "alice")

        text = client.get("/account/activity").get_data(as_text=True)

        assert "table-stack" in text
        assert "login" in text.lower()          # there are rows to judge
        assert "<th>Detail</th>" not in text
