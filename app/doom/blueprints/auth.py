"""Registration, sign-in, sign-out, password change."""

from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import timedelta

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import delete, func, select

from ..audit_labels import AuditAction
from .. import validation as v
from ..extensions import db, limiter, login_manager
from ..forms import (
    ChangePasswordForm,
    EmailResetPasswordForm,
    LoginForm,
    RegisterForm,
    ResetPasswordForm,
    ResetRequestForm,
    TotpForm,
)
from ..models import PasswordResetToken, User, UserPasskey, UserSession, utcnow
from ..security.audit import record_audit
from ..security import mfa
from ..security import passkeys as passkey_ops
from ..security import reset_delivery
from ..security import totp
from ..security.passwords import (
    PasswordPolicyError,
    check_policy,
    hash_password,
    needs_rehash,
    verify_password,
)
from ..security.reauth import reauthenticate
from ..security.redirects import is_safe_redirect, safe_redirect_target
from ..security.revocation import end_sessions
from ..workspaces import lock_inactive_memberships

logger = logging.getLogger(__name__)

bp = Blueprint("auth", __name__)

#: One message for every failure mode.  "No such user" and "wrong password"
#: must be indistinguishable, or the login form becomes a free oracle for
#: which accounts exist (T-02).
GENERIC_LOGIN_FAILURE = "Incorrect username or password."

#: Session key holding the user's session_version at sign-in.
SESSION_VERSION_KEY = "_doom_sv"

#: Session key holding this device's UserSession id, so a single device can be
#: revoked without touching the others (ASVS 3.3.4).
SESSION_ID_KEY = "_doom_sid"

#: Session key holding a half-finished sign-in: the password has been accepted
#: and the second factor has not.
#:
#: This is deliberately NOT an authenticated session. Flask-Login has no user,
#: @login_required still refuses, and the only route that reads this key is the
#: one that finishes the sign-in. It holds an account id, a timestamp and the
#: post-login destination, and nothing that is worth anything on its own.
PENDING_KEY = "_doom_pending"

#: Session key holding a short-lived single-use WebAuthn login challenge (#372).
PASSKEY_AUTH_KEY = "_doom_passkey_auth"

#: One answer for every passkey sign-in failure so locked, inactive and unknown
#: credentials are indistinguishable (T-02).
GENERIC_PASSKEY_LOGIN_FAILURE = "That passkey could not be verified. Try again or sign in with your password."


@login_manager.user_loader
def load_user(user_id: str):
    """Resolve the signed session cookie into a User.

    The session_version comparison is what makes "sign out everywhere" real
    (T-06).  Flask's session cookie is signed but stateless: it stays valid
    until it expires, so a stolen cookie normally survives a password change.
    Storing a counter in the cookie and comparing it here means bumping the
    column invalidates every cookie ever issued, with no server-side session
    store to run.

    Getting this half-right is a silent failure: omit the comparison and the
    column still increments, the feature still appears to work, and every old
    session quietly stays alive. There is a test for exactly that.
    """
    try:
        user = db.session.get(User, user_id)
    except Exception:
        logger.exception("user_loader_failed")
        return None

    if user is None or not user.is_active:
        return None

    if session.get(SESSION_VERSION_KEY) != user.session_version:
        logger.info(
            "session_version_mismatch",
            extra={"extra_fields": {"user_id": str(user.id)}},
        )
        return None

    # Per-device revocation (ASVS 3.3.4). Checked on every request rather than
    # at login, so ending a session takes effect immediately — a revocation
    # that waits for the next sign-in is not a revocation.
    session_id = session.get(SESSION_ID_KEY)
    if session_id is not None:
        record = db.session.get(UserSession, session_id)
        if record is None or record.revoked_at is not None:
            logger.info(
                "session_revoked",
                extra={"extra_fields": {"user_id": str(user.id)}},
            )
            return None

        # Absolute lifetime (ASVS 5.0.0-7.3.2), measured from sign-in. The
        # cookie's signed timestamp cannot do this alone: any request that
        # changes the session, a flash message included, signs a fresh one, so
        # a session in use would never end.
        if _outlived(record):
            _revoke(record, "absolute lifetime")
            logger.info(
                "session_lifetime_reached",
                extra={"extra_fields": {"user_id": str(user.id)}},
            )
            return None

        # Inactivity timeout (ASVS 5.0.0-7.3.1). The absolute lifetime above
        # caps how long a session can live; this caps how long an
        # abandoned one stays usable, which is the case that actually happens -
        # a phone left on a bench, a browser left open on a shared terminal.
        #
        # Revoked rather than merely refused, so the account page stops listing
        # it and a stolen cookie cannot be retried after the fact.
        if _expired(record):
            _revoke(record, "idle timeout")
            logger.info(
                "session_idle_timeout",
                extra={"extra_fields": {"user_id": str(user.id)}},
            )
            return None

        _touch(record)

    return user


def _outlived(record) -> bool:
    """True when the sign-in behind this session is older than it may get."""
    return utcnow() - record.created_at > timedelta(hours=v.SESSION_LIFETIME_HOURS)


def _expired(record) -> bool:
    """True when this session has gone unused past the idle limit."""
    idle = utcnow() - record.last_seen_at
    return idle.total_seconds() > v.SESSION_IDLE_MINUTES * 60


def _revoke(record, reason: str) -> None:
    """End one session, tolerating a database that will not take the write.

    A failed revocation must not turn into a 500 on an ordinary page load:
    the caller is about to refuse the request anyway, so the safe outcome is
    "this request is unauthenticated" rather than "the site is down".
    """
    try:
        record.end()
        db.session.commit()
        record_audit(
            action=AuditAction.SESSION_REVOKED, object_type="user",
            object_id=str(record.user_id), detail=reason, commit=True,
        )
    except Exception:
        db.session.rollback()
        logger.exception("session_revoke_failed")


def _touch(record) -> None:
    """Update last-seen, at most once a minute.

    Writing on every request would turn every page view into a database write
    for no benefit.
    """
    now = utcnow()
    if (now - record.last_seen_at).total_seconds() < 60:
        return
    try:
        record.last_seen_at = now
        db.session.commit()
    except Exception:
        db.session.rollback()


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit(v.REGISTER_RATE_LIMIT, methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))

    form = RegisterForm()

    if form.validate_on_submit():
        username = v.normalize_username(form.username.data)

        existing = db.session.execute(
            select(User).where(User.username == username)
        ).scalar_one_or_none()

        if existing is not None:
            # Accepted disclosure, reasoned in docs/DECISIONS.md: a
            # registration form must tell the user a name is taken, which
            # inevitably confirms it exists. Rate limiting is the
            # proportionate mitigation; pretending otherwise would break
            # registration for honest users to little benefit.
            form.username.errors.append("That username is already taken.")
            record_audit(
                action=AuditAction.REGISTER_CONFLICT, object_type="user",
                detail="username already exists", commit=True,
            )
        else:
            user = User(
                username=username,
                password_hash=hash_password(form.password.data),
            )
            db.session.add(user)
            record_audit(
                action=AuditAction.REGISTER, object_type="user", actor_id=None,
                detail=f"created {username}",
            )
            db.session.commit()

            logger.info(
                "user_registered",
                extra={"extra_fields": {"user_id": str(user.id)}},
            )
            # Signed in straight away (#90, D-54). _finish_login discards the
            # pre-registration session before writing the new identity, so a
            # session id planted before the form was submitted cannot carry
            # over (T-04). A new account has no second factor yet, so there is
            # no step to skip. If registration ever needs approval, an invite
            # or email verification, this is the line that becomes conditional.
            _finish_login(user)
            flash("Account created. You are signed in.", "success")
            return redirect(url_for("main.index"))

    return render_template("auth/register.html", form=form)


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(v.LOGIN_RATE_LIMIT, methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))

    form = LoginForm()

    if form.validate_on_submit():
        username = v.normalize_username(form.username.data)

        user = db.session.execute(
            select(User).where(User.username == username)
        ).scalar_one_or_none()

        # A locked account is reported as an ordinary failure. Saying "this
        # account is locked" would confirm the username exists and hand a
        # griefer confirmation that their lockout landed.
        if user is not None and user.is_locked:
            record_audit(
                action=AuditAction.LOGIN_BLOCKED, object_type="user",
                object_id=str(user.id), detail="account locked", commit=True,
            )
            form.password.errors.append(GENERIC_LOGIN_FAILURE)
            return render_template("auth/login.html", form=form)

        # Runs a dummy hash when user is None, so an unknown username costs
        # the same time as a known one.
        stored = user.password_hash if user else None
        if verify_password(stored, form.password.data) and user is not None:
            # Here rather than in _finish_login: this is the only request
            # that ever holds the plaintext, and a second factor finishes in
            # a later one. Both paths below commit it with their audit row.
            _upgrade_password_hash(user, form.password.data)
            if user.has_totp:
                return _begin_second_factor(user)
            _finish_login(user)
            return redirect(safe_redirect_target("main.index"))

        if user is not None:
            _record_failure(user)

        record_audit(action=AuditAction.LOGIN_FAILED, detail="bad credentials", commit=True)
        form.password.errors.append(GENERIC_LOGIN_FAILURE)

    return render_template("auth/login.html", form=form)


@bp.route("/login/passkey/begin", methods=["POST"])
@limiter.limit(v.PASSKEY_RATE_LIMIT)
def login_passkey_begin():
    """Start a discoverable WebAuthn passkey sign-in ceremony (#372).

    Returns ``PublicKeyCredentialRequestOptions`` with no ``allowCredentials`` so
    the endpoint reveals nothing about which accounts exist (T-02).
    """
    if current_user.is_authenticated:
        return jsonify({"redirect": url_for("main.index")})

    payload = request.get_json(silent=True)
    candidate = payload.get("next") if isinstance(payload, dict) else None
    destination = (
        candidate if isinstance(candidate, str) and is_safe_redirect(candidate)
        else url_for("main.index")
    )

    options, state = passkey_ops.begin_authentication()
    session[PASSKEY_AUTH_KEY] = {
        "state": state,
        "at": utcnow().timestamp(),
        "next": destination,
    }
    return jsonify({"options": options})


@bp.route("/login/passkey/complete", methods=["POST"])
@limiter.limit(v.PASSKEY_RATE_LIMIT)
def login_passkey_complete():
    """Verify a WebAuthn assertion and sign the user in directly (#372).

    Because ``userVerification="required"`` is enforced, a verified passkey proves
    both possession of the credential and user verification (biometric/PIN) and
    completes sign-in directly without prompting for TOTP.
    """
    if current_user.is_authenticated:
        return jsonify({"redirect": url_for("main.index")})

    # Always pop immediately so a challenge can never be replayed.
    pending = session.pop(PASSKEY_AUTH_KEY, None)
    if not isinstance(pending, dict):
        return jsonify({"error": "That passkey sign-in expired. Try again."}), 400

    issued = pending.get("at")
    if not isinstance(issued, (int, float)) or utcnow().timestamp() - issued > v.PASSKEY_CHALLENGE_SECONDS:
        return jsonify({"error": "That passkey sign-in expired. Try again."}), 400

    payload = request.get_json(silent=True)
    try:
        credential_id = passkey_ops.extract_credential_id(payload)
    except passkey_ops.PasskeyError:
        record_audit(action=AuditAction.LOGIN_PASSKEY_FAILED, detail="malformed assertion", commit=True)
        return jsonify({"error": GENERIC_PASSKEY_LOGIN_FAILURE}), 401

    passkey = db.session.execute(
        select(UserPasskey).where(UserPasskey.credential_id == credential_id)
    ).scalar_one_or_none()
    user = passkey.user if passkey is not None else None

    if passkey is None or user is None or not user.is_active:
        record_audit(action=AuditAction.LOGIN_PASSKEY_FAILED, detail="unknown credential", commit=True)
        return jsonify({"error": GENERIC_PASSKEY_LOGIN_FAILURE}), 401

    if user.is_locked:
        record_audit(
            action=AuditAction.LOGIN_BLOCKED,
            object_type="user",
            object_id=str(user.id),
            detail="account locked",
            commit=True,
        )
        return jsonify({"error": GENERIC_PASSKEY_LOGIN_FAILURE}), 401

    try:
        verified = passkey_ops.complete_authentication(pending["state"], passkey, payload)
    except passkey_ops.PasskeyCloneError:
        record_audit(
            action=AuditAction.PASSKEY_CLONE_SUSPECTED,
            object_type="user",
            object_id=str(user.id),
            detail=passkey.name,
            commit=True,
        )
        return jsonify({"error": GENERIC_PASSKEY_LOGIN_FAILURE}), 401
    except passkey_ops.PasskeyError:
        _record_failure(user)
        record_audit(
            action=AuditAction.LOGIN_PASSKEY_FAILED,
            object_type="user",
            object_id=str(user.id),
            commit=True,
        )
        return jsonify({"error": GENERIC_PASSKEY_LOGIN_FAILURE}), 401

    passkey.sign_count = verified.sign_count
    passkey.backup_eligible = verified.backup_eligible
    passkey.backup_state = verified.backup_state
    passkey.last_used_at = utcnow()

    destination = pending.get("next")
    if not isinstance(destination, str) or not is_safe_redirect(destination):
        destination = url_for("main.index")

    _finish_login(user, audit_action=AuditAction.LOGIN_PASSKEY)
    return jsonify({"ok": True, "redirect": destination})


def _upgrade_password_hash(user: User, plaintext: str) -> None:
    """Re-hash a password stored under older Argon2 parameters.

    Only for a plaintext that has just verified against the stored hash.
    """
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(plaintext)
        logger.info(
            "password_hash_upgraded",
            extra={"extra_fields": {"user_id": str(user.id)}},
        )


def _begin_second_factor(user: User):
    """Park the sign-in and ask for the code.

    session.clear() first, for the same reason _finish_login does it: whatever
    was in the pre-login session was put there by somebody who had not proved
    who they were, and this is the point at which that stops being true for the
    first half of the credentials.
    """
    session.clear()
    session[PENDING_KEY] = {
        "uid": str(user.id),
        "at": utcnow().timestamp(),
        "next": safe_redirect_target("main.index"),
    }
    record_audit(
        action=AuditAction.LOGIN_PASSWORD_ACCEPTED, object_type="user",
        object_id=str(user.id), detail="awaiting second factor", commit=True,
    )
    return redirect(url_for("auth.verify"))


def _pending_user() -> User | None:
    """The account a half-finished sign-in belongs to, if it is still valid."""
    pending = session.get(PENDING_KEY)
    if not isinstance(pending, dict):
        return None

    issued = pending.get("at")
    if not isinstance(issued, (int, float)):
        return None
    if utcnow().timestamp() - issued > v.MFA_PENDING_SECONDS:
        session.pop(PENDING_KEY, None)
        return None

    try:
        user = db.session.get(User, pending.get("uid"))
    except Exception:
        logger.exception("pending_user_lookup_failed")
        return None

    # Re-checked rather than trusted from the cookie: the account may have been
    # locked, deactivated or had its second factor removed in the interval.
    if user is None or not user.is_active or user.is_locked or not user.has_totp:
        session.pop(PENDING_KEY, None)
        return None
    return user


#: One answer for every way a reset can fail, so it cannot be used to learn which
#: usernames exist, which have a code out, or how close a guess was.
GENERIC_RESET_FAILURE = "That code was not accepted. Ask the person who runs this instance for a new one."

#: Same anti-enumeration response for email reset requests (T-02).
GENERIC_RESET_REQUEST_SENT = (
    "If an account with that verified email address exists, a password reset link has been sent."
)

#: One answer for every invalid, expired, or already-used email reset token.
GENERIC_EMAIL_RESET_FAILURE = (
    "That reset link or token was not accepted. Request a new one and try again."
)


def _invalidate_reset_tokens(user: User) -> None:
    """Drop any unused email password-reset tokens for ``user``."""
    db.session.execute(
        delete(PasswordResetToken).where(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None),
        )
    )


@bp.route("/reset", methods=["GET", "POST"])
@limiter.limit(v.RESET_RATE_LIMIT, methods=["POST"])
def reset():
    """Set a new password with a one-time code the operator issued (CONTROL-6.4.3).

    When email delivery is not configured, this is the sole self-completed recovery path.
    The operator runs ``flask issue-reset-code USERNAME`` on the host, hands the code over
    in person, and the person enters it here. A code works once, for an hour, and is burned
    by five wrong tries. **It never touches the second factor**: the next sign-in still
    asks for a code from the authenticator, so a stolen reset code alone gets nobody in.
    """
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))

    form = ResetPasswordForm()
    if form.validate_on_submit():
        user = db.session.execute(
            select(User).where(User.username == form.username.data)
        ).scalar_one_or_none()
        live = (
            user is not None
            and user.reset_code_hash is not None
            and user.reset_code_expires_at is not None
            and user.reset_code_expires_at > utcnow()
            and user.reset_code_attempts < v.RESET_CODE_MAX_ATTEMPTS
        )
        # A dummy verification when there is nothing to check, so every answer takes as
        # long as a real one.
        ok = verify_password(user.reset_code_hash if live else None, form.code.data) and live
        if ok:
            user.password_hash = hash_password(form.new_password.data)
            user.session_version += 1                      # every session issued before this dies
            end_sessions(user, action=AuditAction.SESSION_REVOKED, detail="password reset", audit_empty=False)
            user.reset_code_hash = None
            user.reset_code_expires_at = None
            user.reset_code_attempts = 0
            user.failed_login_count = 0
            user.locked_until = None
            _invalidate_reset_tokens(user)
            record_audit(action=AuditAction.PASSWORD_RESET_BY_CODE, object_type="user",
                         object_id=str(user.id), actor_id=user.id)
            db.session.commit()
            flash("Your password was changed. Sign in with it"
                  + (" and your authenticator code." if user.has_totp else "."), "success")
            return redirect(url_for("auth.login"))

        if user is not None and user.reset_code_hash is not None:
            user.reset_code_attempts += 1
            if user.reset_code_attempts >= v.RESET_CODE_MAX_ATTEMPTS:
                user.reset_code_hash = None                # burned: the operator issues a new one
                user.reset_code_expires_at = None
        record_audit(action=AuditAction.PASSWORD_RESET_CODE_REFUSED,
                     object_type="user" if user else None,
                     object_id=str(user.id) if user else None, commit=True)
        form.code.errors.append(GENERIC_RESET_FAILURE)

    return render_template(
        "auth/reset.html",
        form=form,
        email_reset_enabled=reset_delivery.is_enabled(),
    )


@bp.route("/reset/request", methods=["GET", "POST"])
@limiter.limit(v.RESET_REQUEST_RATE_LIMIT, methods=["POST"])
def reset_request():
    """Request a single-use password-reset link for a verified email address (#371).

    Disabled (404) unless ``PASSWORD_RESET_DELIVERY`` is configured. Always answers
    with the same message whether or not a verified account matches the address (T-02),
    and enforces a per-account cooldown so an attacker cannot flood a victim's inbox.
    """
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    if not reset_delivery.is_enabled():
        abort(404)

    form = ResetRequestForm()
    if form.validate_on_submit():
        email = v.normalize_email(form.email.data)
        user = (
            db.session.execute(
                select(User).where(
                    func.lower(User.email) == email,
                    User.is_active_flag.is_(True),
                    User.email_verified_at.is_not(None),
                )
            ).scalar_one_or_none()
            if email
            else None
        )

        if user is not None:
            now = utcnow()
            latest = db.session.scalar(
                select(func.max(PasswordResetToken.created_at)).where(
                    PasswordResetToken.user_id == user.id
                )
            )
            in_cooldown = (
                latest is not None
                and (now - latest).total_seconds() < v.PASSWORD_RESET_COOLDOWN_SECONDS
            )
            if not in_cooldown:
                _invalidate_reset_tokens(user)
                raw_token = secrets.token_urlsafe(v.PASSWORD_RESET_TOKEN_BYTES)
                token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
                expires_at = now + timedelta(minutes=v.PASSWORD_RESET_TOKEN_MINUTES)
                db.session.add(
                    PasswordResetToken(
                        user_id=user.id,
                        token_hash=token_hash,
                        expires_at=expires_at,
                    )
                )
                # Built from PUBLIC_BASE_URL (never request.host, T-14) with the token in
                # the URL fragment so it never travels in query strings or access logs
                # (ASVS 5.0.0-14.2.1).
                reset_url = f"{current_app.config['PUBLIC_BASE_URL']}/reset/email#{raw_token}"
                body = (
                    f"Someone requested a password reset for your DOOM account.\n\n"
                    f"Open this link to choose a new password (valid once, for "
                    f"{v.PASSWORD_RESET_TOKEN_MINUTES} minutes):\n"
                    f"{reset_url}\n\n"
                    f"Or open {current_app.config['PUBLIC_BASE_URL']}/reset/email and paste "
                    f"this reset token:\n"
                    f"{raw_token}\n\n"
                    f"If you did not ask for this, ignore this message. Your password and "
                    f"two-factor setup have not changed.\n"
                )
                try:
                    reset_delivery.send_message(
                        to=user.email,
                        subject="Reset your DOOM password",
                        text=body,
                        kind="password_reset",
                        metadata={
                            "reset_url": reset_url,
                            "token": raw_token,
                            "expires_at": expires_at.isoformat(),
                            "expires_minutes": v.PASSWORD_RESET_TOKEN_MINUTES,
                        },
                    )
                except reset_delivery.DeliveryError:
                    db.session.rollback()
                else:
                    record_audit(
                        action=AuditAction.PASSWORD_RESET_REQUESTED,
                        object_type="user",
                        object_id=str(user.id),
                    )
                    db.session.commit()

        flash(GENERIC_RESET_REQUEST_SENT, "info")
        return redirect(url_for("auth.reset_email"))

    return render_template("auth/reset_request.html", form=form)


@bp.route("/reset/email", methods=["GET", "POST"])
@limiter.limit(v.RESET_RATE_LIMIT, methods=["POST"])
def reset_email():
    """Complete a password reset using a single-use token delivered by email (#371).

    Leaves any enrolled second factor (TOTP) untouched: the next sign-in still requires
    the authenticator code (CONTROL-6.4.3).
    """
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    if not reset_delivery.is_enabled():
        abort(404)

    form = EmailResetPasswordForm()
    if form.validate_on_submit():
        raw_token = (form.token.data or "").strip()
        digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        record = db.session.execute(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == digest)
        ).scalar_one_or_none()
        user = record.user if record is not None else None
        live = (
            record is not None
            and record.is_usable
            and user is not None
            and user.is_active
        )
        if not live:
            record_audit(
                action=AuditAction.PASSWORD_RESET_TOKEN_REFUSED,
                object_type="user" if user else None,
                object_id=str(user.id) if user else None,
                commit=True,
            )
            form.token.errors.append(GENERIC_EMAIL_RESET_FAILURE)
            return render_template("auth/reset_email.html", form=form)

        try:
            check_policy(form.new_password.data, username=user.username)
        except PasswordPolicyError as exc:
            form.new_password.errors.append(str(exc))
            return render_template("auth/reset_email.html", form=form)

        if verify_password(user.password_hash, form.new_password.data):
            form.new_password.errors.append(
                "That is already your password. Choose a different one."
            )
            return render_template("auth/reset_email.html", form=form)

        user.password_hash = hash_password(form.new_password.data)
        user.session_version += 1
        end_sessions(
            user,
            action=AuditAction.SESSION_REVOKED,
            detail="password reset",
            audit_empty=False,
        )
        user.failed_login_count = 0
        user.locked_until = None
        user.reset_code_hash = None
        user.reset_code_expires_at = None
        user.reset_code_attempts = 0
        record.used_at = utcnow()
        _invalidate_reset_tokens(user)
        record_audit(
            action=AuditAction.PASSWORD_RESET_BY_EMAIL,
            object_type="user",
            object_id=str(user.id),
            actor_id=user.id,
        )
        db.session.commit()
        flash(
            "Your password was changed. Sign in with it"
            + (" and your authenticator code." if user.has_totp else "."),
            "success",
        )
        return redirect(url_for("auth.login"))

    return render_template("auth/reset_email.html", form=form)


@bp.route("/login/verify", methods=["GET", "POST"])
@limiter.limit(v.MFA_RATE_LIMIT, methods=["POST"])
def verify():
    """Second factor, or a recovery code instead of one.

    A wrong code counts toward the same lockout the password step uses. Without
    that, the second factor would be the one credential in the system an
    attacker could grind at a million guesses without consequence.
    """
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))

    user = _pending_user()
    if user is None:
        flash("That sign-in expired. Start again.", "info")
        return redirect(url_for("auth.login"))

    form = TotpForm()

    if form.validate_on_submit():
        destination = (session.get(PENDING_KEY) or {}).get("next")
        recovery = (form.recovery_code.data or "").strip()

        if recovery:
            if mfa.consume(user, recovery):
                _finish_login(user)
                remaining = mfa.remaining(user)
                record_audit(
                    action=AuditAction.LOGIN_RECOVERY_CODE, object_type="user",
                    object_id=str(user.id), detail=f"{remaining} remaining",
                    commit=True,
                )
                flash(
                    f"Signed in with a recovery code. {remaining} left - "
                    f"generate a new set from your account page.",
                    "warning" if remaining <= 2 else "info",
                )
                return redirect(destination or url_for("main.index"))
        else:
            step = totp.verify(
                user.totp_secret, form.code.data or "",
                last_step=user.totp_last_step,
            )
            if step is not None:
                # Recorded before the session exists, so a code cannot be
                # replayed into a second session even in the same time step.
                user.totp_last_step = step
                _finish_login(user)
                return redirect(destination or url_for("main.index"))

        _record_failure(user)
        record_audit(
            action=AuditAction.LOGIN_SECOND_FACTOR_FAILED, object_type="user",
            object_id=str(user.id), commit=True,
        )
        form.code.errors.append(
            "That code was not accepted. Codes expire after 30 seconds and "
            "each one works only once."
        )

    return render_template("auth/verify.html", form=form)


def _finish_login(user: User, *, audit_action: AuditAction = AuditAction.LOGIN) -> None:
    """Establish an authenticated session."""
    # Session fixation defence (T-04): discard anything an attacker may have
    # planted in the pre-login session before writing the authenticated
    # identity into it.
    session.clear()          # drops the pending marker along with everything else

    user.failed_login_count = 0
    user.locked_until = None
    # Before the time below is overwritten: the lockout asks how long they were away.
    lock_inactive_memberships(user, user.last_login_at)
    user.last_login_at = utcnow()

    _enforce_session_cap(user)

    record = UserSession(
        user_id=user.id,
        ip=request.remote_addr,
        user_agent=(request.headers.get("User-Agent") or "")[:200],
    )
    db.session.add(record)
    db.session.flush()

    login_user(user, remember=False)
    session[SESSION_VERSION_KEY] = user.session_version
    session[SESSION_ID_KEY] = str(record.id)
    session.permanent = True

    record_audit(
        action=audit_action, object_type="user", object_id=str(user.id), actor_id=user.id
    )
    db.session.commit()


def _enforce_session_cap(user: User) -> None:
    """Keep one account inside its concurrent-session limit (ASVS 7.1.2).

    The least recently used sessions are ended to make room, rather than the
    new sign-in being refused. Refusing would mean an account that has
    accumulated forgotten sessions on machines its owner no longer has locks
    them out of the device in their hand, and the only way back would be an
    operator - which is a support burden that ends in the limit being raised
    until it means nothing.
    """
    live = db.session.execute(
        UserSession.live_for(user).order_by(UserSession.last_seen_at.desc())
    ).scalars().all()

    # -1 because the session about to be created needs a place too.
    for stale in live[max(v.MAX_CONCURRENT_SESSIONS - 1, 0):]:
        stale.end()
        record_audit(
            action=AuditAction.SESSION_REVOKED, object_type="user", object_id=str(user.id),
            detail="concurrent session limit", actor_id=user.id,
        )


def _record_failure(user: User) -> None:
    """Count a failed attempt and lock the account past the threshold."""
    user.failed_login_count = (user.failed_login_count or 0) + 1

    if user.failed_login_count >= v.LOCKOUT_THRESHOLD:
        user.locked_until = utcnow() + user.lock_duration()
        record_audit(
            action=AuditAction.ACCOUNT_LOCKED, object_type="user", object_id=str(user.id),
            detail=f"after {user.failed_login_count} failures", actor_id=user.id,
        )
        logger.warning(
            "account_locked",
            extra={"extra_fields": {
                "user_id": str(user.id),
                "failures": user.failed_login_count,
                "until": user.locked_until.isoformat(),
            }},
        )

    db.session.commit()


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """POST only.

    A GET /logout can be fired by any <img src> on any page the user visits.
    That is only a nuisance rather than a breach, but it is CSRF all the same,
    and the fix costs one form.
    """
    # Mark this device's session ended rather than only dropping the cookie,
    # so the account page stops listing it as active.
    session_id = session.get(SESSION_ID_KEY)
    if session_id:
        record = db.session.get(UserSession, session_id)
        if record is not None and record.user_id == current_user.id:
            record.end()
            db.session.commit()

    record_audit(
        action=AuditAction.LOGOUT, object_type="user", object_id=str(current_user.id), commit=True
    )
    logout_user()
    session.clear()
    flash("Signed out.", "info")

    response = redirect(url_for("main.index"))

    # ASVS 14.3.1 - tell the browser to drop what it cached for this origin,
    # not just the cookie. Dropping the cookie ends the *session*; it leaves
    # the rendered inventory sitting in the back/forward cache, in localStorage
    # and in the HTTP cache of whatever machine this was. On a shared computer
    # that is the whole disclosure.
    #
    # "executionContexts" is deliberately not requested. It reloads every open
    # tab on this origin, and browsers disagree about whether that happens
    # before or after the redirect completes, which has produced reload loops.
    # The three categories below are the durable state; the volatile DOM goes
    # with the navigation that follows.
    #
    # Browsers honour this header only over HTTPS, which production is and the
    # test client is not - so the assertion that it is present is a header
    # test, and the isolated container review is what shows it taking effect.
    response.headers["Clear-Site-Data"] = '"cache", "cookies", "storage"'
    return response


@bp.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    form = ChangePasswordForm()

    if form.validate_on_submit():
        if not reauthenticate(form.current_password.data, action=AuditAction.PASSWORD_CHANGE_FAILED):
            form.current_password.errors.append("That is not your current password.")
        elif verify_password(current_user.password_hash, form.new_password.data):
            # Nothing would change, yet every other device would be signed out
            # and an audit row written (#301).
            form.new_password.errors.append(
                "That is already your password. Choose a different one."
            )
        else:
            current_user.password_hash = hash_password(form.new_password.data)

            # Invalidate every session issued before this moment (T-06). If
            # the password is being changed because it may have leaked, the
            # attacker's existing cookie has to die with it.
            current_user.session_version += 1
            _invalidate_reset_tokens(current_user)

            record_audit(
                action=AuditAction.PASSWORD_CHANGED, object_type="user",
                object_id=str(current_user.id),
            )
            db.session.commit()

            # Ours included - so re-stamp the current session rather than
            # signing the user out of the tab they are standing in.
            session[SESSION_VERSION_KEY] = current_user.session_version

            flash("Password changed. Other devices have been signed out.", "success")
            return redirect(url_for("main.index"))

    return render_template("auth/change_password.html", form=form)
