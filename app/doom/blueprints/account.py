"""Account profile, activity feed, and audit export.

The activity feed reads ``audit_log``, which the application was already
writing.  Nothing new is collected to build it - the events existed, they just
had no window onto them.

Two constraints shape every query here:

* **Scoped to the signed-in user.**  ``actor_user_id == current_user.id`` is a
  WHERE clause, exactly as ownership is everywhere else (T-18).  There is no
  route that shows another account's activity.
* **Bounded.**  The feed pages and the export caps its row count, so no single
  request can be made to serialise an unbounded table.
"""

from __future__ import annotations

import csv
import io
import logging

from flask import (
    Blueprint, Response, current_app, flash, redirect, render_template, request,
    session as flask_session, url_for,
)
from flask_login import current_user, login_required, logout_user
from sqlalchemy import func, select

from .. import validation as v
from ..audit_labels import AuditAction, audit_label
from ..build_info import build_info
from ..extensions import db
from ..forms import (
    ChangePasswordForm,
    StepUpForm,
    ProfileForm,
    RevokeSessionForm,
    TotpConfirmForm,
    TotpDisableForm,
    TotpEnrolForm,
)
from ..models import Attachment, AuditLog, Item, Location, UserSession, utcnow
from ..workspaces import current_workspace_id
from ..security.account_deletion import AccountBlocked, delete_account, plan_for
from ..security.audit import chain_head_hash, record_audit
from ..security.authz import coerce_uuid
from ..security.revocation import end_sessions
from ..blueprints.labels import qr_data_uri
from ..security import mfa, totp
from ..security.reauth import reauthenticate
from ..security.uploads import storage_used

logger = logging.getLogger(__name__)

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.route("/", methods=["GET", "POST"])
@login_required
def profile():
    form = ProfileForm(obj=current_user)

    if form.validate_on_submit():
        incoming_email = form.email.data

        # ASVS 5.0.0-7.5.1 - full re-authentication before an account
        # attribute that can affect authentication changes.
        #
        # Email does not currently unlock anything: there is no mail server
        # and no reset flow (D-12), so today this is a guard on a field that
        # is only a label. It is here because the day that stops being true is
        # the day nobody remembers to add it - a recovery address added later
        # would silently become a credential that a borrowed session could
        # rewrite in one POST.
        #
        # Only on a change. Re-typing a password to edit a display name is the
        # kind of friction that teaches people to keep the password in the
        # clipboard.
        if incoming_email != current_user.email:
            if not reauthenticate(
                form.current_password.data,
                action=AuditAction.EMAIL_CHANGE_DENIED, detail="password not confirmed",
            ):
                form.current_password.errors.append(
                    "Enter your current password to change the email address."
                )
                return render_template(
                    "account/profile.html", form=form, **_profile_context()
                )

            record_audit(
                action=AuditAction.EMAIL_CHANGED, object_type="user",
                object_id=str(current_user.id),
            )

        # Field by field from a validated form, never **request.form - the
        # same rule as everywhere else, and the reason a posted `is_active`
        # or `session_version` has nothing to bind to (T-10).
        current_user.display_name = form.display_name.data
        current_user.email = incoming_email
        current_user.timezone = form.timezone.data

        record_audit(
            action=AuditAction.PROFILE_UPDATED, object_type="user",
            object_id=str(current_user.id),
        )
        db.session.commit()
        flash("Profile saved.", "success")
        return redirect(url_for("account.profile"))

    return render_template("account/profile.html", form=form, **_profile_context())


def _profile_context() -> dict:
    """Everything the profile page needs besides the form it was posted with.

    Extracted so the re-authentication failure path re-renders the whole page
    rather than a version of it missing the session list and the counters.
    """
    # Keys are suffixed rather than named "items"/"locations".
    #
    # In Jinja, `counts.items` resolves to dict.items - the built-in method,
    # not the key - because attribute access is tried before subscript. The
    # template then renders a bound method instead of a number, and does so
    # silently: no error, just a missing figure nobody notices. Names that
    # cannot collide remove the trap rather than relying on everyone
    # remembering it.
    counts = {
        "location_count": db.session.scalar(
            select(func.count()).select_from(Location)
            .where(Location.workspace_id == current_workspace_id())
        ),
        "item_count": db.session.scalar(
            select(func.count()).select_from(Item)
            .where(Item.workspace_id == current_workspace_id())
        ),
        "file_count": db.session.scalar(
            select(func.count()).select_from(Attachment)
            .where(Attachment.workspace_id == current_workspace_id())
        ),
        "event_count": db.session.scalar(
            select(func.count()).select_from(AuditLog)
            .where(AuditLog.actor_user_id == current_user.id)
        ),
    }

    recent = db.session.execute(
        select(AuditLog)
        .where(AuditLog.actor_user_id == current_user.id)
        .order_by(AuditLog.created_at.desc())
        .limit(10)
    ).scalars().all()

    # ASVS 3.3.4 — you cannot revoke what you cannot enumerate.
    sessions = db.session.execute(
        UserSession.live_for(current_user).order_by(UserSession.last_seen_at.desc())
    ).scalars().all()

    from ..blueprints.auth import SESSION_ID_KEY

    return dict(
        sessions=sessions,
        current_session_id=flask_session.get(SESSION_ID_KEY),
        revoke_form=RevokeSessionForm(),
        password_form=ChangePasswordForm(),
        counts=counts,
        chain_head=chain_head_hash(),
        storage={
            "used": storage_used(current_user.id),
            "quota": v.STORAGE_QUOTA_BYTES,
        },
        recent=[(e, audit_label(e.action)) for e in recent],
        build=build_info(),
    )




@bp.route("/sessions/revoke", methods=["POST"])
@login_required
def revoke_session():
    """End one session, or every other session.

    Requires the password (ASVS 3.3.4). Sessions are scoped to the signed-in
    user in the WHERE clause, so another account's session id matches nothing.
    """
    from ..blueprints.auth import SESSION_ID_KEY

    form = RevokeSessionForm()
    if not form.validate_on_submit():
        flash("That request could not be verified.", "error")
        return redirect(url_for("account.profile"))

    if not reauthenticate(form.password.data, action=AuditAction.SESSION_REVOKE_FAILED):
        flash("That password was not correct.", "error")
        return redirect(url_for("account.profile"))

    target = (form.session_id.data or "").strip()
    this_session = flask_session.get(SESSION_ID_KEY)

    if target == "others":
        # Everything except the device being used to ask.
        ended = end_sessions(
            current_user, action=AuditAction.SESSION_REVOKED,
            keep=coerce_uuid(this_session) if this_session else None,
        )
    else:
        parsed = coerce_uuid(target)
        if parsed is None:
            flash("That session was not found.", "error")
            return redirect(url_for("account.profile"))
        ended = end_sessions(current_user, action=AuditAction.SESSION_REVOKED, only=parsed)
    db.session.commit()

    if target != "others" and str(this_session) == target:
        flash("That was this device — you have been signed out.", "info")
        return redirect(url_for("main.index"))

    flash(f"Ended {ended} session{'s' if ended != 1 else ''}.", "success")
    return redirect(url_for("account.profile"))


@bp.route("/activity")
@login_required
def activity():
    """Paged activity feed, filterable by action."""
    # The registry is the allowlist, and the dropdown offers only the registry
    # actions this user has rows for - so every option offered is one that
    # filters (#110). A value outside the registry is dropped rather than
    # queried; an old row with an action the code no longer emits still shows in
    # the unfiltered feed, it just is not a filter choice.
    present = db.session.execute(
        select(AuditLog.action)
        .where(AuditLog.actor_user_id == current_user.id)
        .group_by(AuditLog.action)
        .order_by(AuditLog.action)
    ).scalars().all()

    action = request.args.get("action") or ""
    if not AuditAction.known(action):
        action = ""

    query = select(AuditLog).where(AuditLog.actor_user_id == current_user.id)
    if action:
        query = query.where(AuditLog.action == action)

    # The scoping predicate is in the statement handed over: paginate counts and
    # slices it, and does not change who may see what. A ?page= that is not a
    # number, or is below 1, is read as page 1; one past the end is an empty page.
    pagination = db.paginate(
        query.order_by(AuditLog.created_at.desc()),
        per_page=v.ACTIVITY_PAGE_SIZE,
        max_per_page=v.ACTIVITY_PAGE_SIZE,
        error_out=False,
    )

    return render_template(
        "account/activity.html",
        entries=[(e, audit_label(e.action)) for e in pagination.items],
        pagination=pagination,
        action=action,
        actions=[(a, audit_label(a)) for a in present if AuditAction.known(a)],
    )


#: Characters that make a spreadsheet treat a cell as a formula.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value) -> str:
    """Neutralise CSV formula injection.

    A cell beginning with =, +, - or @ is executed as a formula when the file
    is opened in Excel, LibreOffice or Sheets. Since audit rows contain
    user-supplied text - location names, upload filenames - an export is a
    path from "attacker types a location name" to "code runs on the machine of
    whoever opens the export", without the application ever being exploited
    itself.

    Prefixing with a single quote makes the spreadsheet treat it as text. The
    quote is visible in the cell, which is the correct tradeoff: a slightly
    ugly export beats a live formula.
    """
    text = "" if value is None else str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


@bp.route("/activity.csv")
@login_required
def export_csv():
    """Export this account's audit trail.

    Scoped by actor_user_id in the WHERE clause and capped in row count.
    """
    rows = db.session.execute(
        select(AuditLog)
        .where(AuditLog.actor_user_id == current_user.id)
        .order_by(AuditLog.created_at.desc())
        .limit(v.AUDIT_EXPORT_MAX_ROWS)
    ).scalars().all()

    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL)
    writer.writerow(
        ["timestamp_utc", "actor", "action", "description", "object_type",
         "object_id", "detail", "ip"]
    )
    for entry in rows:
        writer.writerow([
            _csv_safe(entry.created_at.isoformat()),
            _csv_safe(current_user.username),
            _csv_safe(entry.action),
            _csv_safe(audit_label(entry.action)),
            _csv_safe(entry.object_type),
            _csv_safe(entry.object_id),
            _csv_safe(entry.detail),
            _csv_safe(entry.ip),
        ])

    record_audit(
        action=AuditAction.AUDIT_EXPORTED, object_type="user",
        object_id=str(current_user.id), detail=f"{len(rows)} rows", commit=True,
    )

    response = Response(buffer.getvalue(), mimetype="text/csv")
    # Always a download, never rendered inline, and nosniff so a browser
    # cannot decide the text "looks like" HTML (T-12).
    response.headers["Content-Disposition"] = (
        'attachment; filename="doom-activity.csv"'
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "private, no-store"
    return response


# ---------------------------------------------------------------------------
# Second factor (ASVS 5.0.0-6.3.3, 7.4.3, 7.5.1)
# ---------------------------------------------------------------------------

@bp.route("/two-factor", methods=["GET"])
@login_required
def two_factor():
    """The enrolment page, in whichever of its three states applies."""
    pending = bool(current_user.totp_secret) and not current_user.has_totp
    uri = None
    if pending:
        uri = totp.provisioning_uri(
            current_user.totp_secret,
            account=current_user.username,
            issuer=_issuer(),
        )

    return render_template(
        "account/two_factor.html",
        enrol_form=TotpEnrolForm(),
        confirm_form=TotpConfirmForm(),
        disable_form=TotpDisableForm(),
        pending=pending,
        secret=current_user.totp_secret if pending else None,
        qr=qr_data_uri(uri) if uri else None,
        otpauth_uri=uri,
        remaining=mfa.remaining(current_user) if current_user.has_totp else 0,
    )


def _issuer() -> str:
    """What the authenticator shows above the code.

    Taken from the configured public base URL rather than the request host, for
    the same reason every generated label is (T-14): a Host header must not be
    able to decide what a user's authenticator calls this account.
    """
    from urllib.parse import urlparse

    host = urlparse(current_app.config["PUBLIC_BASE_URL"]).hostname or "DOOM"
    return f"DOOM ({host})"


@bp.route("/two-factor/begin", methods=["POST"])
@login_required
def two_factor_begin():
    """Generate a pending secret, after re-authentication.

    The password is required because enrolling a factor is a change to how the
    account authenticates: an attacker holding a borrowed session who can enrol
    their own authenticator owns the account even after the password is
    changed (ASVS 5.0.0-7.5.1).
    """
    form = TotpEnrolForm()
    if not form.validate_on_submit():
        flash("That request could not be verified.", "error")
        return redirect(url_for("account.two_factor"))

    if not reauthenticate(
        form.current_password.data,
        action=AuditAction.TOTP_ENROL_DENIED, detail="password not confirmed",
    ):
        flash("That is not your current password.", "error")
        return redirect(url_for("account.two_factor"))

    # Overwrites any previous pending secret: starting again means starting
    # again, and a half-scanned QR code from ten minutes ago is not a factor.
    current_user.totp_secret = totp.new_secret()
    current_user.totp_confirmed_at = None
    current_user.totp_last_step = None
    record_audit(
        action=AuditAction.TOTP_ENROLMENT_STARTED, object_type="user",
        object_id=str(current_user.id),
    )
    db.session.commit()
    return redirect(url_for("account.two_factor"))


@bp.route("/two-factor/confirm", methods=["POST"])
@login_required
def two_factor_confirm():
    """Turn the pending secret into a required factor, once it has been proven."""
    form = TotpConfirmForm()
    if not form.validate_on_submit() or not current_user.totp_secret:
        flash("That request could not be verified.", "error")
        return redirect(url_for("account.two_factor"))

    if current_user.has_totp:
        flash("Two-factor sign-in is already on.", "info")
        return redirect(url_for("account.two_factor"))

    step = totp.verify(current_user.totp_secret, form.code.data or "")
    if step is None:
        record_audit(
            action=AuditAction.TOTP_CONFIRM_FAILED, object_type="user",
            object_id=str(current_user.id), commit=True,
        )
        flash(
            "That code was not accepted. Check your phone's clock is correct "
            "and try the next code.", "error",
        )
        return redirect(url_for("account.two_factor"))

    current_user.totp_confirmed_at = utcnow()
    current_user.totp_last_step = step
    codes = mfa.issue(current_user)

    # ASVS 5.0.0-7.4.3: the option, not the imposition. Offered because a
    # factor being added is exactly when somebody who fears a stolen session
    # wants the other devices gone; optional because forcing it on a person who
    # is simply improving their security punishes them for it.
    if form.sign_out_others.data:
        _sign_out_other_sessions()

    record_audit(
        action=AuditAction.TOTP_ENABLED, object_type="user", object_id=str(current_user.id),
        detail=f"{len(codes)} recovery codes issued",
    )
    db.session.commit()

    # Shown once. They are not recoverable from the database afterwards.
    return render_template("account/recovery_codes.html", codes=codes, fresh=True)


@bp.route("/two-factor/recovery-codes", methods=["POST"])
@login_required
def regenerate_recovery_codes():
    """Replace the set. Re-authenticated, like every other factor change."""
    form = TotpEnrolForm()
    if not form.validate_on_submit() or not current_user.has_totp:
        flash("That request could not be verified.", "error")
        return redirect(url_for("account.two_factor"))

    # The denial row is new (#104): every other re-authentication refusal in
    # this module left one, and this was the only one that did not.
    if not reauthenticate(
        form.current_password.data,
        action=AuditAction.RECOVERY_CODES_REGENERATE_DENIED, detail="password not confirmed",
    ):
        flash("That is not your current password.", "error")
        return redirect(url_for("account.two_factor"))

    codes = mfa.issue(current_user)
    record_audit(
        action=AuditAction.RECOVERY_CODES_REGENERATED, object_type="user",
        object_id=str(current_user.id), detail="previous set invalidated",
    )
    db.session.commit()
    return render_template("account/recovery_codes.html", codes=codes, fresh=False)


@bp.route("/two-factor/disable", methods=["POST"])
@login_required
def two_factor_disable():
    """Remove the factor - and require both factors to do it."""
    form = TotpDisableForm()
    if not form.validate_on_submit() or not current_user.has_totp:
        flash("That request could not be verified.", "error")
        return redirect(url_for("account.two_factor"))

    step = totp.verify(
        current_user.totp_secret, form.code.data or "",
        last_step=current_user.totp_last_step,
    )

    if not reauthenticate(
        form.current_password.data,
        action=AuditAction.TOTP_DISABLE_DENIED, detail="password or code not accepted",
        also=step is not None,
    ):
        flash(
            "That did not match. Check your password and the current code from "
            "your authenticator app, and try again.",
            "error",
        )
        return redirect(url_for("account.two_factor"))

    current_user.totp_secret = None
    current_user.totp_confirmed_at = None
    current_user.totp_last_step = None
    for code in list(current_user.recovery_codes):
        db.session.delete(code)

    record_audit(
        action=AuditAction.TOTP_DISABLED, object_type="user",
        object_id=str(current_user.id), detail="recovery codes destroyed",
    )
    db.session.commit()
    flash("Two-factor sign-in is off. Your recovery codes no longer work.", "info")
    return redirect(url_for("account.two_factor"))


def _sign_out_other_sessions() -> None:
    """End every session for this account except the one making the request."""
    from ..blueprints.auth import SESSION_ID_KEY

    mine = flask_session.get(SESSION_ID_KEY)
    end_sessions(
        current_user, action=AuditAction.OTHER_SESSIONS_ENDED,
        keep=coerce_uuid(mine) if mine else None, audit_empty=False,
    )


@bp.route("/delete", methods=["GET", "POST"])
@login_required
def delete():
    """Delete this account: erase the identity, keep the history (#304, D-73).

    A page first, because this cannot be undone: it says what goes (the workspaces
    where this person is the only member, with their data), what stays (everything
    they added to a workspace that has other people in it, and the audit trail), and
    asks for the password again (CONTROL-7.5.3). While the person is the only owner of
    a workspace that has other members the page says so and offers nothing to press:
    someone else has to be made an owner first.
    """
    plan = plan_for(current_user)

    if request.method == "GET":
        if plan.blocked:
            return render_template("account/delete_blocked.html", blocked=plan.blocked)
        return render_template("account/delete.html", plan=plan, form=StepUpForm())

    form = StepUpForm()
    again = redirect(url_for("account.delete"))
    if not form.validate_on_submit():
        flash("Enter your password to delete the account. Nothing was changed.", "error")
        return again
    if not reauthenticate(form.current_password.data, action=AuditAction.ACCOUNT_DELETE_DENIED):
        flash("That is not your password. Nothing was changed.", "error")
        return again

    try:
        delete_account(current_user._get_current_object(), how="by the person")
    except AccountBlocked:
        db.session.rollback()
        flash("You are the only owner of a workspace that has other members. Nothing was changed.", "error")
        return again

    logout_user()
    flask_session.clear()
    flash("Your account was deleted. What you added to shared workspaces stays with them.", "info")
    return redirect(url_for("auth.login"))
