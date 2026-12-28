"""Error handling.

The user gets a plain sentence and a correlation ID.  The server gets the
stack trace, the request, and the exception type.

That split is the whole control (T-23).  A default Flask traceback page
discloses the file layout, fragments of source, local variables, and often
configuration; a database error discloses table and column names, which is a
free schema map for anyone probing for injection.  Neither ever reaches the
browser, and the correlation ID means nothing is lost operationally - the user
quotes twelve characters and the operator finds the exact event.
"""

from __future__ import annotations

import logging
import time

from flask import Flask, flash, g, jsonify, redirect, render_template, request, url_for
from flask_login import current_user
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from .. import telemetry
from ..extensions import db, limiter
from ..forms import SwitchWorkspaceForm
from ..security.redirects import safe_referrer_path

logger = logging.getLogger(__name__)

#: Messages are generic on purpose.  "No such user" versus "wrong password",
#: or "item 41 not found" versus "forbidden", are both small oracles.
_MESSAGES = {
    400: ("Bad request", "That request could not be understood."),
    401: ("Sign in required", "You need to sign in to view this."),
    403: ("Not allowed", "You do not have permission to do that."),
    404: ("Not found", "There is nothing here."),
    405: ("Not allowed", "That method is not supported on this page."),
    413: ("File too large", "That upload exceeds the size limit."),
    429: ("Too many requests", "Slow down and try again shortly."),
    500: ("Something went wrong", "The error has been logged."),
    503: ("Temporarily unavailable", "A required service is not responding."),
}


def _wait_phrase(seconds: float) -> str:
    """How long until a limit resets, in words a person can plan around."""
    seconds = max(1, int(seconds))
    if seconds < 90:
        return f"{seconds} second{'s' if seconds != 1 else ''}"
    minutes = -(-seconds // 60)
    return f"about {minutes} minute{'s' if minutes != 1 else ''}"


def _rate_limit_message() -> tuple[str, str] | None:
    """The 429 page with the wait on it, or None when the limiter cannot say (#301).

    The limit is per address, so the page also says that: on a shared address
    someone else's mistakes can be the reason.
    """
    try:
        reset_at = limiter.current_limit.reset_at
    except Exception:
        return None
    if not reset_at:
        return None
    wait = reset_at - time.time()
    if wait <= 0:
        return None
    return (
        "Too many requests",
        f"Try again in {_wait_phrase(wait)}. The limit counts attempts from "
        "your network address, so on a shared connection it can be someone "
        "else's attempts.",
    )


def _other_workspace_offer() -> dict | None:
    """For a 404 on an item or place that lives in another workspace the person belongs to (#301).

    A label scan already switches a member to the right workspace; an ordinary link did not,
    and said nothing. This answers only for a signed-in member of the workspace that holds
    the thing, so the page for anyone else is exactly the 404 they get for an id that does
    not exist. One query runs whether or not the id exists, and it only returns a row when
    the person is an unlocked member of the workspace that owns it, so nothing about a
    stranger's data can leak through whether the extra block appears. A GET only: switching
    is a separate, explicit POST.
    """
    from sqlalchemy import select

    from ..models import Item, Location, Workspace, WorkspaceMember
    from ..workspaces import current_workspace_id

    if request.method != "GET" or not current_user.is_authenticated:
        return None
    args = request.view_args or {}
    if "item_id" in args:
        model, node_id = Item, args["item_id"]
    elif "location_id" in args:
        model, node_id = Location, args["location_id"]
    else:
        return None
    try:
        row = db.session.execute(
            select(Workspace.id, Workspace.name)
            .join(WorkspaceMember, WorkspaceMember.workspace_id == Workspace.id)
            .where(
                WorkspaceMember.user_id == current_user.id,
                WorkspaceMember.locked_at.is_(None),
                Workspace.id == select(model.workspace_id).where(model.id == node_id).scalar_subquery(),
            )
        ).first()
        if row is None or row.id == current_workspace_id():
            return None
    except Exception:
        _rollback_session()
        return None
    return {"id": str(row.id), "name": row.name, "next": request.full_path.rstrip("?")}


def _wants_json() -> bool:
    return request.accept_mimetypes.best == "application/json" or request.path.startswith("/api/")


#: Last-resort page, built without touching Jinja.
#:
#: An error handler that can itself raise is a real failure mode: if template
#: rendering is what broke, calling render_template again either loops or
#: escapes to the framework's default handler, and the carefully generic page
#: is replaced by whatever the framework felt like emitting.  This fallback
#: uses no templates, no context processors and no database, so there is
#: always something safe to return.
_FALLBACK_HTML = (
    "<!doctype html><html lang=en><head><meta charset=utf-8>"
    "<title>{status}</title></head><body>"
    "<h1>{title}</h1><p>{detail}</p>{reference}</body></html>"
)


def _rollback_session() -> None:
    """Make the session usable again before a server-error page is rendered.

    After a failed flush the session refuses every query until it is rolled
    back, including the one the layout makes to show who is signed in, so the
    page would otherwise always be the bare fallback (#119).  A rollback that
    fails is logged and ignored: it must not cost the user the page.
    """
    try:
        db.session.rollback()
    except Exception:
        logger.exception("error_rollback_failed")


def _render(
    status: int,
    correlation_id: str | None = None,
    *,
    message: tuple[str, str] | None = None,
    back_url: str | None = None,
    back_label: str | None = None,
    switch_offer: dict | None = None,
):
    title, detail = message or _MESSAGES.get(status, _MESSAGES[500])

    if _wants_json():
        body = {"error": title, "detail": detail}
        if correlation_id:
            body["reference"] = correlation_id
        return jsonify(body), status

    try:
        return (
            render_template(
                "error.html",
                status=status,
                title=title,
                detail=detail,
                correlation_id=correlation_id,
                back_url=back_url,
                back_label=back_label,
                switch_offer=switch_offer,
                switch_form=SwitchWorkspaceForm(
                    workspace_id=switch_offer["id"], next=switch_offer["next"],
                ) if switch_offer else None,
            ),
            status,
        )
    except Exception:
        logger.exception("error_template_failed")
        reference = (
            f"<p>Error reference <code>{correlation_id}</code></p>"
            if correlation_id
            else ""
        )
        # Values are ours, not the user's - no injection surface in this format.
        return (
            _FALLBACK_HTML.format(
                status=status, title=title, detail=detail, reference=reference
            ),
            status,
            {"Content-Type": "text/html; charset=utf-8"},
        )


#: Shown when a signed-in person sends a form whose token no longer matches,
#: usually a tab left open across a sign-out and sign-in elsewhere.
_STALE_FORM = (
    "Form expired",
    "That form was opened before your last sign-in, so it was not sent. "
    "Open it again and re-enter what you typed.",
)


def _handle_csrf_failure(exc: CSRFError):
    """A form whose anti-forgery token is missing or wrong (#214).

    The request is always refused: the view never runs, because CSRFProtect
    raised this in before_request. What changes is what the person is told.
    The usual cause is an ended session (the 12-hour cookie expired, or was
    cleared), and the generic "could not be understood" page gave them no way
    to tell that from a fault, so they are sent to sign in and brought back to
    the page the form was on.

    The return address comes from the Referer, checked against
    PUBLIC_BASE_URL and the same redirect allowlist as every other ``next``
    (T-26), never from the form body, which is exactly what failed the check.
    """
    logger.info(
        "client_error",
        extra={"extra_fields": {
            "status": 400,
            "name": "CSRFError",
            "reason": str(exc.description)[:300],
        }},
    )

    if _wants_json():
        return _render(400)

    back = safe_referrer_path("locations.index")
    # A sign-in page sent with a stale token gets no "next": it would only
    # bring the person back to the sign-in page they are about to see.
    if request.blueprint == "auth" or back.startswith(url_for("auth.login")):
        back = None

    if current_user.is_authenticated:
        return _render(400, message=_STALE_FORM, back_url=back)

    flash("Your session ended, so that was not saved. Sign in to carry on.", "info")
    return redirect(url_for("auth.login", next=back) if back else url_for("auth.login"), 303)


def init_app(app: Flask) -> None:

    # Registered for the subclass so it wins over the HTTPException handler.
    app.register_error_handler(CSRFError, _handle_csrf_failure)

    @app.errorhandler(HTTPException)
    def handle_http_exception(exc: HTTPException):
        """Normalise every raised HTTP error into our own page.

        Werkzeug's stock descriptions occasionally name the offending
        parameter or path; ours never do.
        """
        status = exc.code or 500
        if status >= 500:
            correlation_id = getattr(g, "correlation_id", None)
            logger.error(
                "http_exception",
                extra={"extra_fields": {"status": status, "name": exc.name}},
                exc_info=exc,
            )
            telemetry.report_exception(exc)
            _rollback_session()
            return _render(status, correlation_id)

        # Client errors are logged with their reason but never shown one.
        # Without this a 400 is indistinguishable from any other 400 when
        # something is misconfigured, and the operator has nothing to work
        # from. The description stays server-side; the user still gets the
        # generic page (T-23).
        logger.info(
            "client_error",
            extra={"extra_fields": {
                "status": status,
                "name": exc.name,
                "reason": str(exc.description)[:300],
            }},
        )
        if status == 403 and not _wants_json():
            # Back to the page the refused form was on, not only to the start page (#296).
            back = safe_referrer_path("main.index")
            if back != request.full_path.rstrip("?") and back != request.path:
                return _render(status, back_url=back, back_label="Go back")
        if status == 404 and not _wants_json():
            offer = _other_workspace_offer()
            if offer:
                return _render(404, switch_offer=offer, message=(
                    "In another workspace",
                    f"That is in your other workspace, {offer['name']}. Switch to it to open it.",
                ))
        return _render(status, message=_rate_limit_message() if status == 429 else None)

    @app.errorhandler(Exception)
    def handle_unexpected(exc: Exception):
        """Catch-all for anything not already an HTTPException.

        This is where a DB error, a None dereference, or a library bug lands.
        The full trace goes to the log against the correlation ID; the browser
        gets a generic 500 that reveals nothing about why.
        """
        correlation_id = getattr(g, "correlation_id", None)
        logger.exception(
            "unhandled_exception",
            extra={"extra_fields": {"type": type(exc).__name__}},
        )
        telemetry.report_exception(exc)
        _rollback_session()
        return _render(500, correlation_id)
