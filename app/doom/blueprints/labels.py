"""QR codes, short codes, and printable label sheets.

A label is a permanent identifier for a node, bound to identity rather than to
contents or position.  A tote's label stays correct when the tote is refilled,
emptied, or carried to another building; an item's label stays correct when it
moves shelves.  Tags are therefore written once and never rewritten - what
changes is the page the URL resolves to, not the label.

The one thing that would invalidate printed labels is a change of base URL,
which is why every sheet also prints a short human-readable code.  A bin stays
findable by typing eight characters even if the domain moves.
"""

from __future__ import annotations

import base64
import io
import logging
import uuid
from datetime import timedelta

import qrcode
from urllib.parse import urlsplit

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from qrcode.constants import ERROR_CORRECT_M
from sqlalchemy import select

from ..audit_labels import AuditAction
from .. import nodes
from .. import validation as v
from ..extensions import db
from ..forms import ConfirmForm, StepUpForm, ShareForm
from ..models import Item, Location, new_share_token, new_short_code, utcnow
from ..security.audit import record_audit
from ..security.authz import get_owned_or_404
from ..security.passwords import hash_share_pin
from ..security.reauth import reauthenticate
from ..security.redirects import is_safe_redirect, safe_referrer_path

logger = logging.getLogger(__name__)

bp = Blueprint("labels", __name__, url_prefix="/labels")

# Labels of each node type on one sheet (D-01). The sheet says what it left off.
SHEET_MAX_PER_TYPE = 60

def share_url(node) -> str:
    """Absolute URL for a node's label.

    Built from the configured PUBLIC_BASE_URL and never from request.host_url
    (T-14). Deriving it from the inbound Host header would let an attacker
    poison generated links, and - far more likely in practice - would bake
    "localhost" into a sheet of physical labels that then has to be reprinted.

    The token goes in the **fragment**, after the '#'. Browsers never put a
    fragment on the wire, so scanning this label sends the server nothing but
    ``GET /t/`` - no capability in the request line, none in the access log,
    none in Referer if the page is later clicked away from (ASVS 14.2.1). The
    unlock page reads it out of the fragment and posts it in a body.
    """
    base = current_app.config["PUBLIC_BASE_URL"].rstrip("/")
    return f"{base}/t/#{node.share_token}"


def _bare_host(netloc: str, scheme: str) -> str:
    """A host with its scheme's default port dropped, so https://x and x:443 compare equal."""
    host = netloc.lower()
    default = {"https": ":443", "http": ":80"}.get(scheme)
    return host[: -len(default)] if default and host.endswith(default) else host


def base_url_notice() -> dict:
    """What the QR codes encode, and whether that is the address in use (#311).

    Every QR code and NFC link is built from PUBLIC_BASE_URL. When the page is being
    read at another address, for example a private network name while the base is a
    public name that is not up yet, every label printed here would be dead for
    everyone, and nothing said so. This only compares names: it makes no request to
    the base (the app does not fetch addresses on a person's behalf), so it cannot
    say whether the base answers, and the notice points at the operator check that does.
    """
    base = urlsplit(current_app.config["PUBLIC_BASE_URL"])
    here = request.host
    return {
        "base": f"{base.scheme}://{base.netloc}",
        "here": here,
        "differs": _bare_host(base.netloc, base.scheme) != _bare_host(here, base.scheme),
    }


def qr_data_uri(payload: str) -> str:
    """Render a QR code as an inline data: URI.

    Inline rather than a separate authenticated endpoint, so the print sheet
    is a single self-contained document that survives Ctrl-P without a burst
    of image requests. The CSP allows img-src data: for exactly this; images
    cannot execute, so it does not weaken script-src.
    """
    code = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,  # ~15% recoverable: labels get scuffed
        box_size=8,
        border=2,
    )
    code.add_data(payload)
    code.make(fit=True)

    image = code.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def ensure_label(node) -> None:
    """Assign a token and short code if the node has none.

    Assignment does not publish anything: visibility stays private until the
    owner explicitly shares. Having a token and being shared are separate
    states, so a label can be printed and stuck on a bin before any decision
    about publishing is made.
    """
    if not node.share_token:
        node.share_token = new_share_token()

    if not node.short_code:
        for _ in range(10):
            candidate = new_short_code()
            clash = db.session.execute(
                select(type(node)).where(type(node).short_code == candidate)
            ).scalar_one_or_none()
            if clash is None:
                node.short_code = candidate
                break
        else:
            logger.error("short_code_allocation_failed")


def _issue_new_token(node) -> None:
    """Replace the token and short code; the old ones resolve to nothing."""
    node.share_token = new_share_token()
    node.short_code = None
    ensure_label(node)


@bp.route("/<node_type>/<uuid:node_id>", methods=["GET", "POST"])
@login_required
def label(node_type: str, node_id: uuid.UUID):
    """Sharing controls and a single printable label for one node."""
    node = nodes.get_node_or_404(node_type, node_id)

    form = ShareForm()

    if form.validate_on_submit():
        if form.retire.data and form.enabled.data:
            # Retiring a link is destructive in the physical world, so it is
            # never inferred from a form that also says "keep sharing".
            flash(
                "Untick \"Share with a scannable link\" to retire the link. "
                "Nothing was saved.",
                "error",
            )
            return redirect(url_for("labels.label", node_type=node_type, node_id=node.id))

        # Turning a link on puts the item or location on the public web: the password is
        # asked again (CONTROL-7.5.3). Editing a PIN or expiry on a link that is already
        # on does not ask.
        if form.enabled.data and not node.is_shared and not reauthenticate(
            form.current_password.data, action=AuditAction.SHARE_ENABLE_DENIED,
        ):
            flash("Enter your password to turn sharing on. Nothing was saved.", "error")
            return redirect(url_for("labels.label", node_type=node_type, node_id=node.id))

        retired = False
        if form.enabled.data:
            ensure_label(node)
            node.visibility = "shared"
            choice = form.expires.data
            if choice == v.SHARE_EXPIRY_NEVER:
                node.share_expires_at = None
            elif choice in v.SHARE_EXPIRY_DAYS:
                node.share_expires_at = utcnow() + timedelta(
                    days=v.SHARE_EXPIRY_DAYS[choice]
                )
            # "keep": leave whatever is set, so editing a PIN does not touch it.
        else:
            node.visibility = "private"
            # Switching sharing off forgets the expiry. Left in place, turning
            # it on again later would resurrect an old end date.
            node.share_expires_at = None
            if form.retire.data:
                # The old URL is gone for good: whoever holds it, and every
                # label or NFC tag that carries it, opens nothing even if
                # sharing is switched on again.
                _issue_new_token(node)
                retired = True

        if form.clear_pin.data:
            node.share_pin_hash = None
        elif form.pin.data:
            node.share_pin_hash = hash_share_pin(form.pin.data)

        record_audit(
            action=AuditAction.SHARE_UPDATED, object_type=node_type, object_id=str(node.id),
            detail=node.visibility + (
                f", expires {node.share_expires_at:%Y-%m-%d %H:%M} UTC"
                if node.share_expires_at else ""
            ),
        )
        if retired:
            record_audit(
                action=AuditAction.SHARE_TOKEN_ROTATED, object_type=node_type,
                object_id=str(node.id), detail="retired when sharing was switched off",
            )
        db.session.commit()
        if retired:
            flash(
                "Sharing is off and the old link is retired. Every label already "
                "printed for it is dead; sharing again uses a new link.",
                "warning",
            )
        else:
            flash("Sharing settings saved.", "success")
        return redirect(url_for("labels.label", node_type=node_type, node_id=node.id))

    if request.method == "GET":
        form.enabled.data = node.is_shared

    # A label can be printed before anything is shared, so a token is minted
    # on first view.
    if not node.share_token:
        ensure_label(node)
        db.session.commit()

    url = share_url(node)
    return render_template(
        "labels/label.html",
        node=node,
        node_type=node_type,
        form=form,
        share_link=url,
        qr=qr_data_uri(url),
        base_notice=base_url_notice(),
    )


@bp.route("/sheet", methods=["GET", "POST"])
@login_required
def sheet():
    """Printable sheet laid out for Avery 5160 (30 labels, 3 x 10).

    Selection comes from repeated location= and item= parameters (item_id= too). Every id
    is resolved through get_owned_or_404, so a sheet can only ever contain
    this user's own nodes regardless of what the query string asks for.
    """
    # GET carries ?location= and ?item=; the items list posts its ticked boxes, which
    # are named item_id because the same boxes feed batch checkout (#303). A POST has
    # passed the CSRF check; either way each id is still looked up as the person's own.
    requested_locations = request.values.getlist("location")
    requested_items = request.values.getlist("item") + request.values.getlist("item_id")
    location_ids = requested_locations[:SHEET_MAX_PER_TYPE]
    item_ids = requested_items[:SHEET_MAX_PER_TYPE]

    labels: list[dict] = []

    for raw_id in location_ids:
        node = get_owned_or_404(Location, raw_id)
        ensure_label(node)
        labels.append({
            "name": node.display_name,
            "subtitle": node.kind,
            "short_code": node.short_code,
            "qr": qr_data_uri(share_url(node)),
            "shared": node.is_shared,
        })

    for raw_id in item_ids:
        node = get_owned_or_404(Item, raw_id)
        ensure_label(node)
        labels.append({
            "name": node.display_name,
            "subtitle": "item",
            "short_code": node.short_code,
            "qr": qr_data_uri(share_url(node)),
            "shared": node.is_shared,
        })

    db.session.commit()

    if not labels:
        flash("Select at least one location or item to print.", "info")
        return redirect(url_for("locations.index"))

    # Send the user back where they came from rather than always to the
    # location list - the sheet is reachable from a location, an item, or a
    # label page. The referrer is validated against PUBLIC_BASE_URL and
    # reduced to a relative path before use. Turning sharing on from the sheet
    # reloads it, which would make the referrer the sheet itself, so that route
    # hands the original address back as ?back= (same allowlist as any next).
    back = request.values.get("back")
    return render_template(
        "labels/sheet.html", labels=labels,
        back_url=back if is_safe_redirect(back) else safe_referrer_path(),
        base_notice=base_url_notice(),
        private_names=[label["name"] for label in labels if not label["shared"]],
        # What the "turn sharing on" form posts back: the same picks, each one
        # looked up as the person's own again when it is used.
        picked={
            "location": [str(i) for i in location_ids],
            "item": [str(i) for i in item_ids],
        },
        share_form=StepUpForm(),
        node_types=(
            ("location", len(location_ids), len(requested_locations)),
            ("item", len(item_ids), len(requested_items)),
        ),
    )


@bp.route("/sheet/share", methods=["POST"])
@login_required
def share_sheet():
    """Turn sharing on for the labels on a sheet that are not shared yet.

    The sheet warns that unshared labels lead nowhere for anyone but a signed-in member,
    and used to send the person to each node's own page to fix that. This does it for
    the ones on the sheet in one step, with the same safeguards as the single switch:
    the password is asked again (CONTROL-7.5.3), every id is looked up as the person's
    own, and each node gets its own audit row. No PIN and no expiry are set; those stay
    on the node's own Label & sharing page. Nodes already shared are left exactly as
    they are, so their PIN and expiry survive.
    """
    form = StepUpForm()
    locations = request.form.getlist("location")[:SHEET_MAX_PER_TYPE]
    items = request.form.getlist("item")[:SHEET_MAX_PER_TYPE]
    back = request.form.get("back")
    back_to = redirect(url_for(
        "labels.sheet", location=locations, item=items,
        **({"back": back} if is_safe_redirect(back) else {}),
    ))

    if not (locations or items):
        flash("Nothing was picked, so nothing was changed.", "info")
        return redirect(url_for("locations.index"))
    if not form.validate_on_submit():
        flash("Enter your password to turn sharing on. Nothing was saved.", "error")
        return back_to
    # Resolved before the password is judged or anything is changed: one stranger's id
    # in the list is a 404 for the whole request, as it is on the sheet.
    nodes_picked = (
        [("location", get_owned_or_404(Location, raw)) for raw in locations]
        + [("item", get_owned_or_404(Item, raw)) for raw in items]
    )
    if not reauthenticate(form.current_password.data, action=AuditAction.SHARE_ENABLE_DENIED):
        flash("That is not your password. Nothing was saved.", "error")
        return back_to

    turned_on = 0
    for node_type, node in nodes_picked:
        if node.is_shared:
            continue
        ensure_label(node)
        node.visibility = "shared"
        node.share_expires_at = None
        record_audit(
            action=AuditAction.SHARE_UPDATED, object_type=node_type, object_id=str(node.id),
            detail="shared, from the label sheet",
        )
        turned_on += 1
    db.session.commit()

    if turned_on:
        flash(
            f"Sharing is on for {turned_on} label{'s' if turned_on != 1 else ''}. Anyone "
            "holding the link can open them, with no PIN and no end date. Add either from "
            "a label's own Label & sharing page.",
            "success",
        )
    else:
        flash("Every label on this sheet was already shared.", "info")
    return back_to


@bp.route("/<node_type>/<uuid:node_id>/rotate", methods=["GET", "POST"])
@login_required
def rotate(node_type: str, node_id: uuid.UUID):
    """Issue a new token, invalidating every printed label for this node.

    The revocation path for a leaked URL. Destructive in the physical world -
    existing labels stop resolving - so it is a deliberate POST behind a CSRF
    token, never something that can happen by following a link. The GET only
    shows what will stop working (#211).
    """
    node = nodes.get_node_or_404(node_type, node_id)

    if request.method == "GET":
        name = getattr(node, "display_name", None) or node.name
        return render_template(
            "confirm.html", form=StepUpForm(), ask_password=True,
            verb="Issue a new link for", subject=name,
            consequences=[
                f"The current link for {name} stops working immediately.",
                "Every label already printed or NFC tag already written for it "
                "stops working too, and will need to be replaced.",
                "This cannot be undone.",
            ],
            action=url_for("labels.rotate", node_type=node_type, node_id=node.id),
            confirm_label="Issue a new link",
            cancel_url=url_for("labels.label", node_type=node_type, node_id=node.id),
        )

    form = StepUpForm()
    again = redirect(url_for("labels.rotate", node_type=node_type, node_id=node.id))
    if not form.validate_on_submit():
        flash("Enter your password to issue a new link.", "error")
        return again
    if not reauthenticate(form.current_password.data, action=AuditAction.SHARE_ROTATE_DENIED):
        flash("That is not your password. Nothing was changed.", "error")
        return again

    _issue_new_token(node)

    record_audit(
        action=AuditAction.SHARE_TOKEN_ROTATED, object_type=node_type, object_id=str(node.id)
    )
    db.session.commit()

    flash("New link issued. Every previously printed label for this node is now dead.", "warning")
    return redirect(url_for("labels.label", node_type=node_type, node_id=node.id))
