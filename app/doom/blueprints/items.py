"""Items, and the movement ledger the project is named after."""

from __future__ import annotations

import logging
import uuid

from flask import (
    Blueprint, abort, current_app, flash, jsonify, redirect, render_template,
    request, url_for,
)
from flask_login import current_user, login_required
from werkzeug.exceptions import NotFound
from sqlalchemy import func, or_, select

from ..audit_labels import AuditAction
from .. import checkout_ops, item_identity, movements, validation as v
from ..capped import dropped_notice, fetch_capped
from .. import trash
from ..extensions import db, limiter
from ..forms import (
    CheckoutForm,
    QuickCaptureForm,
    QuickCheckoutForm,
    ConfirmForm,
    DocLinkForm,
    ItemForm,
    MoveItemForm,
    QuantityAdjustForm,
    ReturnForm,
    SearchForm,
    StepUpForm,
)
from ..location_tree import LocationTree
from ..models import Attachment, Checkout, DocLink, Item, Location, utcnow
from ..workspaces import current_workspace_id
from ..security.audit import record_audit
from ..security.redirects import is_safe_redirect
from ..security.reauth import reauthenticate
from ..security.authz import (
    get_owned_for_update,
    get_owned_or_404,
    owned_query,
)
from ..security.lookup import LookupUnavailable, lookup_barcode
from ..security.uploads import UploadRejected, store_upload
from ..timeline import item_timeline

logger = logging.getLogger(__name__)

bp = Blueprint("items", __name__, url_prefix="/items")

# Caps for this view (D-01). The page says when either one cuts something off.
ITEMS_LIST_LIMIT = 200
QUICK_CAPTURE_MAX_FILES = v.UPLOAD_REQUEST_MAX_FILES


def _location_choices(
    include_unassigned: bool = True, exclude: uuid.UUID | None = None,
) -> list[tuple]:
    """Every location this user owns, labelled with its path.

    Previously this filtered on a hardcoded set of "item-bearing" kinds, which
    meant anyone who had created a site and a zone but no bin saw an empty
    dropdown with nothing on screen explaining why. Any location can hold
    items - a pallet stands in a bay, a vehicle sits in a yard.

    Labels carry the ancestor path because two shelves called "Shelf 1" in
    different buildings are otherwise indistinguishable at the moment of
    choosing. The path is safe to show here: this is the owner's own view, not
    a public one.
    """
    tree = LocationTree.load(current_user.id)
    rows = [r for r in tree.ordered() if r.id != exclude]

    def option(r):
        return (
            str(r.id),
            f"{tree.path_label(r.id)}  ({v.LOCATION_KIND_LABELS.get(r.kind, r.kind)})",
        )

    choices = [("", "- unassigned -")] if include_unassigned else []

    # Recently used destinations first.
    #
    # The fix for "filing is hard" is fewer decisions, not encouragement: most
    # filing goes somewhere used minutes ago, and that should be one click
    # rather than a scroll through a tree. Read from the movement ledger, which
    # knows what counts as putting an Item somewhere (D-45).
    recent = [
        tree.get(location_id)
        for location_id in movements.recent_destinations(
            current_user.id, v.RECENT_LOCATION_COUNT
        )
        if tree.get(location_id) is not None and location_id != exclude
    ]

    if recent:
        choices.extend(option(r) for r in recent)
        # A disabled separator, so the repeat below is obviously a full list
        # rather than duplicates. Disabled for real: as a plain option its
        # empty value meant "unassigned", so choosing it unfiled the item (#210).
        choices.append(("", "- all locations -", {"disabled": True}))

    choices.extend(option(r) for r in rows)
    return choices


def _owned_location(tree: LocationTree, raw: str | None) -> Location | None:
    """One of the current user's locations by id, or None for anything else."""
    if not raw:
        return None
    try:
        return tree.get(uuid.UUID(raw))
    except ValueError:
        return None


def _just_added(tree: LocationTree):
    """The item the last Add item made, for the links under the confirmation (#305).

    ``?added=<id>`` is only a pointer: the item is looked up inside the person's own
    workspace like any other, and an id that is not theirs, not an id, or an item since
    trashed shows nothing instead of an error.
    """
    try:
        wanted = uuid.UUID(request.args.get("added", ""))
    except ValueError:
        return None
    item = db.session.execute(
        owned_query(Item).where(Item.id == wanted, Item.deleted_at.is_(None))
    ).scalar_one_or_none()
    if item is None:
        return None
    where = tree.get(item.location_id) if item.location_id else None
    return {
        "item": item,
        "location": where,
        "location_path": tree.path_label(where.id) if where else "",
    }


def _path_labeller(items):
    """``location_id -> "Garage / Shelf 2 / Blue tote"`` for a list of items.

    Two totes with the same name in different buildings are the question this
    application exists to answer, so a list shows the whole path, not the last
    part (#215). One query for the owner's tree, whatever the number of rows,
    and none when nothing listed is filed. Owner pages only: the public share
    view never shows an ancestor (T-20).
    """
    if not any(item.location_id for item in items):
        return lambda location_id: ""
    return LocationTree.load(current_user.id).path_label


@bp.route("/")
@login_required
def index():
    form = SearchForm(request.args, meta={"csrf": False})
    query = owned_query(Item)

    if form.q.data:
        # The term goes to the database as a BOUND PARAMETER, never spliced
        # into the SQL, so it is never parsed as SQL (CWE-89). SQLAlchemy also
        # escapes ``%``, ``_`` and ``\`` (``autoescape=True``), so a search for
        # "100%" is a literal search rather than a match-everything scan.
        term = form.q.data.strip()[: v.SEARCH_QUERY_MAX]
        query = query.where(
            or_(
                Item.name.icontains(term, autoescape=True),
                func.coalesce(Item.description, "").icontains(term, autoescape=True),
            )
        )

    # Unassigned items are surfaced here rather than on the locations tree,
    # where they had no meaningful place to sit.
    if request.args.get("unassigned") == "1":
        query = query.where(Item.location_id.is_(None))

    unassigned_count = db.session.scalar(
        select(func.count()).select_from(Item).where(
            Item.workspace_id == current_workspace_id(), Item.location_id.is_(None)
        )
    )

    items, total = fetch_capped(query.order_by(Item.name), ITEMS_LIST_LIMIT)
    return render_template(
        "items/index.html",
        holders=checkout_ops.recent_holders(),
        items=items,
        total=total,
        location_path=_path_labeller(items),
        form=form,
        unassigned_count=unassigned_count,
        showing_unassigned=request.args.get("unassigned") == "1",
    )


@bp.route("/<uuid:item_id>")
@login_required
def detail(item_id: uuid.UUID):
    item = get_owned_or_404(Item, item_id)
    location_trail = (
        LocationTree.load(current_user.id).path(item.location_id)
        if item.location_id else []
    )

    links = db.session.execute(
        select(DocLink).where(DocLink.item_id == item.id)
    ).scalars().all()

    # One chronological history rather than movements alone: creation, edits,
    # uploads, link changes, sharing, and every time a shared link was opened.
    events = item_timeline(item, current_user.id)

    open_checkouts = db.session.execute(
        select(Checkout)
        .where(Checkout.item_id == item.id, Checkout.returned_at.is_(None))
        .order_by(Checkout.checked_out_at)
    ).scalars().all()

    attachments = db.session.execute(
        select(Attachment)
        .where(Attachment.item_id == item.id)
        .order_by(Attachment.created_at)
    ).scalars().all()

    # Without the item's own location: Move preselects the first choice, and
    # that was often where the item already was (#210).
    move_form = MoveItemForm()
    # A first empty choice so that Move never relocates on one tap with a place nobody
    # picked: the menu used to open on the most recent destination (#302).
    move_form.location_id.choices = [("", "Choose where it goes")] + _location_choices(
        include_unassigned=False, exclude=item.location_id
    )

    return render_template(
        "items/detail.html",
        item=item,
        location_trail=location_trail,
        links=links,
        events=events,
        open_checkouts=open_checkouts,
        holders=checkout_ops.recent_holders(),
        attachments=attachments,
        adjust_form=QuantityAdjustForm(),
        move_form=move_form,
        link_form=DocLinkForm(),
        checkout_form=CheckoutForm(),
        return_form=ReturnForm(),
        confirm_form=ConfirmForm(),
    )


@bp.route("/barcode/<barcode>")
@login_required
@limiter.limit(v.LOOKUP_RATE_LIMIT)
def barcode_lookup(barcode: str):
    """Suggest a product name for a scanned barcode.

    Two things happen first, in order, and both matter:

    1. The barcode is validated to the GS1 shape. A value that fails is
       rejected outright — never stored, never sent (T-43).
    2. Any item this user already has with that barcode wins, with **no
       outbound request at all**. Local knowledge beats a third party, and the
       common case costs nothing and leaks nothing.

    Only then, and only if the operator has opted in, is a provider consulted.
    """
    candidate = (barcode or "").strip()
    if not v.BARCODE_RE.match(candidate):
        return jsonify({"error": "Barcodes are 4-40 letters, digits, dots, hyphens or underscores."}), 400

    existing = db.session.execute(
        owned_query(Item).where(Item.barcode == candidate).limit(1)
    ).scalar_one_or_none()
    if existing is not None:
        return jsonify({
            "source": "local",
            "name": existing.display_name,
            "item_url": url_for("items.detail", item_id=existing.id),
        })

    provider = current_app.config.get("BARCODE_LOOKUP_PROVIDER")
    # Only a product barcode (8 to 14 digits) ever leaves this machine. A part number with letters in it
    # is the person's own business: it is matched against their items above and sent nowhere (D-76).
    if not provider or not v.GTIN_RE.match(candidate):
        return jsonify({"source": "none"})

    try:
        suggestion = lookup_barcode(candidate, provider)
    except LookupUnavailable as exc:
        # Recorded so the user can see that something did leave the machine,
        # and what came back (T-42).
        record_audit(
            action=AuditAction.BARCODE_LOOKUP_FAILED, object_type="item",
            detail=f"{provider}: {exc}"[:200], commit=True,
        )
        return jsonify({"source": "none", "note": "Product lookup is unavailable."})

    record_audit(
        action=AuditAction.BARCODE_LOOKUP, object_type="item",
        detail=f"{provider}: {candidate}", commit=True,
    )
    return jsonify({
        "source": "remote",
        "provider": suggestion.provider,
        "name": suggestion.name,
        "brand": suggestion.brand,
    })


@bp.route("/quick", methods=["GET", "POST"])
@login_required
@limiter.limit(v.UPLOAD_RATE_LIMIT, methods=["POST"])
def quick():
    """Add an item with as few decisions as possible: the one Add item form (#342).

    Nothing is required except that the result be identifiable: a name OR a
    photo. That invariant cannot live in the database - the photo is a row in
    ``attachments`` and the name is a column on ``items``, so no single CHECK
    sees both - which makes this the one deliberately application-level rule in
    the schema. ``doom.item_identity`` holds the same rule for the other paths
    (create, edit, removing a photo); this one has to create the Item before its
    photos exist, so it checks for itself.

    Uploads go through the existing ``store_upload()``, so the magic-byte
    sniff, re-encode and EXIF stripping all apply unchanged. There is no second
    ingestion path.
    """
    form = QuickCaptureForm()
    form.location_id.choices = _location_choices()

    # Put-away (#212): ?into=<location> files every capture there until the
    # person stops. Only one of their own locations counts; anything else is
    # ignored and Add item behaves as usual.
    tree = LocationTree.load(current_user.id)
    putaway = _owned_location(tree, request.args.get("into"))
    if putaway is not None and request.method == "GET":
        form.location_id.data = str(putaway.id)

    def page():
        return render_template(
            "items/quick.html", form=form, putaway=putaway,
            putaway_path=tree.path_label(putaway.id) if putaway else "",
            added=_just_added(tree) if request.method == "GET" else None,
        )

    if form.validate_on_submit():
        files = [f for f in request.files.getlist("file") if f and f.filename]
        name = form.name.data

        if not name and not files:
            flash("Add a photo or a name - either is enough.", "error")
            return page()

        # An empty quantity is one. A quantity or a description is the full
        # form's territory, so those Items are CREATED and the history says so;
        # a bare photo or name stays CAPTURED.
        quantity = form.quantity.data if form.quantity.data is not None else 1
        described = bool(form.description.data) or quantity != 1
        try:
            item = movements.capture(
                current_user.id, name=name,
                location_id=form.location_id.data or None,
                quantity=quantity,
                barcode=form.barcode.data or None,
                description=form.description.data,
                kind=movements.Kind.CREATED if described else movements.Kind.CAPTURED,
            ).item
        except movements.MovementRefused as refused:
            db.session.rollback()
            flash(str(refused), "error")
            return page()

        stored = 0
        upload_dir = current_app.config["UPLOAD_DIR"]
        dropped_note = dropped_notice(len(files), QUICK_CAPTURE_MAX_FILES)
        for storage in files[:QUICK_CAPTURE_MAX_FILES]:
            try:
                result = store_upload(
                    storage, upload_dir, owner_id=current_user.id,
                    clamd_host=current_app.config["CLAMD_HOST"],
                    clamd_port=current_app.config["CLAMD_PORT"],
                    clamd_timeout=current_app.config["CLAMD_SCAN_TIMEOUT"],
                )
            except UploadRejected as exc:
                flash(str(exc), "error")
                continue
            db.session.add(Attachment(
                owner_id=current_user.id,
                workspace_id=current_workspace_id(),
                item_id=item.id,
                kind=result.kind,
                stored_name=result.stored_name,
                thumbnail_name=result.thumbnail_name,
                original_name=result.original_name,
                content_type=result.content_type,
                byte_size=result.byte_size,
                sha256=result.sha256,
            ))
            stored += 1

        if not name and not stored:
            # Every upload was rejected and there is no name, so nothing would
            # identify this item.
            db.session.rollback()
            if dropped_note:
                flash(dropped_note, "error")
            return page()

        db.session.commit()

        message = f"Added {item.display_name}."
        if dropped_note:
            message += f" Kept {stored} file(s). {dropped_note}"
        flash(message, "success")
        # A capture that was filed keeps its location for the next one, so
        # filing ten things into one bin is one choice, not ten (#212).
        if form.location_id.data:
            return redirect(url_for("items.quick", into=form.location_id.data, added=item.id))
        return redirect(url_for("items.quick", added=item.id))

    return page()


@bp.route("/new", methods=["GET", "POST"])
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT, methods=["POST"])
def create():
    """The old New item page. GET goes to the one Add item form (#342).

    The POST stays for old forms and tests; a follow-up removes it.
    """
    if request.method == "GET":
        into = request.args.get("location")
        return redirect(url_for("items.quick", into=into) if into else url_for("items.quick"))

    form = ItemForm()
    form.location_id.choices = _location_choices()

    if form.validate_on_submit():
        # No photo can come with this form, so the name is the only way an Item
        # created here can be told apart (D-31).
        if not item_identity.is_identifiable(form.name.data, 0):
            flash(item_identity.REFUSE_UNNAMED, "error")
            return render_template("items/form.html", form=form, item=None)
        try:
            item = movements.capture(
                current_user.id,
                name=form.name.data,
                location_id=form.location_id.data or None,
                quantity=form.quantity.data,
                barcode=form.barcode.data or None,
                description=form.description.data,
                kind=movements.Kind.CREATED,
            ).item
        except movements.MovementRefused as refused:
            db.session.rollback()
            flash(str(refused), "error")
            return render_template("items/form.html", form=form, item=None)
        db.session.commit()

        flash(f"Added {item.display_name}.", "success")
        return redirect(url_for("items.detail", item_id=item.id))

    return render_template("items/form.html", form=form, item=None)


@bp.route("/<uuid:item_id>/edit", methods=["GET", "POST"])
@login_required
def edit(item_id: uuid.UUID):
    item = get_owned_or_404(Item, item_id)

    form = ItemForm(obj=item)
    form.location_id.choices = _location_choices()

    if request.method == "GET":
        form.location_id.data = str(item.location_id) if item.location_id else ""

    if form.validate_on_submit():
        # Refuse a save that would leave this Item with no name and no photo.
        # One that already has neither is left alone (D-31 amendment).
        photos = item_identity.photo_count(item.id)
        if item_identity.would_unidentify(item.name, form.name.data, photos, photos):
            flash(item_identity.REFUSE_UNNAMED, "error")
            return render_template("items/form.html", form=form, item=item)

        item.name = form.name.data
        # Only when the form carried the field, so a form or a script that never mentions the barcode
        # cannot clear it. (WTForms already keeps the stored value for a field missing from a post; this
        # makes that rule ours, and a test holds it.)
        if "barcode" in request.form:
            item.barcode = form.barcode.data or None
        item.description = form.description.data

        # Where it is and how many are the module's business: each change is
        # its own Movement, written with its audit row (D-45).
        try:
            movements.relocate(current_user.id, item.id, form.location_id.data or None)
            movements.set_count(current_user.id, item.id, form.quantity.data)
        except movements.MovementRefused as refused:
            db.session.rollback()
            flash(str(refused), "error")
            return render_template("items/form.html", form=form, item=item)

        record_audit(action=AuditAction.ITEM_UPDATED, object_type="item", object_id=str(item.id))
        db.session.commit()

        flash("Item updated.", "success")
        return redirect(url_for("items.detail", item_id=item.id))

    return render_template("items/form.html", form=form, item=item)


@bp.route("/<uuid:item_id>/adjust", methods=["POST"])
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT)
def adjust(item_id: uuid.UUID):
    """Apply a signed quantity change.

    ``movements.adjust`` takes the Item's row lock and works the new count out
    in SQL, so two people scanning the same bin cannot lose an update, and the
    count cannot go below what is signed out (D-18, D-29, D-45).
    """
    item = get_owned_or_404(Item, item_id)
    form = QuantityAdjustForm()

    if not form.validate_on_submit():
        # The field's own words ("Enter a whole number", "Enter a change that is not zero"),
        # not a generic line that does not say what to fix (#302).
        reasons = [msg for errors in form.errors.values() for msg in errors]
        flash(reasons[0] if reasons else "That adjustment was not valid.", "error")
        return redirect(url_for("items.detail", item_id=item.id))

    try:
        outcome = movements.adjust(
            current_user.id, item.id, form.delta.data,
            note=form.reason.data,
        )
    except movements.MovementRefused as refused:
        db.session.rollback()
        flash(str(refused), "error")
        return redirect(url_for("items.detail", item_id=item.id))
    db.session.commit()

    flash(f"Count is now {outcome.item.quantity}.", "success")
    return redirect(url_for("items.detail", item_id=item.id))


@bp.route("/<uuid:item_id>/move", methods=["POST"])
@login_required
def move(item_id: uuid.UUID):
    """Move an item to another container.

    Both ends are ownership-checked. Validating only the item would let a user
    file their own property inside someone else's bin - a write into another
    account's tree, which is Broken Access Control even though the row being
    written is legitimately theirs (T-18).
    """
    item = get_owned_or_404(Item, item_id)

    form = MoveItemForm()
    form.location_id.choices = _location_choices()[1:]

    if not form.validate_on_submit():
        if not (form.location_id.data or "").strip():
            flash("Choose where to move it, then press Move.", "error")
        else:
            flash("That move was not valid.", "error")
        return redirect(url_for("items.detail", item_id=item.id))

    try:
        outcome = movements.relocate(
            current_user.id, item.id, form.location_id.data,
            note=form.reason.data,
        )
    except movements.MovementRefused as refused:
        db.session.rollback()
        flash(str(refused), "error")
        return redirect(url_for("items.detail", item_id=item.id))
    db.session.commit()

    flash(f"Moved to {outcome.item.location.name}.", "success")
    return redirect(url_for("items.detail", item_id=item.id))


@bp.route("/<uuid:item_id>/checkout", methods=["POST"])
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT)
def checkout(item_id: uuid.UUID):
    """Sign some quantity of an item out to a holder.

    Custody, not relocation: ``location_id`` is left alone so the item still
    knows where it lives and where a return puts it back.

    The row is locked with ``SELECT ... FOR UPDATE`` before availability is
    computed. Two people checking out the last drill at the same moment would
    otherwise both read "1 available" and both succeed, leaving the ledger
    claiming two are out when one exists - the same lost-update race the
    quantity adjustment avoids, but arithmetic in SQL cannot fix this one
    because the check spans two tables (T-15).
    """
    form = CheckoutForm()

    # get_owned_for_update rather than an inline predicate: the lock is the only
    # thing this path needs beyond get_owned_or_404, and re-implementing the
    # ownership filter to obtain it previously meant skipping the access_denied
    # audit record that the helper emits (ASVS 1.4.4, 7.2.2).
    locked = get_owned_for_update(Item, item_id)

    if not form.validate_on_submit():
        db.session.rollback()
        for errors in form.errors.values():
            for error in errors:
                flash(error, "error")
        return redirect(url_for("items.detail", item_id=item_id))

    try:
        record = checkout_ops.check_out(
            locked, current_user,
            holder_name=form.holder_name.data, quantity=form.quantity.data,
            due_back_at=form.due_back_at.data, note=form.note.data,
        )
    except checkout_ops.CheckoutRefused as refused:
        db.session.rollback()
        flash(str(refused), "error")
        return redirect(url_for("items.detail", item_id=item_id))
    db.session.commit()

    flash(f"Checked out {form.quantity.data} to {record.holder_name}.", "success")
    return redirect(url_for("items.detail", item_id=item_id))


@bp.route("/<uuid:item_id>/quick-checkout", methods=["POST"])
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT)
def quick_checkout(item_id: uuid.UUID):
    """One-step checkout from a list row (#276): a holder and nothing else.

    Quantity is one; a due date or a note, or more than one, is the item page's
    form. It is the same operation as ``checkout`` above (``checkout_ops``): the
    same row lock, availability check, audit record and rate limit. ``next`` is a
    path on this site (checked by ``is_safe_redirect``) so the person lands back
    on the list they were on.
    """
    locked = get_owned_for_update(Item, item_id)
    form = QuickCheckoutForm()
    back = request.form.get("next")
    destination = back if is_safe_redirect(back) else url_for("items.detail", item_id=item_id)

    if not form.validate_on_submit():
        db.session.rollback()
        flash("Who has it? Enter a name.", "error")
        return redirect(destination)

    try:
        record = checkout_ops.check_out(
            locked, current_user, holder_name=form.holder_name.data, quantity=1,
        )
    except checkout_ops.CheckoutRefused as refused:
        db.session.rollback()
        flash(str(refused), "error")
        return redirect(destination)
    db.session.commit()
    flash(f"Checked out {locked.display_name} to {record.holder_name}.", "success")
    return redirect(destination)


#: Most items one batch may name. The write rate limit counts the request, not the
#: items in it, so this is what keeps one request from standing in for hundreds.
BATCH_CHECKOUT_MAX = 50


@bp.route("/batch-checkout", methods=["POST"])
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT)
def batch_checkout():
    """Sign several items out to one holder, all or nothing (#277).

    Every item goes through ``checkout_ops.check_out`` exactly as a single checkout
    does: the same row lock, availability check and one ``item_checked_out`` audit
    record per item. Locks are taken in ascending id order, so two batches that
    overlap wait for each other instead of deadlocking. If any item cannot be
    checked out, or is not the person's to check out, the transaction is rolled
    back and the reply names each one with the reason. An id that belongs to
    someone else is reported exactly as one that does not exist.

    Rate limit: this counts as one write request however many items it names, capped
    at ``BATCH_CHECKOUT_MAX``. Quantity is one per item.
    """
    form = QuickCheckoutForm()
    back = request.form.get("next")
    destination = back if is_safe_redirect(back) else url_for("items.index")

    if not form.validate_on_submit():
        flash("Who has them? Enter a name.", "error")
        return redirect(destination)

    wanted = {raw.strip() for raw in request.form.getlist("item_id") if raw.strip()}
    if not wanted:
        flash("Select at least one item.", "error")
        return redirect(destination)
    if len(wanted) > BATCH_CHECKOUT_MAX:
        flash(f"Select at most {BATCH_CHECKOUT_MAX} items at a time.", "error")
        return redirect(destination)

    failures: list[dict] = []
    parsed: list[uuid.UUID] = []
    for raw in wanted:
        try:
            parsed.append(uuid.UUID(raw))
        except ValueError:
            failures.append({"name": "An item that is no longer there", "reason": "Not found."})

    locked: list[Item] = []
    for item_id in sorted(parsed):
        try:
            locked.append(get_owned_for_update(Item, item_id))
        except NotFound:
            # Someone else's and missing look the same, here and in the audit trail.
            failures.append({"name": "An item that is no longer there", "reason": "Not found."})

    if not failures:
        for item in locked:
            try:
                checkout_ops.check_out(
                    item, current_user, holder_name=form.holder_name.data, quantity=1,
                )
            except checkout_ops.CheckoutRefused as refused:
                failures.append({"name": item.display_name, "id": item.id, "reason": str(refused)})

    if failures:
        db.session.rollback()
        return render_template(
            "items/batch_checkout_failed.html",
            failures=failures, holder=form.holder_name.data, count=len(wanted),
            back=destination,
        ), 409

    db.session.commit()
    flash(f"Checked out {len(locked)} {'item' if len(locked) == 1 else 'items'} "
          f"to {form.holder_name.data}.", "success")
    return redirect(destination)


@bp.route("/<uuid:item_id>/return/<uuid:checkout_id>", methods=["POST"])
@login_required
def check_in(item_id: uuid.UUID, checkout_id: uuid.UUID):
    """Return a checked-out quantity.

    The checkout is looked up scoped to an item already resolved by ownership,
    so a checkout id belonging to another account matches nothing (T-18).
    """
    item = get_owned_or_404(Item, item_id)
    form = ReturnForm()

    if not form.validate_on_submit():
        flash("That request could not be verified.", "error")
        return redirect(url_for("items.detail", item_id=item.id))

    record = db.session.execute(
        select(Checkout).where(
            Checkout.id == checkout_id,
            Checkout.item_id == item.id,
            Checkout.returned_at.is_(None),
        )
    ).scalar_one_or_none()

    if record is None:
        # Already returned, or never yours. Same response either way.
        abort(404)

    record.returned_at = utcnow()
    if form.note.data:
        suffix = f"returned: {form.note.data}"
        record.note = f"{record.note} / {suffix}" if record.note else suffix

    # Returning puts it back where it came from, if that is still known.
    if record.from_location_id and item.location_id != record.from_location_id:
        still_exists = db.session.execute(
            owned_query(Location).where(Location.id == record.from_location_id)
        ).scalar_one_or_none()
        if still_exists is not None:
            movements.relocate(
                current_user.id, item.id, record.from_location_id,
                kind=movements.Kind.RETURNED,
            )

    record_audit(
        action=AuditAction.ITEM_RETURNED, object_type="item", object_id=str(item.id),
        detail=f"{record.quantity} from {record.holder_name}",
    )
    db.session.commit()

    flash(f"Returned {record.quantity} from {record.holder_name}.", "success")
    # The checkouts page posts here too, and asks to come back to itself. A fixed
    # word, never a URL, so this cannot be made to redirect anywhere else.
    if request.form.get("next") == "checkouts":
        return redirect(url_for("checkouts.index"))
    return redirect(url_for("items.detail", item_id=item.id))


@bp.route("/<uuid:item_id>/delete", methods=["GET", "POST"])
@login_required
def delete(item_id: uuid.UUID):
    """Move an item to the trash (#75, D-58). Nothing is erased: it can be restored."""
    item = get_owned_or_404(Item, item_id)
    form = ConfirmForm()

    if request.method == "GET":
        # The confirmation step (#211). Reading it changes nothing.
        files = db.session.scalar(
            select(func.count()).select_from(Attachment).where(Attachment.item_id == item.id)
        )
        days = current_app.config["TRASH_RETENTION_DAYS"]
        consequences = [
            f"{item.display_name} goes to the trash. You can restore it for {days} days.",
            f"After that it can be purged, which deletes it and its history for good.",
        ]
        if files:
            consequences.append(
                f"Its {files} photo(s) and document(s) stay until then, and still count toward your storage."
            )
        return render_template(
            "confirm.html", form=form,
            verb="Trash", subject=item.display_name,
            confirm_label="Move to trash",
            consequences=consequences,
            action=url_for("items.delete", item_id=item.id),
            cancel_url=url_for("items.detail", item_id=item.id),
        )

    if not form.validate_on_submit():
        flash("That request could not be verified.", "error")
        return redirect(url_for("items.detail", item_id=item.id))

    location_id = item.location_id
    name = item.display_name
    trash.trash_item(item)
    db.session.commit()

    flash(f"Moved {name} to the trash. You can restore it from the trash.", "info")
    if location_id:
        return redirect(url_for("locations.detail", location_id=location_id))
    return redirect(url_for("items.index"))


@bp.route("/trash")
@login_required
def trash_view():
    """What is in the trash, and when each item may be purged."""
    items = trash.trashed_items(current_workspace_id())
    now = utcnow()
    rows = [(item, trash.eligible_after(item), trash.is_eligible(item, now=now)) for item in items]
    return render_template(
        "items/trash.html",
        rows=rows,
        eligible_count=sum(1 for _, _, due in rows if due),
        days=current_app.config["TRASH_RETENTION_DAYS"],
        form=StepUpForm(),
    )


@bp.route("/<uuid:item_id>/restore", methods=["POST"])
@login_required
def restore(item_id: uuid.UUID):
    if not ConfirmForm().validate_on_submit():
        flash("That request could not be verified.", "error")
        return redirect(url_for("items.trash_view"))
    item = get_owned_or_404(Item, item_id, include_trashed=True)
    if item.deleted_at is None:
        return redirect(url_for("items.detail", item_id=item.id))
    trash.restore_item(item)
    db.session.commit()
    flash(f"Restored {item.display_name}.", "success")
    return redirect(url_for("items.detail", item_id=item.id))


@bp.route("/trash/empty", methods=["POST"])
@login_required
def trash_empty():
    """Purge what is past retention. Anything newer is left alone."""
    form = StepUpForm()
    if not form.validate_on_submit():
        flash("Enter your password to empty the trash.", "error")
        return redirect(url_for("items.trash_view"))
    # Purging is the one real deletion (D-58), so the password is asked again (CONTROL-7.5.3).
    if not reauthenticate(form.current_password.data, action=AuditAction.TRASH_EMPTY_DENIED):
        flash("That is not your password. Nothing was deleted.", "error")
        return redirect(url_for("items.trash_view"))
    purged = trash.purge_eligible(current_workspace_id())
    flash(
        f"Permanently deleted {purged} item(s)." if purged
        else "Nothing is old enough to purge yet.",
        "info",
    )
    return redirect(url_for("items.trash_view"))
