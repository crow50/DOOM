"""Locations - the warehouse → zone → rack → shelf → bin → tote tree.

Every query starts from ``owned_query`` or ``get_owned_or_404``, so scoping is
the default rather than something each view remembers to add.
"""

from __future__ import annotations

import logging
import uuid

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import func, select

from ..audit_labels import AuditAction
from .. import checkout_ops, movements, validation as v
from ..extensions import db, limiter
from ..forms import ConfirmForm, DocLinkForm, LocationForm, StepUpForm
from ..location_tree import LocationTree, TreeError, child_depth
from ..models import Attachment, DocLink, Item, Location
from ..workspaces import current_workspace_id
from ..security.audit import record_audit
from ..security.reauth import reauthenticate
from ..security.authz import get_owned_or_404, owned_query
from ..security.uploads import blobs_of, delete_orphaned
from ..timeline import location_timeline

logger = logging.getLogger(__name__)

bp = Blueprint("locations", __name__, url_prefix="/locations")


def _parent_choices(exclude: Location | None = None) -> list[tuple[str, str]]:
    """Build the "inside" dropdown from this user's own locations only.

    The choice list is itself an authorisation boundary: SelectField rejects
    any submitted value not present in it, so a forged parent_id pointing at
    another account's bin fails validation before the view runs.
    """
    tree = LocationTree.load(current_user.id)
    blocked = tree.descendants(exclude.id) if exclude is not None else set()

    choices = [("", "- top level -")]
    for row in tree.ordered():
        if row.id in blocked:
            continue
        # The whole path, as the item's Location menu shows it: two shelves called
        # "Bay 1" are otherwise indistinguishable (#302).
        choices.append((str(row.id), f"{tree.path_label(row.id)} ({row.kind})"))
    return choices


@bp.route("/")
@login_required
def index():
    roots = db.session.execute(
        owned_query(Location)
        .where(Location.parent_id.is_(None))
        .order_by(Location.name)
    ).scalars().all()

    # Unassigned items are deliberately NOT listed here. This page answers
    # "where are my things"; an item with no location has no answer to that
    # and belongs on the Items screen, which is where it is now surfaced.
    unassigned_count = db.session.scalar(
        select(func.count()).select_from(Item).where(
            Item.workspace_id == current_workspace_id(), Item.location_id.is_(None)
        )
    )

    # Contents preview for every node, so a closed container is not a black
    # hole. Object permanence is the whole reason this is here: a text list
    # requires reading, and recognising a photo does not.
    previews = _contents_previews()

    return render_template(
        "locations/index.html", roots=roots, unassigned_count=unassigned_count,
        previews=previews,
    )


def _contents_previews(limit_per_node: int = 4) -> dict:
    """Map location id -> (item count including descendants, photo thumbnails).

    Two queries for the whole tree rather than one per node.
    """
    tree = LocationTree.load(current_user.id)
    locations = tree.ordered()

    counts: dict = {loc.id: 0 for loc in locations}
    photos: dict = {loc.id: [] for loc in locations}

    rows = db.session.execute(
        select(Item.id, Item.location_id)
        .where(Item.workspace_id == current_workspace_id(), Item.location_id.is_not(None))
    ).all()

    # Roll counts up the tree so a site shows everything beneath it.
    for _, location_id in rows:
        for node in tree.chain(location_id):
            counts[node.id] += 1

    thumbs = db.session.execute(
        select(Attachment.id, Item.location_id)
        .join(Item, Item.id == Attachment.item_id)
        .where(
            Attachment.workspace_id == current_workspace_id(),
            Attachment.kind == "photo",
            Item.location_id.is_not(None),
        )
        .order_by(Attachment.created_at.desc())
        .limit(400)
    ).all()

    for attachment_id, location_id in thumbs:
        for node in tree.chain(location_id):
            bucket = photos[node.id]
            if len(bucket) < limit_per_node and attachment_id not in bucket:
                bucket.append(attachment_id)

    return {
        location_id: {"count": counts[location_id], "photos": photos[location_id]}
        for location_id in counts
    }


@bp.route("/<uuid:location_id>")
@login_required
def detail(location_id: uuid.UUID):
    location = get_owned_or_404(Location, location_id)

    children = db.session.execute(
        owned_query(Location)
        .where(Location.parent_id == location.id)
        .order_by(Location.name)
    ).scalars().all()

    items = db.session.execute(
        owned_query(Item)
        .where(Item.location_id == location.id)
        .order_by(Item.name)
    ).scalars().all()

    links = db.session.execute(
        select(DocLink).where(DocLink.location_id == location.id)
    ).scalars().all()

    attachments = db.session.execute(
        select(Attachment)
        .where(Attachment.location_id == location.id)
        .order_by(Attachment.created_at)
    ).scalars().all()

    # Locations get the same auditable history as items: what moved in and
    # out, what was checked out from here, plus edits, uploads, sharing
    # changes and every time this location's shared link was opened.
    events = location_timeline(location, current_user.id)

    return render_template(
        "locations/detail.html",
        location=location,
        events=events,
        attachments=attachments,
        children=children,
        items=items,
        holders=checkout_ops.recent_holders(),
        links=links,
        trail=LocationTree.load(current_user.id).path(location.id),
        link_form=DocLinkForm(),
        confirm_form=ConfirmForm(),
    )


@bp.route("/new", methods=["GET", "POST"])
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT, methods=["POST"])
def create():
    form = LocationForm()
    form.parent_id.choices = _parent_choices()

    # "Add sublocation" on a location page passes that location (#213). Only
    # the caller's own locations are among the choices, so an id they do not
    # own matches nothing and the field stays at the top level.
    if request.method == "GET" and request.args.get("parent"):
        form.parent_id.data = request.args.get("parent")

    if form.validate_on_submit():
        parent = None
        if form.parent_id.data:
            # Ownership re-checked server-side. The dropdown is already
            # scoped, but a form field is client input and gets verified
            # regardless of where it appears to have come from.
            parent = get_owned_or_404(Location, form.parent_id.data)

        try:
            depth = child_depth(parent)
        except TreeError as refused:
            flash(str(refused), "error")
            return render_template("locations/form.html", form=form, location=None)

        # Field by field, never **request.form. A submitted owner_id or
        # visibility simply has nothing to bind to (T-10).
        location = Location(
            owner_id=current_user.id,
            workspace_id=current_workspace_id(),
            parent_id=parent.id if parent else None,
            kind=form.kind.data,
            name=form.name.data,
            address=form.address.data,
            notes=form.notes.data,
            depth=depth,
        )
        db.session.add(location)
        record_audit(
            action=AuditAction.LOCATION_CREATED, object_type="location", detail=location.name
        )
        db.session.commit()

        flash(f"Created {location.name}.", "success")
        return redirect(url_for("locations.detail", location_id=location.id))

    return render_template("locations/form.html", form=form, location=None)


@bp.route("/<uuid:location_id>/edit", methods=["GET", "POST"])
@login_required
def edit(location_id: uuid.UUID):
    location = get_owned_or_404(Location, location_id)

    form = LocationForm(obj=location)
    form.parent_id.choices = _parent_choices(exclude=location)

    if request.method == "GET":
        form.parent_id.data = str(location.parent_id) if location.parent_id else ""

    if form.validate_on_submit():
        parent = None
        if form.parent_id.data:
            parent = get_owned_or_404(Location, form.parent_id.data)

        # _parent_choices already keeps the subtree out of the dropdown, but a
        # cycle would be unrecoverable, so the tree checks it again, and refuses
        # a move that would nest too deep exactly as creating does.
        try:
            LocationTree.load(current_user.id).reparent(
                location, parent.id if parent else None
            )
        except TreeError as refused:
            db.session.rollback()
            flash(str(refused), "error")
            return render_template("locations/form.html", form=form, location=location)

        location.name = form.name.data
        location.kind = form.kind.data
        location.address = form.address.data
        location.notes = form.notes.data

        record_audit(
            action=AuditAction.LOCATION_UPDATED, object_type="location",
            object_id=str(location.id), detail=location.name,
        )
        db.session.commit()

        flash("Location updated.", "success")
        return redirect(url_for("locations.detail", location_id=location.id))

    return render_template("locations/form.html", form=form, location=location)


@bp.route("/<uuid:location_id>/delete", methods=["GET", "POST"])
@login_required
def delete(location_id: uuid.UUID):
    """GET shows what will be lost; only the POST, with its CSRF token, deletes (T-09)."""
    location = get_owned_or_404(Location, location_id)
    tree = LocationTree.load(current_user.id)
    subtree = tree.descendants(location.id)
    items = db.session.scalar(
        select(func.count()).select_from(Item).where(Item.location_id.in_(subtree))
    )
    # A location that still holds items is the one that is hard to take back, so it asks
    # for the password again (CONTROL-7.5.3). An empty one keeps the plain confirmation.
    form = StepUpForm() if items else ConfirmForm()

    if request.method == "GET":
        # The confirmation step (#211). Reading it changes nothing.
        inside = len(subtree) - 1
        consequences = [f"{tree.path_label(location.id)} is deleted."]
        if inside:
            consequences.append(f"The {inside} location(s) inside it are deleted too.")
        if items:
            consequences.append(
                f"The {items} item(s) stored there are kept, but no longer have a location."
            )
        consequences.append("This cannot be undone.")
        return render_template(
            "confirm.html", form=form, ask_password=bool(items),
            verb="Delete", subject=location.name,
            consequences=consequences,
            action=url_for("locations.delete", location_id=location.id),
            cancel_url=url_for("locations.detail", location_id=location.id),
        )

    if not form.validate_on_submit():
        flash("Enter your password to delete a location that holds items." if items
              else "That request could not be verified.", "error")
        return redirect(url_for("locations.detail", location_id=location.id))
    if items and not reauthenticate(form.current_password.data, action=AuditAction.LOCATION_DELETE_DENIED):
        flash("That is not your password. Nothing was deleted.", "error")
        return redirect(url_for("locations.detail", location_id=location.id))

    parent_id = location.parent_id
    name = location.name

    # The delete takes the whole subtree with it and would leave every Item in
    # it unfiled with nothing recorded, so say so first.  The path goes in the
    # note because the Movements' own Location ends are about to be nulled.
    movements.unfile_all(
        current_user.id,
        subtree,
        note=f"location deleted: {tree.path_label(location.id)}",
    )
    blobs = blobs_of(Attachment.location_id.in_(subtree))

    record_audit(
        action=AuditAction.LOCATION_DELETED, object_type="location",
        object_id=str(location.id), detail=name,
    )
    db.session.delete(location)
    db.session.commit()
    delete_orphaned(current_app.config["UPLOAD_DIR"], blobs)

    flash(f"Deleted {name}.", "info")
    if parent_id:
        return redirect(url_for("locations.detail", location_id=parent_id))
    return redirect(url_for("locations.index"))
