"""A "node" is an Item or a Location: the one place that knows both.

Labels, files, NFC tags, sharing and document links all act on either kind, and
each used to carry its own ``{"item": Item, "location": Location}`` table, its
own ``node.id if node_type == "item" else None`` pair for the foreign key, and
its own 404 for a kind that does not exist. Items and Locations each also had a
private copy of the link add/remove views. Adding a third kind, or changing how
a node is found, meant finding every copy.

Ownership is not decided here. ``get_node_or_404`` goes through
``get_owned_or_404``, the one vetted mechanism (ASVS 4.2.1), so a node that is
not the caller's is a 404 exactly like any other miss (T-18). ``find_shared``
is the single exception and is unauthenticated on purpose: the share token is
the credential, and only rows marked shared can match.
"""

from __future__ import annotations

import uuid

from flask import abort, flash, url_for
from sqlalchemy import or_, select

from .audit_labels import AuditAction
from .extensions import db
from .forms import ConfirmForm, DocLinkForm
from .models import DocLink, Item, Location, utcnow
from .security.audit import record_audit
from .security.authz import get_owned_or_404

Node = Item | Location

#: The kinds of node, keyed by the ``<node_type>`` a URL carries.
_MODELS: dict[str, type[Node]] = {"item": Item, "location": Location}


def model_for(node_type: str) -> type[Node]:
    model = _MODELS.get(node_type)
    if model is None:
        abort(404)
    return model


def node_type_of(node: Node) -> str:
    for node_type, model in _MODELS.items():
        if isinstance(node, model):
            return node_type
    raise TypeError(f"{type(node).__name__} is not a node")


def get_node_or_404(node_type: str, node_id: str | uuid.UUID) -> Node:
    """The caller's Item or Location, or 404 for an unknown kind, a malformed or
    unknown id, or a row that belongs to someone else."""
    return get_owned_or_404(model_for(node_type), node_id)


def target(node_type: str, node_id: uuid.UUID) -> dict[str, uuid.UUID | None]:
    """The ``item_id`` / ``location_id`` pair a row attached to a node carries.

    Exactly one is set, which is what the ``num_nonnulls(item_id, location_id) = 1``
    CHECK on attachments, links and NFC tags requires.
    """
    model_for(node_type)
    return {
        "item_id": node_id if node_type == "item" else None,
        "location_id": node_id if node_type == "location" else None,
    }


def detail_url(node_type: str, node_id: uuid.UUID | str) -> str:
    model_for(node_type)
    if node_type == "item":
        return url_for("items.detail", item_id=node_id)
    return url_for("locations.detail", location_id=node_id)


def find_shared(token: str) -> Node | None:
    """The node whose share token this is, if it is shared and has not expired.

    Both tables are searched because a token addresses a node without saying
    which kind it is. Not owner-scoped: see the module docstring.
    """
    now = utcnow()
    for model in _MODELS.values():
        node = db.session.execute(
            select(model).where(
                model.share_token == token,
                model.visibility == "shared",
                # An expired link is a miss, the same as an unknown one: the
                # caller 404s and cannot tell them apart (T-76, D-06).
                or_(model.share_expires_at.is_(None), model.share_expires_at > now),
            )
        ).scalar_one_or_none()
        if node is not None:
            return node
    return None


def find_by_label(code: str) -> Node | None:
    """The node a printed label code names, whether or not it is shared (#294).

    ``code`` is the 43-character link code or the 8-character short code under the QR.
    Sharing and expiry are deliberately not looked at: this answers "which node is
    this label", and the caller decides who may be told. It is used only for a
    signed-in person, who is sent to the node's own page when they belong to its
    workspace and told nothing otherwise. Never expose the result to a visitor.
    """
    code = (code or "").strip()
    if len(code) == 8:
        column, value = "short_code", code.upper()
    else:
        column, value = "share_token", code
    for model in _MODELS.values():
        node = db.session.execute(
            select(model).where(getattr(model, column) == value)
        ).scalar_one_or_none()
        if node is not None:
            return node
    return None


# -- document links ------------------------------------------------------


def add_link(node: Node) -> None:
    """Handle the add-a-link form for a node the view has already vetted.

    Stored and rendered, never fetched. Fetching would aim a request forgery
    primitive at db and cache, which resolve by hostname on this network (T-25).
    """
    node_type = node_type_of(node)
    form = DocLinkForm()

    if form.validate_on_submit():
        db.session.add(
            DocLink(
                label=form.label.data,
                url=form.url.data,
                **target(node_type, node.id),
            )
        )
        record_audit(action=AuditAction.LINK_ADDED, object_type=node_type, object_id=str(node.id))
        db.session.commit()
        flash("Link added.", "success")
    else:
        for errors in form.errors.values():
            for error in errors:
                flash(error, "error")


def remove_link(node: Node, link_id: uuid.UUID) -> None:
    """Handle the remove-a-link form for a node the view has already vetted."""
    node_type = node_type_of(node)
    form = ConfirmForm()

    if form.validate_on_submit():
        # Scoped by the node, which was itself ownership-checked: a link id that
        # belongs to another node (or another user's) matches nothing. An
        # unparseable id never gets here: the route's <uuid:link_id> converter
        # 404s it first, so it cannot surface as a DataError and a 500 (D-06).
        column = DocLink.item_id if node_type == "item" else DocLink.location_id
        link = db.session.execute(
            select(DocLink).where(DocLink.id == link_id, column == node.id)
        ).scalar_one_or_none()

        if link is not None:
            db.session.delete(link)
            db.session.commit()
            flash("Link removed.", "info")
