"""NFC tag registration.

The writing and reading happens in the browser via the Web NFC API; this
module only records which physical tag was bound to which node, so a scanned
tag can be recognised later.

The security position, stated plainly because it drives the design: **an NDEF
tag is not a credential.**  Cheap NTAG stock is unauthenticated, readable by
anyone holding a phone to it, and clonable in seconds.  Nothing is authorised
on the strength of a tag UID (T-13).  What the tag carries is a URL, and that
URL is a capability limited to the reduced public share view - so a cloned tag
grants exactly what the original granted, which is a read-only page the owner
already chose to publish.

The UID is recorded for recognition and inventory purposes only: "this is the
tag I stuck on Tote A1", not "whoever presents this UID may act as the owner".
"""

from __future__ import annotations

import logging
import re
import uuid

from flask import Blueprint, jsonify, render_template, request
from flask_login import current_user, login_required
from sqlalchemy import select

from ..audit_labels import AuditAction
from .. import nodes
from ..extensions import db
from ..models import Item, Location, NfcTag
from ..workspaces import current_workspace_id
from ..security.audit import record_audit

logger = logging.getLogger(__name__)

bp = Blueprint("nfc", __name__, url_prefix="/nfc")

#: Tag serial numbers are colon-separated hex as reported by Web NFC.
#: Anchored and bounded - this value goes into the database and onto a page.
_UID_RE = re.compile(r"^[0-9a-fA-F:]{4,64}$")


@bp.route("/")
@login_required
def index():
    tags = db.session.execute(
        select(NfcTag)
        .where(NfcTag.workspace_id == current_workspace_id())
        .order_by(NfcTag.written_at.desc())
        .limit(200)
    ).scalars().all()
    # What each tag points at, by name, so the list can say so and link to it (#308).
    # Two lookups for the whole page, scoped to this workspace like the tags are.
    wanted_items = {t.item_id for t in tags if t.item_id}
    wanted_places = {t.location_id for t in tags if t.location_id}
    items = {
        i.id: i for i in db.session.execute(
            select(Item).where(
                Item.id.in_(wanted_items), Item.workspace_id == current_workspace_id(),
                Item.deleted_at.is_(None),
            )
        ).scalars()
    } if wanted_items else {}
    places = {
        l.id: l for l in db.session.execute(
            select(Location).where(Location.id.in_(wanted_places), Location.workspace_id == current_workspace_id())
        ).scalars()
    } if wanted_places else {}
    return render_template("nfc/index.html", tags=tags, items=items, places=places)


@bp.route("/register/<node_type>/<uuid:node_id>", methods=["POST"])
@login_required
def register(node_type: str, node_id: uuid.UUID):
    """Bind a scanned tag UID to a node.

    CSRF-protected like any other state change: the fetch() in nfc.js sends
    the token in a header. A JSON body does not exempt a request from CSRF -
    a form can be made to post JSON-ish content cross-origin.
    """
    node = nodes.get_node_or_404(node_type, node_id)

    payload = request.get_json(silent=True) or {}
    raw_uid = str(payload.get("uid", "")).strip()

    if not _UID_RE.match(raw_uid):
        return jsonify({"error": "That tag serial number was not recognised."}), 400

    uid = raw_uid.lower()

    # Scoped to this owner: two users may legitimately hold cloned tags with
    # the same UID, and a global constraint would tell one about the other.
    existing = db.session.execute(
        select(NfcTag).where(
            NfcTag.workspace_id == current_workspace_id(), NfcTag.tag_uid == uid
        )
    ).scalar_one_or_none()

    if existing is not None:
        for column, value in nodes.target(node_type, node.id).items():
            setattr(existing, column, value)
        action = AuditAction.NFC_TAG_REASSIGNED
    else:
        db.session.add(
            NfcTag(
                owner_id=current_user.id,
                workspace_id=current_workspace_id(),
                **nodes.target(node_type, node.id),
                tag_uid=uid,
            )
        )
        action = AuditAction.NFC_TAG_REGISTERED

    record_audit(action=action, object_type=node_type, object_id=str(node.id))
    db.session.commit()

    return jsonify({"status": "ok", "uid": uid})
