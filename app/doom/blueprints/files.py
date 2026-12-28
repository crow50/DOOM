"""Upload and download routes.

Serving is the half that is easy to get wrong.  Files live on a volume
outside any web root, and Caddy deliberately has no ``file_server`` directive
for it - if it did, every check below could be skipped with a direct URL
(T-24).  The only way to a stored file is through this module, which looks the
row up under an ownership filter first.
"""

from __future__ import annotations

import logging
import os
import uuid

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import select, update

from ..audit_labels import AuditAction
from .. import item_identity, nodes
from .. import validation as v
from ..capped import dropped_notice
from ..extensions import db, limiter
from ..forms import ConfirmForm
from ..models import Attachment, Item
from ..workspaces import current_workspace_id
from ..security.audit import record_audit
from ..security.authz import get_owned_for_update, get_owned_or_404
from ..security.uploads import (
    UploadRejected,
    blobs_of,
    delete_orphaned,
    resolve_stored_path,
    store_upload,
)

logger = logging.getLogger(__name__)

bp = Blueprint("files", __name__, url_prefix="/files")

# Files taken from one upload (D-01). The page says when any are dropped.
UPLOAD_MAX_FILES = 10

@bp.route("/upload/<node_type>/<uuid:node_id>", methods=["POST"])
@login_required
@limiter.limit(v.UPLOAD_RATE_LIMIT)
def upload(node_type: str, node_id: uuid.UUID):
    """Store files on an Item or a Location.

    One code path for two callers: the plain form post (redirect with flash
    messages, works without JavaScript) and the photo adder's fetch, which
    sends ``Accept: application/json`` and gets one result per file back so a
    rejection sits next to the file that caused it (#47). Either way every file
    goes through ``store_upload()`` and the same audit records; the client side
    is convenience only (T-12).
    """
    wants_json = _wants_json()
    node = nodes.get_node_or_404(node_type, node_id)

    form = ConfirmForm()
    if not form.validate_on_submit():
        if wants_json:
            return jsonify(error="That upload could not be verified.", results=[]), 400
        flash("That upload could not be verified.", "error")
        return redirect(_back(node_type, node_id))

    files = [f for f in request.files.getlist("file") if f and f.filename]
    if not files:
        if wants_json:
            return jsonify(error="No file was selected.", results=[]), 400
        flash("No file was selected.", "error")
        return redirect(_back(node_type, node_id))

    upload_dir = current_app.config["UPLOAD_DIR"]
    dropped_note = dropped_notice(len(files), UPLOAD_MAX_FILES)

    stored: list[tuple[str, Attachment]] = []
    rejected: list[tuple[str, str]] = []
    for storage in files[:UPLOAD_MAX_FILES]:
        try:
            result = store_upload(
                storage, upload_dir, owner_id=current_user.id,
                clamd_host=current_app.config["CLAMD_HOST"],
                clamd_port=current_app.config["CLAMD_PORT"],
                clamd_timeout=current_app.config["CLAMD_SCAN_TIMEOUT"],
            )
        except UploadRejected as exc:
            # The message names what was wrong with the file, never anything
            # about the server's filesystem or configuration.
            rejected.append((storage.filename, str(exc)))
            record_audit(
                action=AuditAction.UPLOAD_REJECTED, object_type=node_type,
                object_id=str(node.id), detail=str(exc)[:200], commit=True,
            )
            continue

        attachment = Attachment(
            owner_id=current_user.id,
            workspace_id=current_workspace_id(),
            **nodes.target(node_type, node.id),
            kind=result.kind,
            stored_name=result.stored_name,
            thumbnail_name=result.thumbnail_name,
            original_name=result.original_name,
            content_type=result.content_type,
            byte_size=result.byte_size,
            sha256=result.sha256,
        )
        db.session.add(attachment)
        stored.append((storage.filename, attachment))

    if stored:
        record_audit(
            action=AuditAction.UPLOAD_STORED, object_type=node_type, object_id=str(node.id),
            detail=f"{len(stored)} file(s)",
        )
        db.session.commit()

    if wants_json:
        results = [
            {
                "name": attachment.original_name,
                "ok": True,
                "kind": attachment.kind,
                "attachment_id": str(attachment.id),
                "thumbnail_url": (
                    url_for("files.thumbnail", attachment_id=attachment.id)
                    if attachment.thumbnail_name else None
                ),
            }
            for _, attachment in stored
        ] + [{"name": name, "ok": False, "error": message} for name, message in rejected]
        body = {"results": results, "note": dropped_note or None}
        return jsonify(body), (200 if stored else 422)

    for _, message in rejected:
        flash(message, "error")
    if stored:
        flash(f"Uploaded {len(stored)} file(s). {dropped_note}".rstrip(), "success")
    elif dropped_note:
        flash(dropped_note, "error")

    return redirect(_back(node_type, node_id))


def _wants_json() -> bool:
    return request.accept_mimetypes.best == "application/json"


def _back(node_type: str, node_id: uuid.UUID) -> str:
    return nodes.detail_url(node_type, node_id)


@bp.route("/<uuid:attachment_id>")
@login_required
def download(attachment_id: uuid.UUID):
    """Serve an attachment to its owner.

    Ownership is filtered inside the query, so another user's attachment id is
    indistinguishable from one that does not exist.
    """
    attachment = get_owned_or_404(Attachment, attachment_id)
    _refuse_if_item_trashed(attachment)
    return _send(attachment, attachment.stored_name, attachment.content_type)


@bp.route("/<uuid:attachment_id>/thumb")
# Above login_required, so that anonymous requests are counted too.
@limiter.limit(v.THUMBNAIL_RATE_LIMIT)
@login_required
def thumbnail(attachment_id: uuid.UUID):
    attachment = get_owned_or_404(Attachment, attachment_id)
    _refuse_if_item_trashed(attachment)
    if not attachment.thumbnail_name:
        abort(404)
    return _send(attachment, attachment.thumbnail_name, "image/jpeg", inline=True)


def _refuse_if_item_trashed(attachment: Attachment) -> None:
    """404 for a file whose item is in the trash (#75).

    A trashed item's photos stay on disk until purge and still count toward the quota,
    but they are not served: the item is gone as far as anyone browsing is concerned.
    The item lookup goes through the ordinary query, which skips trashed items.
    """
    if attachment.item_id is not None and db.session.scalar(
        select(Item.id).where(Item.id == attachment.item_id)
    ) is None:
        abort(404)


def _send(attachment: Attachment, stored_name: str, content_type: str, *, inline: bool | None = None):
    """Return a stored file with a safe set of response headers.

    Note what is *not* here: ``send_from_directory`` with anything derived from
    the request. The filename comes from the database row we just fetched
    under an ownership filter, and is a UUID we generated.
    """
    path = resolve_stored_path(current_app.config["UPLOAD_DIR"], stored_name)

    # A row whose blob is gone - a volume restored without its files, a
    # half-finished delete - is a miss, not a fault. Left to send_file it
    # raised FileNotFoundError out of the view and produced a stack trace and
    # a 500, which is both a different answer from every other miss (D-06) and
    # the one response this application never gives on purpose.
    if not os.path.isfile(path):
        logger.warning(
            "attachment_blob_missing",
            extra={"extra_fields": {"attachment_id": str(attachment.id)}},
        )
        abort(404)

    # Images render inline; everything else downloads. A PDF rendered inline
    # runs in the origin's context in some viewers, so documents are always
    # attachments regardless of what the browser would prefer to do.
    if inline is None:
        inline = content_type.startswith("image/")

    response = send_file(
        path,
        # Our own sniffed value, not a guess from the extension.
        mimetype=content_type,
        as_attachment=not inline,
        download_name=attachment.original_name,
        conditional=True,
    )

    # Belt and braces with the global header hook: without nosniff a browser
    # may decide a text/plain file "looks like" HTML and render it, which
    # turns the upload path back into stored XSS (T-12).
    response.headers["X-Content-Type-Options"] = "nosniff"
    # A stored file must never be framed or treated as active content.
    response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    response.headers["Cache-Control"] = "private, max-age=300"
    return response


@bp.route("/<uuid:attachment_id>/cover", methods=["POST"])
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT)
def set_cover(attachment_id: uuid.UUID):
    """Make a photo its item's cover, the one shown in lists and on the item (#47).

    Until one is chosen the oldest photo is the cover, so nothing changes for an
    item nobody touches. Only a photo on an item can be a cover. The item row is
    locked first, so two requests choosing different covers run one after the
    other and the unique index never sees two.
    """
    attachment = get_owned_or_404(Attachment, attachment_id)
    form = ConfirmForm()
    if not form.validate_on_submit():
        flash("That request could not be verified.", "error")
        return redirect(url_for("items.index"))
    if attachment.item_id is None or attachment.kind != "photo":
        abort(404)

    item = get_owned_for_update(Item, attachment.item_id)
    db.session.execute(
        update(Attachment)
        .where(Attachment.item_id == item.id, Attachment.id != attachment.id,
               Attachment.is_cover.is_(True))
        .values(is_cover=False)
    )
    attachment.is_cover = True
    record_audit(action=AuditAction.PHOTO_COVER_SET, object_type="item", object_id=str(item.id))
    db.session.commit()
    flash("That photo is now the cover.", "success")
    return redirect(_back("item", item.id))


@bp.route("/<uuid:attachment_id>/delete", methods=["GET", "POST"])
@login_required
def delete(attachment_id: uuid.UUID):
    attachment = get_owned_or_404(Attachment, attachment_id)
    form = ConfirmForm()

    node_type = "item" if attachment.item_id else "location"
    node_id = attachment.item_id or attachment.location_id

    if request.method == "GET":
        # The second step before a file is gone for good (#302). Reading it changes nothing.
        return render_template(
            "confirm.html", form=form, ask_password=False,
            verb="Remove", subject=attachment.original_name,
            consequences=[
                f"{attachment.original_name} is removed from this {node_type}.",
                "The file is deleted from the server. This cannot be undone.",
            ],
            action=url_for("files.delete", attachment_id=attachment.id),
            cancel_url=_back(node_type, node_id),
        )

    if not form.validate_on_submit():
        flash("That request could not be verified.", "error")
        return redirect(url_for("locations.index"))

    if attachment.item_id and attachment.kind == "photo":
        # Take the Item's row lock before counting, so two requests deleting its
        # last two photos run one after the other and the second sees the first
        # (the same mechanism as every count change, D-45).
        item = get_owned_for_update(Item, attachment.item_id)
        before = item_identity.photo_count(item.id)
        after = item_identity.photo_count(item.id, excluding=attachment.id)
        if item_identity.would_unidentify(item.name, item.name, before, after):
            db.session.rollback()
            flash(item_identity.REFUSE_LAST_PHOTO, "error")
            return redirect(_back(node_type, str(node_id)))

    blobs = blobs_of(Attachment.id == attachment.id)

    record_audit(
        action=AuditAction.UPLOAD_DELETED, object_type="attachment", object_id=str(attachment.id)
    )
    db.session.delete(attachment)
    db.session.commit()
    delete_orphaned(current_app.config["UPLOAD_DIR"], blobs)

    flash("File removed.", "info")
    return redirect(_back(node_type, str(node_id)))
