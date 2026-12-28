"""Import items from a CSV file: upload, preview, commit (#76). See ``doom.importer``."""

from __future__ import annotations

import uuid

from flask import Blueprint, Response, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..audit_labels import AuditAction
from .. import importer, movements, validation as v
from ..extensions import db, limiter
from ..forms import ConfirmForm
from ..location_tree import LocationTree
from ..security.audit import record_audit
from ..security.uploads import UploadRejected, check_quota

bp = Blueprint("imports", __name__, url_prefix="/import")

#: Rows listed on the preview page; the count and the errors always cover the lot.
PREVIEW_ROWS = 100


def _locations() -> dict[str, list[str]]:
    tree = LocationTree.load(current_user.id)
    found: dict[str, list[str]] = {}
    for row in tree.ordered():
        found.setdefault(tree.path_label(row.id).lower(), []).append(str(row.id))
    return found


def _read(text: str):
    rows, ignored = importer.parse(text)
    bad = importer.validate(rows, _locations())
    return rows, ignored, bad


@bp.route("/")
@login_required
def index():
    return render_template("imports/index.html", form=ConfirmForm(), max_kb=importer.MAX_BYTES // 1024,
                           max_rows=importer.MAX_ROWS)


@bp.route("/template.csv")
@login_required
def template():
    return Response(
        importer.TEMPLATE, mimetype="text/csv",
        headers={"Content-Disposition": 'attachment; filename="doom-import-template.csv"'},
    )


@bp.route("/preview", methods=["POST"])
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT)
def preview():
    """Read and check the file, and write nothing."""
    form = ConfirmForm()
    upload = request.files.get("file")
    if not form.validate_on_submit() or upload is None or not upload.filename:
        flash("Choose a CSV file to import.", "error")
        return redirect(url_for("imports.index"))
    try:
        # The filename is never used; the bytes are read from memory and dropped.
        text = importer.decode(upload.stream.read(importer.MAX_BYTES + 1))
        rows, ignored, bad = _read(text)
    except importer.ImportRefused as refused:
        flash(str(refused), "error")
        return redirect(url_for("imports.index"))
    return render_template(
        "imports/preview.html", rows=rows[:PREVIEW_ROWS],
        total=len(rows), bad=bad, ignored=ignored, text=text, form=ConfirmForm(),
        failed=[r for r in rows if r.errors],
    )


@bp.route("/commit", methods=["POST"])
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT)
def commit():
    """Re-read the whole file, re-check every row, and create the items or none."""
    form = ConfirmForm()
    text = request.form.get("csv_text", "")
    if not form.validate_on_submit() or not text:
        flash("That import could not be verified. Choose the file again.", "error")
        return redirect(url_for("imports.index"))
    try:
        raw = text.encode("utf-8")
        importer.decode(raw)
        rows, ignored, bad = _read(text)
        if bad:
            flash("The file no longer passes the checks. Nothing was imported.", "error")
            return redirect(url_for("imports.index"))
        # The same storage check an upload goes through, on the file's size.
        check_quota(current_user.id, len(raw))
    except importer.ImportRefused as refused:
        flash(str(refused), "error")
        return redirect(url_for("imports.index"))
    except UploadRejected as rejected:
        flash(str(rejected), "error")
        return redirect(url_for("imports.index"))

    try:
        for row in rows:
            movements.capture(
                current_user.id,
                name=row.values["name"], location_id=row.location_id or None,
                quantity=row.values["quantity"], barcode=row.values["barcode"],
                description=row.values["description"], kind=movements.Kind.CREATED,
            )
    except movements.MovementRefused as refused:
        db.session.rollback()
        flash(f"Nothing was imported: {refused}", "error")
        return redirect(url_for("imports.index"))

    record_audit(
        action=AuditAction.ITEMS_IMPORTED, object_type="import", object_id=str(uuid.uuid4()),
        detail=f"{len(rows)} items from CSV",
    )
    db.session.commit()
    flash(f"Imported {len(rows)} {'item' if len(rows) == 1 else 'items'}.", "success")
    return redirect(url_for("items.index"))
