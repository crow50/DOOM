"""Upload handling.

The pipeline, in order, and every step is load-bearing:

    size cap -> magic-byte sniff -> allowlist -> AV scan -> decode -> re-encode -> store

**Nothing the client says about the file is believed.**  The filename, the
extension and the Content-Type header are all attacker-controlled strings.
The only trustworthy statement about an uploaded file is what its bytes
actually are, which is what ``python-magic`` reads.

**The AV scan runs on the bytes as received, before re-encoding** (ASVS
5.0.0-5.4.3).  For images that is defence in depth - re-encoding already
destroys polyglots and strips metadata - but a PDF or a text file is stored
byte for byte, so for those it is the only control.  clamd is asked after the
type allowlist rather than before, so a rejected type never costs a round
trip, and before decode, so nothing unscanned is ever handed to Pillow.

**Images are decoded and re-encoded rather than stored as received.**  This is
the step that does the most work.  It destroys polyglot files - a valid GIF
that is also valid PHP, or a JPEG carrying an HTML payload in a comment
segment - because the output is generated from decoded pixels and contains
nothing of the original container.  It also strips EXIF, and EXIF is where
photographs keep GPS coordinates: a picture of a shelf can otherwise publish
the address of the building it is in (T-22).

**Stored names are generated, never derived.**  ``original_name`` is kept in
the database for display and is never joined to a path.  No user-controlled
string reaches the filesystem at any point, which is what makes traversal
impossible by construction rather than by trying to filter ``../`` out of
something (T-11).
"""

from __future__ import annotations

import hashlib
import io
import logging
import os
import uuid
from dataclasses import dataclass

import magic
from PIL import Image, ImageOps, UnidentifiedImageError
from werkzeug.datastructures import FileStorage

from .. import validation as v
from . import av

logger = logging.getLogger(__name__)

#: Default clamd endpoint - the hostname docker-compose.yml gives the
#: scanner, same convention as db/cache in config.py. Callers running inside
#: the compose network (the app, and the test suite) get a working default
#: for free; anything else must pass explicit values.
_CLAMD_HOST = "clamav"
_CLAMD_PORT = 3310
_CLAMD_TIMEOUT = 20.0

# A decompression bomb is a few kilobytes that expands into gigabytes of
# pixels. Pillow refuses anything larger than this rather than exhausting the
# container's memory (T-29).
Image.MAX_IMAGE_PIXELS = v.MAX_IMAGE_PIXELS

#: Bytes to read for content sniffing. libmagic needs far fewer, but this
#: covers formats that carry their signature slightly later.
_SNIFF_BYTES = 4096


class UploadRejected(ValueError):
    """Raised when a file fails validation. The message is user-facing."""


@dataclass(frozen=True)
class StoredFile:
    stored_name: str
    thumbnail_name: str | None
    original_name: str
    content_type: str
    byte_size: int
    sha256: str
    kind: str


def _safe_original_name(raw: str | None) -> str:
    """Keep a display-only version of the client's filename.

    Never used to build a path. Control characters and separators are stripped
    anyway, because this string is rendered in HTML and written to logs, and a
    newline in a filename is a log-forging primitive (T-17).
    """
    name = (raw or "file").strip()
    name = name.replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '\r\n\t"<>')
    return name[:255] or "file"


def submitted_extension(name: str) -> str:
    """The lowercased extension the client put on the file, or "".

    Read from the sanitised display name rather than the raw one, so a
    ``photo.jpg\x00.sh`` style value has already lost its control characters
    before its last dot is located.
    """
    _, dot, extension = name.rpartition(".")
    if not dot or not extension or len(extension) > v.UPLOAD_EXTENSION_MAX:
        return ""
    return f".{extension.lower()}"


def _require_extension_matches_content(original_name: str, content_type: str) -> None:
    """Reject a file whose extension disagrees with its bytes (ASVS 5.2.2).

    This check does not decide what the file *is* - the sniff above already
    did that, and the stored name is generated from the sniffed type, so a
    wrong extension could not reach the filesystem even if this function did
    not exist.  What it adds is the requirement's other half: that the
    extension presented with the file agrees with its content.

    The value of that is not really in the storage path. It is that a caller
    which hands over ``invoice.pdf`` containing a JPEG is either confused or
    probing, and both are worth refusing at the door rather than silently
    storing under a corrected name. It also keeps the name shown in the UI
    honest about the bytes behind it: a download offered as ``notes.txt``
    that a viewer then opens as a PDF is a small lie the application would
    otherwise be telling on the uploader's behalf.
    """
    extension = submitted_extension(original_name)
    accepted = v.UPLOAD_EXTENSIONS_FOR_TYPE.get(content_type, frozenset())

    if not extension:
        raise UploadRejected(
            f"{original_name} has no file extension. Add the extension that "
            f"matches the file's format and try again."
        )

    if extension not in accepted:
        expected = ", ".join(sorted(accepted))
        raise UploadRejected(
            f"{original_name} is a {content_type} file, so its extension "
            f"should be one of: {expected}. Rename it to match its actual "
            f"format and try again."
        )


def _sniff(data: bytes) -> str:
    """Identify content by its bytes."""
    try:
        return magic.from_buffer(data, mime=True) or "application/octet-stream"
    except Exception:
        logger.exception("magic_sniff_failed")
        return "application/octet-stream"


def _read_bounded(storage: FileStorage) -> bytes:
    """Read the upload, refusing anything over the cap.

    Flask's MAX_CONTENT_LENGTH already rejects oversized requests before this
    point, and Caddy rejects larger ones still. This is the third gate, and it
    exists because the first two protect the *request* while this one protects
    the *file* - a multipart body can carry several parts under one limit.
    """
    storage.stream.seek(0, os.SEEK_END)
    size = storage.stream.tell()
    storage.stream.seek(0)

    if size == 0:
        raise UploadRejected("That file is empty.")

    if size > v.UPLOAD_MAX_BYTES:
        limit_mb = v.UPLOAD_MAX_BYTES // (1024 * 1024)
        raise UploadRejected(f"Files must be {limit_mb} MB or smaller.")

    return storage.stream.read(v.UPLOAD_MAX_BYTES + 1)[: v.UPLOAD_MAX_BYTES]


def _process_image(data: bytes, content_type: str) -> tuple[bytes, bytes, str, str]:
    """Decode and re-encode an image, returning (full, thumbnail, mime, ext).

    The re-encode is the security step, not the resize. Output pixels are
    written into a brand-new container, so anything that rode along in the
    original file - trailing archives, script tags in metadata, a second
    format's header - is simply not carried across.
    """
    try:
        with Image.open(io.BytesIO(data)) as img:
            # Pillow only warns at MAX_IMAGE_PIXELS and raises at twice
            # that value. Enforce our documented ceiling before decoding.
            if img.width * img.height > v.MAX_IMAGE_PIXELS:
                raise UploadRejected("That image is too large to process.")
            img.verify()  # structural check before trusting the decoder
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise UploadRejected("That image could not be read.") from exc

    try:
        with Image.open(io.BytesIO(data)) as img:
            # Honour the EXIF orientation flag, then discard EXIF entirely.
            # Without this the picture would appear rotated once the metadata
            # that described the rotation is gone.
            img = ImageOps.exif_transpose(img)

            if img.mode not in ("RGB", "L"):
                img = img.convert("RGB")

            img.thumbnail(
                (v.IMAGE_MAX_DIMENSION, v.IMAGE_MAX_DIMENSION), Image.LANCZOS
            )

            full = io.BytesIO()
            # A fresh Image object is saved; no original bytes survive.
            img.save(full, format="JPEG", quality=v.IMAGE_JPEG_QUALITY, optimize=True)

            img.thumbnail(
                (v.THUMBNAIL_MAX_DIMENSION, v.THUMBNAIL_MAX_DIMENSION), Image.LANCZOS
            )
            thumb = io.BytesIO()
            img.save(thumb, format="JPEG", quality=80, optimize=True)

    except Image.DecompressionBombError as exc:
        raise UploadRejected("That image is too large to process.") from exc
    except (OSError, ValueError) as exc:
        raise UploadRejected("That image could not be processed.") from exc

    return full.getvalue(), thumb.getvalue(), "image/jpeg", ".jpg"


def check_quota(owner_id, incoming_bytes: int) -> None:
    """Refuse an upload that would exceed the account's storage ceiling.

    Checked BEFORE anything is written, so a refused upload costs no disk at
    all (T-46). Unbounded uploads are a disk-exhaustion path, and an
    availability failure is still a security failure however well-formed each
    individual file was.
    """
    from sqlalchemy import func, select

    from ..extensions import db
    from ..models import Attachment
    from ..workspaces import workspace_id_for_user

    used, count = db.session.execute(
        select(
            func.coalesce(func.sum(Attachment.byte_size), 0),
            func.count(Attachment.id),
        ).where(Attachment.workspace_id == workspace_id_for_user(owner_id))
    ).one()
    used = used or 0

    # Two ceilings, because one does not imply the other: five thousand
    # one-kilobyte files sit well inside the byte quota and still cost an
    # inode, a row and a directory entry each (ASVS 5.0.0-5.2.4).
    if count >= v.MAX_ATTACHMENTS_PER_OWNER:
        raise UploadRejected(
            f"You have reached the limit of {v.MAX_ATTACHMENTS_PER_OWNER:,} "
            f"stored files. Delete something first."
        )

    if used + incoming_bytes > v.STORAGE_QUOTA_BYTES:
        used_mb = used // (1024 * 1024)
        quota_mb = v.STORAGE_QUOTA_BYTES // (1024 * 1024)
        raise UploadRejected(
            f"That would exceed your {quota_mb} MB storage limit "
            f"({used_mb} MB used). Delete something first."
        )


def _existing_blob(owner_id, digest: str):
    """Find an identical file this owner has already stored.

    Deduplication is scoped **per owner, never globally**. Sharing a blob
    between accounts would leak the fact that two people hold an identical
    file, and would make deletion behaviour an oracle for it: whether the bytes
    survive your delete tells you whether someone else has the same picture
    (T-47). Per-owner dedup costs a little disk and closes that entirely.
    """
    from sqlalchemy import select

    from ..extensions import db
    from ..models import Attachment
    from ..workspaces import workspace_id_for_user

    return db.session.execute(
        select(Attachment).where(
            Attachment.workspace_id == workspace_id_for_user(owner_id), Attachment.sha256 == digest
        ).limit(1)
    ).scalar_one_or_none()


def _scan_or_reject(data: bytes, original_name: str, *,
                     clamd_host: str, clamd_port: int, clamd_timeout: float) -> None:
    """Run the AV scan, turning any non-clean outcome into UploadRejected.

    Both branches - a match and an unreachable scanner - fail closed. The
    message told to the uploader is the same generic refusal either way, so
    it cannot be used to probe whether the scanner is up (T-23 applies to
    infrastructure state, not just stack traces).
    """
    try:
        av.scan(data, host=clamd_host, port=clamd_port, timeout=clamd_timeout)
    except av.ScanPositive as exc:
        logger.warning(
            "upload_scan_rejected",
            extra={"extra_fields": {"signature": exc.signature}},
        )
        raise UploadRejected(
            f"{original_name} was flagged by the antivirus scanner and "
            f"cannot be stored."
        ) from exc
    except av.ScanUnavailable as exc:
        logger.error("upload_scan_unavailable", extra={"extra_fields": {"error": str(exc)}})
        raise UploadRejected(
            f"{original_name} could not be scanned right now. Try again "
            f"shortly."
        ) from exc


def store_upload(storage: FileStorage, upload_dir: str, *, owner_id=None,
                  clamd_host: str = _CLAMD_HOST, clamd_port: int = _CLAMD_PORT,
                  clamd_timeout: float = _CLAMD_TIMEOUT) -> StoredFile:
    """Validate and persist one uploaded file."""
    if storage is None or not storage.filename:
        raise UploadRejected("No file was selected.")

    original_name = _safe_original_name(storage.filename)
    data = _read_bounded(storage)

    # Determined from content. The extension and the browser's Content-Type
    # are ignored entirely: renaming evil.txt to photo.jpg changes nothing.
    content_type = _sniff(data[:_SNIFF_BYTES])

    if content_type not in v.ALLOWED_UPLOAD_TYPES:
        # SVG lands here, deliberately. It is a document format that can carry
        # <script>, so serving one same-origin is stored XSS. Archives land
        # here too (zip-slip). An allowlist means neither had to be predicted.
        raise UploadRejected(
            f"{original_name} is a {content_type} file, which is not accepted. "
            f"Photos may be JPEG, PNG or WebP; documents may be PDF, "
            f"plain text or Markdown."
        )

    # The bytes are an accepted type; the name must agree with them (5.2.2).
    _require_extension_matches_content(original_name, content_type)

    # Scanned as received, before anything is decoded (ASVS 5.0.0-5.4.3).
    _scan_or_reject(
        data, original_name,
        clamd_host=clamd_host, clamd_port=clamd_port, clamd_timeout=clamd_timeout,
    )

    is_image = content_type in v.ALLOWED_IMAGE_TYPES
    thumbnail_name: str | None = None

    if is_image:
        payload, thumb_payload, content_type, extension = _process_image(
            data, content_type
        )
        kind = "photo"
    else:
        # A PDF carries who made it, with what, and when, in its Info dictionary and
        # an XMP stream; a photo's EXIF is stripped by the re-encode, and this is
        # the same promise for documents (ASVS 5.0.0-14.2.8). Plain text and
        # Markdown have no metadata to carry.
        payload = _strip_pdf_metadata(data, original_name) if content_type == "application/pdf" else data
        thumb_payload = None
        extension = v.ALLOWED_DOC_TYPES[content_type]
        kind = "document"

    digest = hashlib.sha256(payload).hexdigest()

    if owner_id is not None:
        # Reuse an identical blob this owner already has. The sha256 was
        # always being computed and then ignored; this is what it was for.
        duplicate = _existing_blob(owner_id, digest)
        if duplicate is not None:
            logger.info(
                "upload_deduplicated",
                extra={"extra_fields": {"sha256": digest[:16]}},
            )
            return StoredFile(
                stored_name=duplicate.stored_name,
                thumbnail_name=duplicate.thumbnail_name,
                original_name=original_name,
                content_type=duplicate.content_type,
                byte_size=duplicate.byte_size,
                sha256=digest,
                kind=duplicate.kind,
            )

        check_quota(owner_id, len(payload) + len(thumb_payload or b""))

    # The only name that ever touches the filesystem, and we generated it.
    stored_name = f"{uuid.uuid4().hex}{extension}"

    os.makedirs(upload_dir, exist_ok=True)
    _write_file(os.path.join(upload_dir, stored_name), payload)

    if thumb_payload is not None:
        thumbnail_name = f"{uuid.uuid4().hex}.jpg"
        _write_file(os.path.join(upload_dir, thumbnail_name), thumb_payload)

    logger.info(
        "upload_stored",
        extra={"extra_fields": {
            "kind": kind,
            "content_type": content_type,
            "bytes": len(payload),
            "sha256": digest[:16],
        }},
    )

    return StoredFile(
        stored_name=stored_name,
        thumbnail_name=thumbnail_name,
        original_name=original_name,
        content_type=content_type,
        byte_size=len(payload),
        sha256=digest,
        kind=kind,
    )


#: Pages a stored PDF may have. Rewriting is done in memory, so this bounds the work.
MAX_PDF_PAGES = 2000


def _strip_pdf_metadata(data: bytes, original_name: str) -> bytes:
    """The PDF rewritten with its pages only: no Info, XMP, attachments or page metadata.

    Fails closed: a PDF that cannot be read and rewritten is refused, never stored
    as received, because storing it unchanged is exactly what this exists to stop.
    An encrypted PDF cannot be rewritten, so it is refused with a message that says
    what to do.
    """
    import io

    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import NameObject

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            raise UploadRejected(
                f"{original_name} is password-protected. Remove the password and upload it again."
            )
        if len(reader.pages) > MAX_PDF_PAGES:
            raise UploadRejected(f"{original_name} has more than {MAX_PDF_PAGES:,} pages.")
        writer = PdfWriter()
        for page in reader.pages:
            for key in ("/Metadata", "/PieceInfo", "/Thumb"):
                if NameObject(key) in page:
                    del page[NameObject(key)]
            writer.add_page(page)
        # What a new writer records about itself, and nothing about the person.
        writer.add_metadata({"/Producer": "DOOM"})
        out = io.BytesIO()
        writer.write(out)
    except UploadRejected:
        raise
    except Exception as exc:  # pypdf raises a wide family on malformed input
        logger.warning("pdf_metadata_strip_failed", extra={"extra_fields": {"error": type(exc).__name__}})
        raise UploadRejected(
            f"{original_name} could not be read as a PDF, so it cannot be stored."
        ) from exc
    return out.getvalue()


def _write_file(path: str, payload: bytes) -> None:
    """Write with owner-only permissions.

    0600 rather than the default: nothing else in the container has any
    business reading user uploads, and a narrow mode costs nothing.
    """
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
    except Exception:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def resolve_stored_path(upload_dir: str, stored_name: str) -> str:
    """Resolve a stored filename to an absolute path, refusing escapes.

    ``stored_name`` comes from our own database and is always a generated
    UUID, so this cannot currently fail. It is checked anyway: the guarantee
    depends on an invariant elsewhere in the code, and a defence that costs
    two lines should not depend on a future maintainer preserving it.
    """
    base = os.path.realpath(upload_dir)
    candidate = os.path.realpath(os.path.join(base, stored_name))

    if not candidate.startswith(base + os.sep):
        logger.error(
            "path_traversal_attempt_blocked",
            extra={"extra_fields": {"stored_name": stored_name[:80]}},
        )
        raise UploadRejected("That file could not be located.")

    return candidate


def delete_stored(upload_dir: str, *names: str | None, still_referenced=None) -> None:
    """Unlink stored blobs that nothing else points at.

    With deduplication, one file on disk can back several attachment rows, so
    deleting a row must not delete the bytes another row is still using.
    ``still_referenced`` is a callable returning True when a name is in use.
    """
    for name in names:
        if not name:
            continue
        if still_referenced is not None and still_referenced(name):
            logger.info(
                "upload_blob_retained",
                extra={"extra_fields": {"reason": "still referenced"}},
            )
            continue
        try:
            os.unlink(resolve_stored_path(upload_dir, name))
        except (OSError, UploadRejected):
            logger.warning("upload_delete_failed", extra={"extra_fields": {"name": name}})


def blobs_of(*conditions) -> set[str]:
    """Names of the blobs (file and thumbnail) behind the Attachments matching
    ``conditions``. Read this *before* deleting the rows: afterwards there is
    nothing left to ask."""
    from sqlalchemy import select

    from ..extensions import db
    from ..models import Attachment

    names: set[str] = set()
    for stored, thumbnail in db.session.execute(
        select(Attachment.stored_name, Attachment.thumbnail_name).where(*conditions)
    ):
        names.update(n for n in (stored, thumbnail) if n)
    return names


def delete_orphaned(upload_dir: str, names: set[str]) -> None:
    """Unlink the blobs in ``names`` that no Attachment row references any more.

    Call it after the commit that removed the rows, never before: a commit that
    fails must leave the bytes where the surviving rows can still find them.
    """
    from sqlalchemy import or_, select

    from ..extensions import db
    from ..models import Attachment

    def in_use(name: str) -> bool:
        return db.session.execute(
            select(Attachment.id)
            .where(or_(Attachment.stored_name == name, Attachment.thumbnail_name == name))
            .limit(1)
        ).scalar_one_or_none() is not None

    try:
        delete_stored(upload_dir, *sorted(names), still_referenced=in_use)
    except Exception:
        # The rows are already gone and committed; a failure here must not turn
        # a delete that worked into an error page. Leftovers are only disk.
        db.session.rollback()
        logger.exception("upload_cleanup_failed")


def storage_used(owner_id) -> int:
    from sqlalchemy import func, select

    from ..extensions import db
    from ..models import Attachment
    from ..workspaces import workspace_id_for_user

    return db.session.scalar(
        select(func.coalesce(func.sum(Attachment.byte_size), 0))
        .where(Attachment.workspace_id == workspace_id_for_user(owner_id))
    ) or 0
