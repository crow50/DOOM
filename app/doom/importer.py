"""Bulk import of items from a CSV file (#76).

Adoption dies at data entry, so people replacing another inventory tool need a way in
that is not retyping. This is deliberately the narrow, safe version.

**Every row goes through the same checks as one item typed into the form.** Each row
is validated by ``ItemForm`` (so the limits in ``validation.py`` are the one source),
must be identifiable by name (D-31), and is created by ``movements.capture`` with the
``CREATED`` kind, so the movement ledger and the audit trail see an imported item
exactly like a typed one (D-45). The file as a whole is counted against the storage
quota with ``check_quota``, the check an upload goes through.

**Nothing is fetched.** A column that looks like an image or document URL is not
read; DOOM never makes a request on the strength of a cell. People re-upload files.

**All or nothing.** A file with any error imports nothing; the preview lists every
row's problems and the person fixes the file and tries again. The preview writes
nothing. The commit step re-reads and re-validates the whole file: it never trusts
what the preview showed.

**Hostile files.** Size and row counts are capped before parsing, a NUL byte or a
non-UTF-8 file is refused, each field is bounded, and the filename is never used
(the file is read from memory and dropped). A cell that starts with = + - or @ is
stored as typed, because names like "-5 mm bit" are real; the one place cells leave
the app as CSV neutralises them (``account._csv_safe``), and a test covers that.

Locations are never created here: a row names an existing location by its path, as
the location picker shows it ("Garage / Shelf 2"), or leaves it blank for unassigned.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field

from werkzeug.datastructures import MultiDict

from . import item_identity, validation as v
from .forms import ItemForm

#: Small enough to travel back through a hidden form field (Werkzeug caps a form
#: field at 500 KB) and to parse without thought.
MAX_BYTES = 256 * 1024
MAX_ROWS = 1000
MAX_FIELD_CHARS = v.DESCRIPTION_MAX + 100

COLUMNS = ("name", "quantity", "description", "barcode", "location")
TEMPLATE = "name,quantity,description,barcode,location\r\nCordless drill,1,18 V with two batteries,,Garage / Shelf 2\r\n"


class ImportRefused(Exception):
    """The file cannot be read at all. The message is safe to show."""


@dataclass
class Row:
    number: int                     # 1-based line in the file, counting the header
    values: dict
    errors: list[str] = field(default_factory=list)
    location_id: str = ""


def decode(raw: bytes) -> str:
    if len(raw) > MAX_BYTES:
        raise ImportRefused(f"That file is larger than {MAX_BYTES // 1024} KB. Split it into smaller files.")
    if not raw.strip():
        raise ImportRefused("That file is empty.")
    if b"\x00" in raw:
        raise ImportRefused("That does not look like a CSV text file.")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ImportRefused("The file must be UTF-8 text. Save it as CSV (UTF-8) and try again.") from exc


def parse(text: str) -> tuple[list[Row], list[str]]:
    """Rows from CSV text, and the names of any columns that are ignored."""
    csv.field_size_limit(MAX_FIELD_CHARS)
    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        header = next(reader)
    except StopIteration:
        raise ImportRefused("That file is empty.") from None
    except csv.Error as exc:
        raise ImportRefused(f"The file could not be read as CSV: {exc}") from exc

    names = [h.strip().lower() for h in header]
    if "name" not in names:
        raise ImportRefused("The first row must name the columns, and one must be called name.")
    if len(set(names)) != len(names):
        raise ImportRefused("Two columns have the same name.")
    ignored = [h for h in names if h and h not in COLUMNS]

    rows: list[Row] = []
    try:
        for number, record in enumerate(reader, start=2):
            if not any(cell.strip() for cell in record):
                continue                                  # a blank line is not a row
            if len(rows) >= MAX_ROWS:
                raise ImportRefused(f"That file has more than {MAX_ROWS} rows. Split it into smaller files.")
            values = {col: "" for col in COLUMNS}
            for col, cell in zip(names, record):
                if col in COLUMNS:
                    values[col] = cell.strip()
            rows.append(Row(number=number, values=values))
    except csv.Error as exc:
        raise ImportRefused(f"The file could not be read as CSV: {exc}") from exc
    if not rows:
        raise ImportRefused("That file has a header but no rows.")
    return rows, ignored


def validate(rows: list[Row], locations: dict[str, list[str]]) -> int:
    """Check every row exactly as the item form would. Returns how many have errors.

    ``locations`` maps a lower-cased path to the ids that carry it.
    """
    bad = 0
    all_ids = [i for ids in locations.values() for i in ids]
    for row in rows:
        data = row.values
        path = data["location"].lower()
        if path:
            ids = locations.get(path, [])
            if not ids:
                row.errors.append(f"No location called \"{data['location']}\". Import does not create locations.")
            elif len(ids) > 1:
                row.errors.append(f"More than one location is called \"{data['location']}\". Rename one first.")
            else:
                row.location_id = ids[0]

        form = ItemForm(
            formdata=MultiDict({
                "name": data["name"], "quantity": data["quantity"] or "1",
                "description": data["description"], "barcode": data["barcode"],
                "location_id": row.location_id,
            }),
            meta={"csrf": False},
        )
        form.location_id.choices = [("", "")] + [(i, i) for i in all_ids]
        if not form.validate():
            for name, problems in form.errors.items():
                label = {"location_id": "location"}.get(name, name)
                row.errors.extend(f"{label}: {p}" for p in problems)
        elif not item_identity.is_identifiable(form.name.data, 0):
            row.errors.append(f"name: {item_identity.REFUSE_UNNAMED}")
        else:
            row.values = {
                **data, "name": form.name.data, "quantity": form.quantity.data,
                "description": form.description.data, "barcode": form.barcode.data or None,
            }
        if row.errors:
            bad += 1
    return bad
