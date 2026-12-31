"""Single source of truth for every limit the application enforces.

Nothing in DOOM invents a bound locally.  Forms, ORM columns, database CHECK
constraints, HTML attributes and the documentation table in docs/SECURITY.md
all read from the constants below, so a limit cannot be tightened in one place
and quietly left loose in another.

Each constant is enforced at *every* layer capable of enforcing it.  How many
layers that is depends on the kind of data:

    a text field   ->  HTML maxlength (hint) + WTForms Length + SQLAlchemy
                       column length + Postgres CHECK
    an upload      ->  Caddy body cap + Flask MAX_CONTENT_LENGTH + magic-byte
                       sniff + full decode/re-encode
    an integer     ->  WTForms NumberRange + column type + Postgres CHECK

The HTML attribute is a usability hint and is never treated as a control; a
client that ignores it still meets the server-side bound.  The principle is
that the browser cannot be trusted, so the same constant has to hold on the
server and again in the database.

Every list here is an ALLOWLIST.  Denylists fail open on the case nobody
thought of; allowlists fail closed.
"""

from __future__ import annotations

import re
import unicodedata

# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

USERNAME_MIN = 3
USERNAME_MAX = 32

#: Anchored, single character class, no nesting and no backtracking risk.
#: A pattern like ``^([a-z0-9]+)+$`` would be catastrophically slow on a
#: crafted input (T-32); this one is linear.
USERNAME_RE = re.compile(r"^[a-z0-9._-]+$")

# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------

#: NIST SP 800-63B: length is what actually resists guessing.  Composition
#: rules ("one uppercase, one symbol") measurably push users toward
#: "Password1!" and are deliberately NOT implemented.
PASSWORD_MIN = 12

#: An upper bound is a security control, not a convenience.  Argon2id reserves
#: 64 MiB per hash; without a cap, a megabyte password would let one request
#: consume real memory and CPU (T-30).
PASSWORD_MAX = 128

#: Share PINs protect a capability URL that is already unguessable, so they
#: defend against shoulder-surfing and casual forwarding rather than offline
#: cracking.  They are still Argon2id-hashed, never stored in the clear.
#: Words that must not appear in a password (ASVS 5.0.0-6.1.2 / 6.2.11).
#:
#: The breach corpus in ``security/data/common_passwords.txt`` screens what
#: the world has already guessed.  This screens what *this* system makes
#: obvious: an attacker who knows they are looking at a DOOM inventory starts
#: with the product's own vocabulary, and "doominventory2024" is in no breach
#: list yet.
#:
#: Substring matching, case-folded, so "MyDoomPassphrase" is caught as well as
#: "doom".  Deployments with their own organisation and site names should
#: extend this list; docs/security/POLICIES.md says so and says why.
CONTEXT_WORDS = (
    "doom",
    "inventory",
    "warehouse",
    "organizer",
    "organiser",
    "storage",
)

SHARE_PIN_MIN = 4
SHARE_PIN_MAX = 32

#: How long a share link may be made to last, counted from the save. The value
#: is the number of days; "never" clears any expiry and "keep" leaves whatever
#: is set. Offered as a list rather than a date picker so a phone user is not
#: typing a date, and so there is no time zone to get wrong. The default for a
#: link nobody has set an expiry on is no expiry (T-76).
SHARE_EXPIRY_KEEP = "keep"
SHARE_EXPIRY_NEVER = "never"
SHARE_EXPIRY_DAYS = {"1": 1, "7": 7, "30": 30, "90": 90, "365": 365}
SHARE_EXPIRY_CHOICES = (
    (SHARE_EXPIRY_KEEP, "Leave as it is"),
    (SHARE_EXPIRY_NEVER, "Never"),
    ("1", "In 1 day"),
    ("7", "In 7 days"),
    ("30", "In 30 days"),
    ("90", "In 90 days"),
    ("365", "In 1 year"),
)

# ---------------------------------------------------------------------------
# Inventory content
# ---------------------------------------------------------------------------

LOCATION_NAME_MAX = 120

#: Free-text postal address for a site.
#:
#: This is the most sensitive single field in the application.  The rest of
#: the database says what someone owns; this says where to drive to take it.
#: It is excluded from the public share serializers by construction and must
#: stay that way (T-20, T-37).
ADDRESS_MAX = 500
ITEM_NAME_MAX = 120
DESCRIPTION_MAX = 4_000
NOTES_MAX = 4_000
LINK_LABEL_MAX = 120
URL_MAX = 2_000
SEARCH_QUERY_MAX = 100
MOVEMENT_REASON_MAX = 200

#: What a Movement can be (D-45).  ``doom.movements.Kind`` is the same set as an
#: enum, and a test keeps the two equal; the column's CHECK reads this tuple.
MOVEMENT_KINDS = (
    "captured", "created", "filed", "moved", "unfiled", "returned", "adjusted", "corrected",
)

# ---------------------------------------------------------------------------
# Custody (checkout / return)
# ---------------------------------------------------------------------------

#: Who is holding the item.  Free text, because the holder is often not an
#: account on this instance - a contractor, a crew member, a job number.
HOLDER_NAME_MAX = 120
CHECKOUT_NOTE_MAX = 300

#: How far ahead a "due back" date may be set.  A bound rather than a rule:
#: it stops a typo becoming a due date in the year 9999, which then sorts
#: oddly and never alerts.
CHECKOUT_MAX_DAYS = 3650

#: Entries shown on an object's history panel before paging.
TIMELINE_PAGE_SIZE = 40

# ---------------------------------------------------------------------------
# Barcodes
# ---------------------------------------------------------------------------

#: What an item's barcode may be: 4 to 40 of letters, digits, dot, hyphen and underscore, anchored
#: at both ends (``\\Z``, not ``$``, which would let a trailing newline through).
#:
#: This is the single choke point for barcode input (T-43), and it deserves
#: more explanation than most constants here.
#:
#: A barcode is NOT a number. Code128 and QR encode arbitrary bytes, anyone can
#: print one, and it arrives wearing the authority of a physical object - which
#: is exactly why it gets trusted when it should not be. ``rawValue`` from the
#: browser's BarcodeDetector is as hostile as any form field, and a printed
#: label could carry:
#:
#:     '; DROP TABLE items;--
#:     ../../../etc/passwd
#:     http://169.254.169.254/latest/meta-data/
#:     <script>alert(1)</script>
#:
#: Vendors do print letters (a part number is often "AB-1234-C"), so it is not digits only (D-76).
#: The allowlist is still a hard one, and it is what keeps all of the above out: no quote, no
#: semicolon, no angle bracket, no space, no colon, no slash and no backslash, so a value cannot
#: escape a URL path segment, cannot reach SQL as anything but a bound parameter, cannot become
#: markup and cannot be a URL (our own QR labels hold one, and also a ``#`` and a ``:``).
#:
#: A code that fails this is REJECTED, never stored - a stored hostile value is
#: only a delayed one.
BARCODE_MIN = 4
BARCODE_MAX = 40
BARCODE_RE = re.compile(r"^[A-Za-z0-9._-]{%d,%d}\Z" % (BARCODE_MIN, BARCODE_MAX))

#: The GS1 GTIN shape (digits, 8 to 14): the only thing ever sent to an outside product lookup
#: (T-40 to T-42, T-77). A part number is looked up among the person's own items and nowhere else.
from egress.settings import (  # noqa: E402,F401  (the lookup constants live with the helper that uses them)
    BARCODE_MAX as GTIN_MAX,
    BARCODE_PROVIDERS,
    BARCODE_RE as GTIN_RE,
    LOOKUP_CONNECT_TIMEOUT,
    LOOKUP_MAX_BYTES,
    LOOKUP_READ_TIMEOUT,
)
LOOKUP_RATE_LIMIT = "20 per hour"

# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------

#: Per-account ceiling on stored attachments, checked BEFORE the write so a
#: refused upload costs nothing (T-46). Unbounded uploads are a disk-exhaustion
#: path, which is an availability problem however well-formed each file is.
STORAGE_QUOTA_BYTES = 2 * 1024 * 1024 * 1024

#: A byte ceiling alone does not stop the other half of the same attack: a
#: million one-kilobyte files fit comfortably inside the quota above and still
#: cost an inode each, a row each, and a directory listing that no longer
#: completes (ASVS 5.0.0-5.2.4).
MAX_ATTACHMENTS_PER_OWNER = 5_000

#: How many recently-used locations to offer at the top of a filing dropdown.
#: The fix for "filing is hard" is fewer decisions, not encouragement.
RECENT_LOCATION_COUNT = 5

#: Search
SEARCH_RESULT_LIMIT = 100
SEARCH_MIN_FTS_LENGTH = 3

QUANTITY_MIN = 0
QUANTITY_MAX = 1_000_000

#: How deep the warehouse -> zone -> rack -> shelf -> bin tree may nest.
#: Bounded so a cycle or a runaway script cannot produce a tree that is
#: expensive to render or traverse.
LOCATION_DEPTH_MAX = 12

#: Physical location kinds, coarsest to finest.  An allowlist, so an arbitrary
#: string can never reach the template or the database.
#:
#: Four tiers, each answering a different question, so no two overlap:
#:
#:   site   is it a place with an address?
#:   zone   is it a building or an outdoor area within that place?
#:   shelf  is it fixed storage furniture?
#:   bin    is it something you can pick up and carry?
#:
#: The earlier six-term set (warehouse/zone/rack/shelf/bin/tote) failed that
#: test twice over: "warehouse" and "zone" described the same thing, as did
#: "bin" and "tote", so choosing between them was a coin flip rather than a
#: decision.  Nesting is not enforced by kind - a shelf may sit directly in a
#: zone (flammables racked in an open yard) without inventing a building to
#: put it in.
LOCATION_KINDS = ("site", "zone", "shelf", "bin")

#: What a person may do in a workspace (#67, D-55). The names are EJ's; what each
#: may do is fixed by the route-by-role test matrix that follows this change,
#: deny by default. Children are ordinary members.
WORKSPACE_ROLES = ("owner", "manager", "member", "read_only")
WORKSPACE_NAME_MAX = 80

#: The inactivity lockout is a workspace setting, off by default; this is the
#: period when an owner switches it on (D-55). Offboarding stays an explicit
#: admin action that revokes sessions at once.
INACTIVITY_LOCKOUT_DAYS_DEFAULT = 90
INACTIVITY_LOCKOUT_DAYS_MAX = 3650

#: How long a trashed item can be restored before it becomes eligible to be purged for
#: good (#75, D-58). A setting with this default; there is no scheduler, so eligible is
#: not purged until someone empties the trash or runs ``flask purge-trash``.
TRASH_RETENTION_DAYS_DEFAULT = 30
TRASH_RETENTION_DAYS_MAX = 3650

#: An invitation is a single-use code the inviter hands over in person. It expires,
#: and only its hash is stored, so a database read cannot be turned into a way in.
INVITE_LIFETIME_DAYS = 7
INVITE_CODE_BYTES = 18
JOIN_RATE_LIMIT = "10 per hour"
#: The roles an invitation can grant. Owner is reached by promoting a member, which
#: asks for the password again, never by an invitation.
INVITE_ROLES = ("manager", "member", "read_only")
ROLE_LABELS = {
    "owner": "Owner", "manager": "Manager", "member": "Member", "read_only": "Read-only",
}

#: Shown beside each option in the form.  The distinction has to be visible at
#: the point of choosing, or it is not really a distinction.
LOCATION_KIND_LABELS = {
    "site": "Site",
    "zone": "Zone",
    "shelf": "Shelf",
    "bin": "Bin",
}

LOCATION_KIND_DESCRIPTIONS = {
    "site": "A geographic place, usually with an address",
    "zone": "A building or open yard within a site",
    "shelf": "Fixed storage: shelving, racking, a cabinet",
    "bin": "Something you can carry: a bin, tote, or crate",
}

#: Kinds for which an address makes sense.  Only a site is a place you could
#: drive to; a bin has a position, not an address.
ADDRESSABLE_KINDS = ("site",)

#: ITEM_BEARING_KINDS is deliberately gone.
#:
#: It used to restrict items to shelves, bins and totes, which was a rule the
#: interface never stated and the physical world does not obey - a pallet
#: stands in a bay, a vehicle sits in a yard.  Its only visible effect was an
#: empty "Location" dropdown for anyone who had created a site and a zone but
#: no bin, with nothing on screen explaining why.  Any location can hold items.

VISIBILITY_LEVELS = ("private", "shared")

# ---------------------------------------------------------------------------
# Uploads
# ---------------------------------------------------------------------------

#: The limit on one file.  Checked per file by ``read_capped`` and stored as a
#: CHECK on ``attachments.byte_size``.
UPLOAD_MAX_BYTES = 10 * 1024 * 1024

#: The limit on one upload request, which may carry several files: five at the
#: per-file limit, plus room for the form.  It used to be UPLOAD_MAX_BYTES
#: itself, so capture offered five photos and refused three ordinary phone
#: photos with a 413, losing the whole capture (#209).  Capture takes at most
#: UPLOAD_REQUEST_MAX_FILES files; an item or location page takes more
#: (files.UPLOAD_MAX_FILES), but only as many as fit in this.
#: Applied only to the upload routes (``doom.wrappers.DoomRequest``); every
#: other request keeps UPLOAD_MAX_BYTES as its body limit.  Caddy caps the
#: same routes slightly above this, and the rest at 12 MB (T-28).
UPLOAD_REQUEST_MAX_FILES = 5
UPLOAD_REQUEST_MAX_BYTES = UPLOAD_MAX_BYTES * UPLOAD_REQUEST_MAX_FILES + 1024 * 1024

#: Endpoints that take a multi-file upload and so get UPLOAD_REQUEST_MAX_BYTES.
UPLOAD_ENDPOINTS = frozenset({"items.quick", "files.upload"})

#: Content types are decided by inspecting magic bytes, never by trusting the
#: filename or the browser's Content-Type header (T-12).
ALLOWED_IMAGE_TYPES = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
}

ALLOWED_DOC_TYPES = {
    "application/pdf": ".pdf",
    "text/plain": ".txt",
    "text/markdown": ".md",
}

ALLOWED_UPLOAD_TYPES = {**ALLOWED_IMAGE_TYPES, **ALLOWED_DOC_TYPES}

#: Which submitted filename extensions may accompany each accepted content type.
#:
#: The stored file's extension is generated from the sniffed type and never
#: from this table - see ``security/uploads.py``.  This is the separate check
#: ASVS 5.0.0-5.2.2 asks for: that the extension the *client* put on the file
#: agrees with what the bytes actually are.  A ``report.pdf`` that is really a
#: JPEG is not dangerous here, but it is a lie about the file, and the cheapest
#: place to notice a caller that lies is before the bytes are stored.
#:
#: Markdown is the reason ``text/plain`` accepts ``.md``: libmagic cannot
#: distinguish Markdown from any other plain text, so it reports ``text/plain``
#: for both and a strict one-extension-per-type table would reject every
#: ``.md`` upload the allowlist above deliberately permits.
UPLOAD_EXTENSIONS_FOR_TYPE = {
    "image/jpeg": {".jpg", ".jpeg", ".jpe"},
    "image/png": {".png"},
    "image/webp": {".webp"},
    "application/pdf": {".pdf"},
    "text/plain": {".txt", ".text", ".md", ".markdown"},
    "text/markdown": {".md", ".markdown", ".txt"},
}

#: Longest extension this will consider.  Past this it is not an extension,
#: it is the tail of a filename with a dot in it.
UPLOAD_EXTENSION_MAX = 10

#: Deliberately absent, with reasons - see docs/DECISIONS.md:
#:
#:   image/svg+xml  SVG is an XSS vector.  It is a document format that can
#:                  carry <script>, and serving one same-origin executes it.
#:   application/zip and friends
#:                  Archives invite zip-slip, and nothing here needs them.
#:   anything else  Not on the list means rejected.

#: Pillow refuses to decode images above this many pixels, which stops a small
#: compressed file from expanding into gigabytes of RAM (T-29).
MAX_IMAGE_PIXELS = 50_000_000

#: Longest edge of a stored photograph.  Re-encoding to this size also strips
#: EXIF, which is where GPS coordinates hide (T-22).
IMAGE_MAX_DIMENSION = 2_400
THUMBNAIL_MAX_DIMENSION = 400
IMAGE_JPEG_QUALITY = 85

# ---------------------------------------------------------------------------
# Links
# ---------------------------------------------------------------------------

#: javascript: and data: are the obvious exclusions, but an allowlist means we
#: never have to enumerate the dangerous ones.  file: and gopher: are excluded
#: by the same silence.
URL_SCHEMES = frozenset({"http", "https"})

# ---------------------------------------------------------------------------
# Sharing and labels
# ---------------------------------------------------------------------------

#: 32 bytes -> 256 bits of entropy, URL-safe base64.  Not brute-forceable, and
#: the rate limits on share routes make even large-scale guessing pointless.
SHARE_TOKEN_BYTES = 32

#: What a token issued by ``new_share_token()`` looks like on the wire:
#: ``secrets.token_urlsafe(32)`` is 43 characters of the URL-safe base64
#: alphabet, unpadded.  The share route uses this to tell a *miss* - a
#: well-formed token that matches nothing, which is what guessing looks like
#: from the inside - from garbage in the path, which is a broken link.  Only
#: the former is audited, for the same reason authz._owned_row draws the line
#: there: recording garbage would hand anyone an append-only table to flood.
SHARE_TOKEN_PATTERN = r"[A-Za-z0-9_-]{43}"  # nosec B105 - token shape, not a credential

#: Printed under each QR code so a bin stays findable by typing if the base
#: URL ever changes.  Unambiguous alphabet: no 0/O, no 1/I/L.
SHORT_CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
SHORT_CODE_LENGTH = 8

# ---------------------------------------------------------------------------
# Authentication throttling
# ---------------------------------------------------------------------------

LOGIN_RATE_LIMIT = "10 per 15 minutes"
#: Same budget for the reset form: it is an unauthenticated guessing surface too.
RESET_RATE_LIMIT = "10 per 15 minutes"
#: Requesting an email reset link: tighter per-IP budget to stop inbox flooding.
RESET_REQUEST_RATE_LIMIT = "5 per 15 minutes"
#: How long an issued reset code works, and how many wrong tries burn it.
RESET_CODE_MINUTES = 60
RESET_CODE_MAX_ATTEMPTS = 5
#: Email reset tokens (#371): 256 bits URL-safe (43 chars), single-use, short-lived.
PASSWORD_RESET_TOKEN_BYTES = 32
PASSWORD_RESET_TOKEN_PATTERN = r"[A-Za-z0-9_-]{43}"  # nosec B105 - token shape, not a credential
PASSWORD_RESET_TOKEN_MINUTES = 30
PASSWORD_RESET_COOLDOWN_SECONDS = 120
PASSWORD_RESET_DELIVERY_MODES = ("spool", "webhook")
#: Email verification codes (#371): signed-in user enters the code sent to their email.
EMAIL_VERIFY_CODE_MINUTES = 30
EMAIL_VERIFY_MAX_ATTEMPTS = 5
EMAIL_VERIFY_COOLDOWN_SECONDS = 60
EMAIL_VERIFY_RATE_LIMIT = "10 per 15 minutes"
REGISTER_RATE_LIMIT = "5 per hour"
SHARE_RATE_LIMIT = "30 per minute;300 per hour"

#: ASVS 11.1.4 — anti-automation on high-value business flows, not just login.
#:
#: Rate limiting authentication and leaving everything else open protects the
#: front door and none of the windows. Mass creation, mass upload and bulk
#: enumeration of one's own data are all "excessive calls" in the sense the
#: requirement means, and uploads in particular are how you fill a disk.
#:
#: Set generously: these must never obstruct honest use, only bound automation.
WRITE_RATE_LIMIT = "120 per minute;2000 per hour"
UPLOAD_RATE_LIMIT = "30 per minute;300 per hour"

#: A list page asks for up to 200 thumbnails, and authenticated responses are
#: never cached, so every view fetches them all again. Under the default limit
#: photos stopped loading on the fourth view (#124). Its own, higher limit
#: rather than an exemption.
THUMBNAIL_RATE_LIMIT = "5000 per hour"

#: Consecutive failures before an account is locked.
LOCKOUT_THRESHOLD = 5

#: Escalating lockout, hard-capped.  The cap is the whole point: lockout keyed
#: on a username is itself a denial-of-service vector, because anyone who knows
#: your username can trigger it on demand (T-31).  Fifteen minutes keeps
#: brute force uneconomical while bounding what a griefer can do, and the lock
#: expires on its own with no operator involvement.
LOCKOUT_BACKOFF_SECONDS = (60, 300, 900)
LOCKOUT_MAX_SECONDS = 900

SESSION_LIFETIME_HOURS = 12

#: Idle timeout.  A session that has not been used for this long is ended even
#: though the absolute lifetime above has not expired (ASVS 5.0.0-7.3.1).
#:
#: One hour rather than the fifteen minutes a banking application would use.
#: The documented risk position is in docs/security/POLICIES.md: the realistic
#: exposure here is an unattended phone or a shared terminal, and the data is a
#: map to physical property rather than money or health records.  A warehouse
#: user genuinely does put the phone in a pocket and walk for twenty minutes
#: between scans, and a timeout they keep tripping over is one they work
#: around - by never signing out, on a device that never locks.
SESSION_IDLE_MINUTES = 60

#: How many devices may hold a live session for one account at once
#: (ASVS 5.0.0-7.1.2).  Reaching the limit ends the least recently used
#: session rather than refusing the new sign-in: locking someone out of the
#: device in their hand because of a session they forgot about on a machine
#: they no longer own is the wrong failure.  Every session is listed and
#: individually revocable on the account page.
MAX_CONCURRENT_SESSIONS = 10

#: How long a half-finished sign-in may sit between the password step and the
#: second factor (ASVS 5.0.0-6.3.3).
#:
#: Five minutes. Long enough to find a phone, unlock it and read six digits;
#: short enough that a pending state left on a shared machine is not a standing
#: invitation. The pending marker is not an authenticated session - it grants
#: nothing on its own - but it does name an account, so it should not outlive
#: the person standing at the keyboard.
MFA_PENDING_SECONDS = 300

#: Rate limit on the second-factor step. Tighter than the password step,
#: because the search space is a million codes rather than a passphrase.
MFA_RATE_LIMIT = "10 per 15 minutes"

# ---------------------------------------------------------------------------
# Passkeys (WebAuthn / FIDO2, #372)
# ---------------------------------------------------------------------------

#: User-supplied label for a registered passkey ("MacBook Touch ID", "YubiKey 5C").
PASSKEY_NAME_MAX = 80
#: Maximum passkeys per account, bounding enumeration and database growth.
PASSKEY_MAX_PER_USER = 20
#: How long a single-use WebAuthn registration or login challenge stays valid.
PASSKEY_CHALLENGE_SECONDS = 120
#: Allowlisted WebAuthn transport hints returned by authenticators.
PASSKEY_TRANSPORTS = ("internal", "hybrid", "usb", "nfc", "ble")
#: Rate limit on passkey sign-in and ceremony endpoints.
PASSKEY_RATE_LIMIT = "10 per 15 minutes"

# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------

DISPLAY_NAME_MAX = 80

#: Optional. Once verified (when an email delivery process is configured, #371),
#: this address can be used for self-service password reset. Collecting it at all
#: is a small privacy cost, so it stays optional and is never required to use DOOM.
EMAIL_MAX = 254

TIMEZONE_MAX = 64

#: Rows returned by the activity feed and the audit export.  Bounded so a
#: single request cannot be made to serialise an unbounded table.
ACTIVITY_PAGE_SIZE = 50
AUDIT_EXPORT_MAX_ROWS = 10_000


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def normalize_username(raw: str) -> str:
    """Fold a username to its canonical form before storage or comparison.

    NFKC normalisation collapses Unicode lookalikes to their ASCII
    equivalents, so the fullwidth "ａdmin" cannot be registered alongside
    "admin" as a visually identical impostor.  Case folding then makes the
    uniqueness constraint case-insensitive, which the citext column enforces
    at the database level as well.
    """
    return unicodedata.normalize("NFKC", raw or "").strip().casefold()


def is_valid_username(raw: str) -> bool:
    """Check a username against length and character allowlist."""
    name = normalize_username(raw)
    return (
        USERNAME_MIN <= len(name) <= USERNAME_MAX
        and USERNAME_RE.match(name) is not None
    )


def normalize_email(raw: str | None) -> str | None:
    """Fold an email address to its canonical lowercase form, or None when blank.

    NFKC + lower() aligns with PostgreSQL's ``lower(email)`` partial unique index
    so ``Alice@Example.com`` and ``alice@example.com`` are treated as the same
    address everywhere (#371).
    """
    if not isinstance(raw, str):
        return None
    cleaned = unicodedata.normalize("NFKC", raw).strip().lower()
    return cleaned or None
