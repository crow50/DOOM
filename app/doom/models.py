"""Database models.

Two structural decisions carry most of the security weight here.

**UUID primary keys everywhere.**  There is no /items/1 to increment toward
/items/2.  Enumeration is not merely blocked by an authorisation check, it is
uninteresting: guessing a valid identifier is as hard as guessing a token.
This does not replace ownership filtering, it removes the cheap reconnaissance
that usually precedes it.

**One tree for every physical thing.**  A warehouse, a shelf and a tote are all
``Location`` rows differing by ``kind``.  A bin is simply a node that holds
items.  Because there is one type rather than two, labelling, sharing and
ownership checks have exactly one implementation each - and a control that
exists once cannot be applied inconsistently.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    text,
    UniqueConstraint,
    func,
    select,
)
from sqlalchemy.dialects.postgresql import CITEXT, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from . import validation as v
from .extensions import db
from .searchindex import ITEM_VECTOR, LOCATION_VECTOR, TRGM_OPS


def fts_index(name: str, vector: str) -> Index:
    """A GIN index on a ``to_tsvector`` expression (see ``searchindex``)."""
    return Index(name, text(vector), postgresql_using="gin")


def trgm_index(name: str, column: str) -> Index:
    """A ``pg_trgm`` GIN index on one column, so ``ILIKE '%term%'`` can use it."""
    return Index(
        name, column, postgresql_using="gin", postgresql_ops={column: TRGM_OPS}
    )


def _uuid() -> uuid.UUID:
    return uuid.uuid4()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_share_token() -> str:
    """256 bits of entropy, URL-safe."""
    return secrets.token_urlsafe(v.SHARE_TOKEN_BYTES)


def new_code(alphabet: str, length: int) -> str:
    """``length`` characters drawn uniformly from ``alphabet`` by the CSPRNG.

    The one generator for "a code a person reads off paper": label short codes
    and recovery codes. Each character carries log2(len(alphabet)) bits, so the
    caller's alphabet and length are what set the entropy.
    """
    return "".join(secrets.choice(alphabet) for _ in range(length))


def new_short_code() -> str:
    """Human-readable label code, from an alphabet with no ambiguous glyphs."""
    return new_code(v.SHORT_CODE_ALPHABET, v.SHORT_CODE_LENGTH)


class UUIDMixin:
    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=_uuid
    )


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(),
        onupdate=func.now(),
    )


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

class User(UUIDMixin, TimestampMixin, db.Model):
    __tablename__ = "users"

    # CITEXT makes the unique index itself case-insensitive.  Application code
    # also casefolds before writing, so "Admin" cannot be registered against
    # an existing "admin" even if a future code path forgets to normalise.
    username: Mapped[str] = mapped_column(CITEXT, unique=True, nullable=False)

    # Argon2id encoded string: algorithm, parameters and salt travel with the
    # hash, which is what lets check_needs_rehash upgrade cost silently later.
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    is_active_flag: Mapped[bool] = mapped_column(
        "is_active", Boolean, nullable=False, default=True
    )

    # Bumped on password change or "sign out everywhere".  The user loader
    # compares this against the value stored in the session, so every issued
    # cookie is invalidated at once without a server-side session store (T-06).
    session_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # --- optional profile ---------------------------------------------------
    # All nullable. None of it is required to use the system, because none of
    # it is needed to use the system - data you do not hold cannot leak.
    # Email is normalised lowercase and unique (case-insensitively) when set.
    # Once verified via a one-time code, it can be used for self-service
    # password reset when a delivery process is configured (#371).
    display_name: Mapped[str | None] = mapped_column(String(v.DISPLAY_NAME_MAX))
    email: Mapped[str | None] = mapped_column(String(v.EMAIL_MAX))
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    email_verify_code_hash: Mapped[str | None] = mapped_column(String(255))
    email_verify_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    email_verify_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    email_verify_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    timezone: Mapped[str | None] = mapped_column(String(v.TIMEZONE_MAX))

    # --- second factor (ASVS 5.0.0-6.3.3) -----------------------------------
    # The secret is written when enrolment starts and the timestamp only once a
    # code from it has been verified, which is the whole reason they are two
    # columns: an account that has scanned a QR code but never proved it can
    # produce a code must not be locked out of its own login. Until
    # totp_confirmed_at is set this account is still single-factor and the
    # pending secret is simply unused.
    #: The seed, sealed with the TOTP key and the user's id (#65). Read and written
    #: through the ``totp_secret`` property below, never directly.
    totp_secret_enc: Mapped[str | None] = mapped_column(String(160))
    #: The seed as it was stored before #65. Only ever read, so an account enrolled
    #: before the upgrade keeps working until ``flask db-deploy`` seals it (right
    #: after the migration), and then it is NULL. Dropped in a later release, once
    #: no rollback is expected to need it.
    _totp_secret_legacy: Mapped[str | None] = mapped_column("totp_secret", String(64))
    totp_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # A one-time reset code issued by the operator (CONTROL-6.4.3): the hash of the
    # code, when it stops working, and wrong tries so far. All empty unless one is out.
    reset_code_hash: Mapped[str | None] = mapped_column(String(255))
    reset_code_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reset_code_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )

    # The last time step a code was accepted for. A drift tolerance is also a
    # replay window; recording the step consumed is what closes it.
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)

    recovery_codes: Mapped[list["RecoveryCode"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    passkeys: Mapped[list["UserPasskey"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    reset_tokens: Mapped[list["PasswordResetToken"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )

    locations: Mapped[list["Location"]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )
    items: Mapped[list["Item"]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )

    __table_args__ = (
        CheckConstraint(
            f"char_length(username) BETWEEN {v.USERNAME_MIN} AND {v.USERNAME_MAX}",
            name="ck_users_username_length",
        ),
        CheckConstraint("failed_login_count >= 0", name="ck_users_failed_count"),
        Index(
            "uq_users_email_lower",
            text("lower(email)"),
            unique=True,
            postgresql_where=text("email IS NOT NULL"),
        ),
    )

    @property
    def has_verified_email(self) -> bool:
        """True when an email address is set and has been verified with a code (#371)."""
        return bool(self.email and self.email_verified_at is not None)

    @property
    def has_pending_email_verification(self) -> bool:
        """True when an unverified email currently has an active verification code."""
        return bool(
            self.email
            and self.email_verified_at is None
            and self.email_verify_code_hash is not None
            and self.email_verify_expires_at is not None
            and self.email_verify_expires_at > utcnow()
            and self.email_verify_attempts < v.EMAIL_VERIFY_MAX_ATTEMPTS
        )

    @property
    def has_totp(self) -> bool:
        """True when a second factor is enrolled *and* proven.

        Asks whether a seed is stored, not whether it can be opened: an account
        whose seed cannot be read (the key was lost) must still be asked for its
        second factor. Treating it as "no factor" would switch the factor off.
        """
        stored = bool(self.totp_secret_enc or self._totp_secret_legacy)
        return stored and self.totp_confirmed_at is not None

    @property
    def has_passkeys(self) -> bool:
        """True when the account has at least one registered passkey (#372)."""
        return bool(self.passkeys)

    @property
    def totp_secret(self) -> str | None:
        """The seed in the clear, or None when there is none or it cannot be opened.

        Opens ``totp_secret_enc`` with the configured key and this user's id
        (#65). Falls back to the legacy plain column until it has been sealed.
        An unreadable seed is logged and reads as None, so the account can only
        sign in with a recovery code; it is never read as "no second factor"
        (see ``has_totp``).
        """
        if self.totp_secret_enc:
            from .security import totp_seed

            return totp_seed.read(self)
        return self._totp_secret_legacy

    @totp_secret.setter
    def totp_secret(self, value: str | None) -> None:
        """Seal the seed (or clear it). The plain column is always emptied."""
        self._totp_secret_legacy = None
        if value is None:
            self.totp_secret_enc = None
            return
        from .security import totp_seed

        if self.id is None:
            # The id is bound into the ciphertext, and a new row has none until
            # it is flushed, so give it one now.
            self.id = _uuid()
        self.totp_secret_enc = totp_seed.seal(value, self.id)

    # --- Flask-Login interface ---------------------------------------------
    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def is_anonymous(self) -> bool:
        return False

    @property
    def is_active(self) -> bool:
        return self.is_active_flag

    def get_id(self) -> str:
        return str(self.id)

    # --- lockout ------------------------------------------------------------
    @property
    def is_locked(self) -> bool:
        if self.locked_until is None:
            return False
        return self.locked_until > utcnow()

    def lock_duration(self) -> timedelta:
        """Escalating backoff, hard-capped.

        The cap is the security decision, not the escalation (T-31).  Lockout
        keyed on a username is itself a denial-of-service primitive: anyone who
        knows a username can trigger it deliberately.  An uncapped or
        admin-only unlock turns that into an indefinite outage the victim
        cannot clear.  Capping at fifteen minutes keeps online guessing
        hopeless while bounding what a griefer achieves, and the lock lifts
        itself with no operator involvement.
        """
        steps = v.LOCKOUT_BACKOFF_SECONDS
        over = max(0, self.failed_login_count - v.LOCKOUT_THRESHOLD)
        seconds = steps[min(over, len(steps) - 1)]
        return timedelta(seconds=min(seconds, v.LOCKOUT_MAX_SECONDS))

    @property
    def label(self) -> str:
        """Name to show in activity trails."""
        return self.display_name or self.username

    def __repr__(self) -> str:
        return f"<User {self.username}>"


class UserSession(UUIDMixin, db.Model):
    """One signed-in device or browser.

    ``session_version`` already gave a blunt "sign out everywhere" (T-06), but
    ASVS 3.3.4 asks for something finer: that a user can *see* their active
    sessions and end any one of them. You cannot revoke what you cannot
    enumerate, and "is anything else signed in as me right now?" is a question
    a person should be able to answer.

    The row is the authority. ``blueprints/auth.load_user`` checks it on every
    request, so revoking one takes effect immediately rather than at the next
    login.

    Only a truncated user-agent and the source address are kept — enough to
    recognise your own devices, and not a browsing history.
    """

    __tablename__ = "user_sessions"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    ip: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(200))

    #: Set rather than deleted, so "this session was ended, and when" survives
    #: as evidence.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    user: Mapped["User"] = relationship()

    __table_args__ = (
        Index("ix_user_sessions_user", "user_id", "revoked_at"),
    )

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None

    @classmethod
    def live_for(cls, user):
        """A SELECT of this user's sessions that have not been ended.

        The one definition of "live": every listing, cap and bulk revocation
        starts here, so none of them can forget the revoked_at test.
        """
        return select(cls).where(cls.user_id == user.id, cls.revoked_at.is_(None))

    def end(self) -> bool:
        """End this session. The one place ``revoked_at`` is set.

        False if it had already ended, in which case the original time stays:
        "this session was ended, and when" is evidence (see ``revoked_at``).
        """
        if self.revoked_at is not None:
            return False
        self.revoked_at = utcnow()
        return True

    @property
    def short_agent(self) -> str:
        """A recognisable label, not a fingerprint."""
        agent = self.user_agent or ""
        for name in ("Edg", "Chrome", "Firefox", "Safari", "curl"):
            if name in agent:
                platform = (
                    "Android" if "Android" in agent else
                    "iPhone" if "iPhone" in agent else
                    "Windows" if "Windows" in agent else
                    "Mac" if "Macintosh" in agent else
                    "Linux" if "Linux" in agent else ""
                )
                return f"{name}{' on ' + platform if platform else ''}"
        return "Unknown device"


class PasswordResetToken(UUIDMixin, db.Model):
    """Single-use, time-bounded token for self-service email password reset (#371).

    Only the SHA-256 hex digest of a 256-bit URL-safe token is stored, matching
    ``WorkspaceInvite.code_hash``: a database read cannot be turned into a reset link.
    """

    __tablename__ = "password_reset_tokens"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    user: Mapped["User"] = relationship(back_populates="reset_tokens")

    __table_args__ = (
        Index("ix_password_reset_tokens_user", "user_id", "created_at"),
    )

    @property
    def is_usable(self) -> bool:
        return self.used_at is None and self.expires_at > utcnow()


class UserPasskey(UUIDMixin, db.Model):
    """A WebAuthn / FIDO2 discoverable passkey bound to one account (#372).

    Stores the raw credential identifier, CBOR-encoded COSE public key, and
    signature counter for cloned-authenticator detection. Uses ``user.id.bytes``
    as the opaque WebAuthn user handle so no PII is written to authenticators.
    """

    __tablename__ = "user_passkeys"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    credential_id: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sign_count: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    name: Mapped[str] = mapped_column(String(v.PASSKEY_NAME_MAX), nullable=False)
    transports: Mapped[str | None] = mapped_column(String(120))
    backup_eligible: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    backup_state: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    user: Mapped["User"] = relationship(back_populates="passkeys")

    __table_args__ = (
        Index("ix_user_passkeys_user", "user_id"),
        CheckConstraint(
            f"char_length(name) BETWEEN 1 AND {v.PASSKEY_NAME_MAX}",
            name="ck_user_passkeys_name_length",
        ),
        CheckConstraint("sign_count >= 0", name="ck_user_passkeys_sign_count"),
    )

    @property
    def transport_list(self) -> list[str]:
        if not self.transports:
            return []
        return [t for t in self.transports.split(",") if t in v.PASSKEY_TRANSPORTS]


# ---------------------------------------------------------------------------
# Shareable mixin
# ---------------------------------------------------------------------------

class ShareableMixin:
    """Capability-URL sharing for a node.

    The token identifies; the session authorizes.  Possession of a token
    resolves to a deliberately reduced public view and never to an editing
    surface - see security/serializers.py (T-36).
    """

    visibility: Mapped[str] = mapped_column(
        Enum(*v.VISIBILITY_LEVELS, name="visibility_level"),
        nullable=False,
        default="private",          # private unless explicitly shared
    )

    share_token: Mapped[str | None] = mapped_column(String(64), unique=True)
    short_code: Mapped[str | None] = mapped_column(String(16), unique=True)

    # Optional second factor for a shared URL.  Argon2id-hashed like any other
    # credential - a PIN stored in the clear would be worse than no PIN, since
    # it invites reuse of something the user already types elsewhere.
    share_pin_hash: Mapped[str | None] = mapped_column(String(255))

    # Optional end of the link's life. NULL, the default and the state of every
    # link made before this column existed, means it does not expire. A link
    # past this moment is dead to the public exactly like an unshared one: the
    # lookup in ``nodes.find_shared`` filters on it, so no route can forget to
    # (T-76).
    share_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    @property
    def is_shared(self) -> bool:
        """The owner's setting: sharing is on. It may have run out; see is_live."""
        return self.visibility == "shared" and bool(self.share_token)

    @property
    def is_expired(self) -> bool:
        return self.share_expires_at is not None and utcnow() >= self.share_expires_at

    @property
    def is_live(self) -> bool:
        """Sharing is on and the link has not run out: it opens for a stranger."""
        return self.is_shared and not self.is_expired


# ---------------------------------------------------------------------------
# Locations
# ---------------------------------------------------------------------------

class RecoveryCode(UUIDMixin, db.Model):
    """One single-use way back in when the authenticator is gone.

    Recovery codes are the part of a second factor that decides whether it is
    adopted or resented. Without them, a lost phone is an account nobody can
    reach and an operator command somebody has to be awake for; with them, the
    second factor is something a person will actually turn on.

    They are credentials, so they are stored exactly as passwords are: Argon2id,
    one row per code, never in the clear after the page that shows them. A code
    is marked used rather than deleted, so "this account spent its last two
    recovery codes on Tuesday" survives as evidence - which is what a stolen
    set looks like from the outside.
    """

    __tablename__ = "recovery_codes"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    code_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    user: Mapped["User"] = relationship(back_populates="recovery_codes")

    @property
    def is_spent(self) -> bool:
        return self.used_at is not None


class Location(UUIDMixin, TimestampMixin, ShareableMixin, db.Model):
    """A node in the physical tree: warehouse, zone, rack, shelf, bin or tote.

    Multiple roots per owner is what "manage several warehouses" means: a
    Location with ``parent_id IS NULL`` is a top-level site.
    """

    __tablename__ = "locations"

    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    #: Who owns the data (D-55): the workspace, not the person who made the row.
    #: ``owner_id`` above is the creator and stays, but every read is scoped by
    #: this column. Filled from the creator's workspace when not given.
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("locations.id", ondelete="CASCADE")
    )

    kind: Mapped[str] = mapped_column(
        Enum(*v.LOCATION_KINDS, name="location_kind"), nullable=False, default="bin"
    )
    name: Mapped[str] = mapped_column(String(v.LOCATION_NAME_MAX), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)

    #: Postal address. Meaningful only on a site; a bin has a position, not an
    #: address.
    #:
    #: The most sensitive column in the schema. Everything else records what
    #: someone owns; this records where to drive to take it. It is absent from
    #: the public share serializers by construction, and a test asserts that it
    #: stays absent (T-37).
    address: Mapped[str | None] = mapped_column(String(v.ADDRESS_MAX))

    #: Cached tree depth, bounded so a runaway or cyclic structure cannot
    #: produce a tree that is expensive to walk or render.
    depth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    owner: Mapped["User"] = relationship(back_populates="locations")
    parent: Mapped["Location | None"] = relationship(
        remote_side="Location.id", back_populates="children"
    )
    children: Mapped[list["Location"]] = relationship(
        back_populates="parent", cascade="all, delete-orphan",
        order_by="Location.name",
    )
    items: Mapped[list["Item"]] = relationship(
        back_populates="location", order_by="Item.name"
    )

    __table_args__ = (
        CheckConstraint(
            f"char_length(name) BETWEEN 1 AND {v.LOCATION_NAME_MAX}",
            name="ck_locations_name_length",
        ),
        CheckConstraint(
            f"notes IS NULL OR char_length(notes) <= {v.NOTES_MAX}",
            name="ck_locations_notes_length",
        ),
        CheckConstraint(
            f"depth BETWEEN 0 AND {v.LOCATION_DEPTH_MAX}", name="ck_locations_depth"
        ),
        CheckConstraint("id <> parent_id", name="ck_locations_not_self_parent"),
        # Every ownership-filtered lookup hits this pair, so it is the index
        # that matters most for the authorisation path.
        Index("ix_locations_workspace_parent", "workspace_id", "parent_id"),
        # Search (#128): see doom/searchindex.py and blueprints/search.py.
        fts_index("ix_locations_fts", LOCATION_VECTOR),
        trgm_index("ix_locations_name_trgm", "name"),
        trgm_index("ix_locations_notes_trgm", "notes"),
        trgm_index("ix_locations_address_trgm", "address"),
    )

    @property
    def display_name(self) -> str:
        """Same name as an Item's, so a page that shows either kind can ask for
        one thing. A Location is always named (``ck_locations_name_length``)."""
        return self.name

    @property
    def kind_label(self) -> str:
        return v.LOCATION_KIND_LABELS.get(self.kind, self.kind)

    @property
    def can_hold_items(self) -> bool:
        """Every location can hold items.

        Kept as a property so callers read declaratively, but there is no
        longer a rule behind it. The previous version restricted items to
        shelves, bins and totes - an invention the interface never explained
        and the physical world does not obey.
        """
        return True

    def __repr__(self) -> str:
        return f"<Location {self.kind}:{self.name}>"


# ---------------------------------------------------------------------------
# Items
# ---------------------------------------------------------------------------

class Item(UUIDMixin, TimestampMixin, ShareableMixin, db.Model):
    __tablename__ = "items"

    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    #: Who owns the data (D-55): the workspace, not the person who made the row.
    #: ``owner_id`` above is the creator and stays, but every read is scoped by
    #: this column. Filled from the creator's workspace when not given.
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    location_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("locations.id", ondelete="SET NULL")
    )

    #: Nullable on purpose.
    #:
    #: Requiring a name means requiring a decision before anything can be
    #: recorded, and the decision is the bottleneck this product exists to
    #: remove. An item needs a name OR a photo - see QuickCaptureForm.
    name: Mapped[str | None] = mapped_column(String(v.ITEM_NAME_MAX))
    description: Mapped[str | None] = mapped_column(Text)
    quantity: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    #: When the item was moved to the trash, or None (#75, D-58). Every ordinary query
    #: skips a trashed item (see the listener at the end of this file); only the trash
    #: page, restore and purge ask for them. Its photos and files stay until purge.
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    #: A product barcode (GS1 GTIN) or a vendor's part number: 4 to 40 letters, digits and . _ -,
    #: enforced at every entry point (validation.BARCODE_RE, D-76). A barcode is
    #: attacker-controlled input arriving through a camera (T-43) - anyone can print one.
    barcode: Mapped[str | None] = mapped_column(String(40), index=True)

    owner: Mapped["User"] = relationship(back_populates="items")
    location: Mapped["Location | None"] = relationship(back_populates="items")
    movements: Mapped[list["Movement"]] = relationship(
        back_populates="item", cascade="all, delete-orphan",
        order_by="Movement.created_at.desc()",
    )
    checkouts: Mapped[list["Checkout"]] = relationship(
        back_populates="item", cascade="all, delete-orphan",
        order_by="Checkout.checked_out_at.desc()",
    )
    attachments: Mapped[list["Attachment"]] = relationship(
        primaryjoin="Item.id == Attachment.item_id",
        viewonly=True, order_by="Attachment.created_at",
    )

    __table_args__ = (
        CheckConstraint(
            f"name IS NULL OR char_length(name) BETWEEN 1 AND {v.ITEM_NAME_MAX}",
            name="ck_items_name_length",
        ),
        # The same allowlist at the database as in the form (validation.BARCODE_RE), which is
        # also what makes it safe to interpolate nowhere and bind everywhere.
        CheckConstraint(
            r"barcode IS NULL OR barcode ~ '^[A-Za-z0-9._-]{4,40}$'",
            name="ck_items_barcode_format",
        ),
        CheckConstraint(
            f"description IS NULL OR char_length(description) <= {v.DESCRIPTION_MAX}",
            name="ck_items_description_length",
        ),
        # The same bound the form enforces, restated where nothing can bypass
        # it - including a future script writing directly to the database.
        CheckConstraint(
            f"quantity BETWEEN {v.QUANTITY_MIN} AND {v.QUANTITY_MAX}",
            name="ck_items_quantity_range",
        ),
        Index("ix_items_workspace_location", "workspace_id", "location_id"),
        # The trash page and the purge look only at trashed rows.
        Index("ix_items_trashed", "workspace_id", "deleted_at",
              postgresql_where=text("deleted_at IS NOT NULL")),
        # Search (#128): see doom/searchindex.py and blueprints/search.py.
        fts_index("ix_items_fts", ITEM_VECTOR),
        trgm_index("ix_items_name_trgm", "name"),
        trgm_index("ix_items_description_trgm", "description"),
        trgm_index("ix_items_barcode_trgm", "barcode"),
    )

    @property
    def display_name(self) -> str:
        """What to show when the user has not named it yet.

        Presentation only. Every query still filters on ``owner_id``; this
        never participates in a lookup (T-43).
        """
        if self.name:
            return self.name
        when = self.created_at.strftime("%-d %b") if self.created_at else "recently"
        return f"Unnamed \u00b7 added {when}"

    @property
    def primary_photo(self) -> "Attachment | None":
        """The cover photo if one was chosen, else the oldest; the item's visual identity.

        Photographs are how an item is recognised when it has no name - the
        Sortly lesson. See docs/INSPIRATION.md.
        """
        photos = [a for a in self.attachments if a.kind == "photo"]
        for photo in photos:
            if photo.is_cover:
                return photo
        return min(photos, key=lambda a: a.created_at, default=None)

    @property
    def open_checkouts(self) -> list["Checkout"]:
        return [c for c in self.checkouts if c.returned_at is None]

    @property
    def quantity_out(self) -> int:
        """How many are currently in someone's hands."""
        return sum(c.quantity for c in self.open_checkouts)

    @property
    def quantity_available(self) -> int:
        """Total owned minus what is signed out.

        ``quantity`` stays the number owned. Checking something out does not
        reduce it - the thing still exists, it is just elsewhere - so the two
        figures answer different questions and both stay truthful.
        """
        return max(0, self.quantity - self.quantity_out)

    @property
    def is_checked_out(self) -> bool:
        return self.quantity_out > 0

    def __repr__(self) -> str:
        return f"<Item {self.name}>"


# ---------------------------------------------------------------------------
# Movements - the ledger the project is named after
# ---------------------------------------------------------------------------

class Movement(UUIDMixin, db.Model):
    """One recorded change of place or count.

    Adding to or removing from a bin is written as a movement rather than an
    in-place edit, so the audit trail is a by-product of ordinary use rather
    than a separate thing to remember to write (T-16).
    """

    __tablename__ = "movements"

    item_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("items.id", ondelete="CASCADE"), nullable=False
    )
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )

    from_location_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("locations.id", ondelete="SET NULL")
    )
    to_location_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("locations.id", ondelete="SET NULL")
    )

    delta_qty: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reason: Mapped[str | None] = mapped_column(String(v.MOVEMENT_REASON_MAX))

    #: What kind of change this was.  Closed: the set is ``validation.MOVEMENT_KINDS``
    #: and ``doom.movements.Kind`` is its enum.
    kind: Mapped[str] = mapped_column(String(16), nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    item: Mapped["Item"] = relationship(back_populates="movements")

    #: Who performed the movement. Nullable because a user may be deleted and
    #: the ledger outlives them - an entry with an unknown actor is still
    #: evidence that the change happened.
    actor: Mapped["User | None"] = relationship(foreign_keys=[actor_id])

    __table_args__ = (
        Index("ix_movements_item_created", "item_id", "created_at"),
        CheckConstraint(
            "kind IN (" + ", ".join(f"'{k}'" for k in v.MOVEMENT_KINDS) + ")",
            name="ck_movements_kind",
        ),
    )


# ---------------------------------------------------------------------------
# Custody
# ---------------------------------------------------------------------------

class Checkout(UUIDMixin, db.Model):
    """One period during which some quantity of an item is in someone's hands.

    Custody is not location.  An item that has been signed out still *belongs*
    in its bin - that is where it returns to - so ``Item.location_id`` is left
    alone and this row records who has it in the meantime.  Overwriting the
    location instead would lose the answer to "where does this live", which is
    the question the whole application exists to answer.

    Open rows (``returned_at IS NULL``) are what make an item unavailable.
    Closed rows stay forever: the ledger is the audit trail, so a returned
    checkout is evidence, not garbage to clean up (T-16).
    """

    __tablename__ = "checkouts"

    item_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("items.id", ondelete="CASCADE"), nullable=False
    )

    #: Who performed the action - always an account, always us.
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )

    #: Who physically has it.  Free text, because the holder usually is not a
    #: user of this system: a contractor, a crew, a job number.
    holder_name: Mapped[str] = mapped_column(String(v.HOLDER_NAME_MAX), nullable=False)

    quantity: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    #: Where it was taken from, so a return can put it back without the user
    #: having to remember.
    from_location_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("locations.id", ondelete="SET NULL")
    )

    checked_out_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    due_back_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    returned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    note: Mapped[str | None] = mapped_column(String(v.CHECKOUT_NOTE_MAX))

    item: Mapped["Item"] = relationship(back_populates="checkouts")
    actor: Mapped["User | None"] = relationship(foreign_keys=[actor_id])
    from_location: Mapped["Location | None"] = relationship(
        foreign_keys=[from_location_id]
    )

    __table_args__ = (
        CheckConstraint(
            f"quantity BETWEEN 1 AND {v.QUANTITY_MAX}", name="ck_checkouts_quantity"
        ),
        CheckConstraint(
            "returned_at IS NULL OR returned_at >= checked_out_at",
            name="ck_checkouts_return_after_issue",
        ),
        CheckConstraint(
            "char_length(holder_name) BETWEEN 1 AND "
            f"{v.HOLDER_NAME_MAX}",
            name="ck_checkouts_holder_length",
        ),
        # The index the availability calculation runs on.
        Index("ix_checkouts_item_open", "item_id", "returned_at"),
    )

    @property
    def is_open(self) -> bool:
        return self.returned_at is None

    @property
    def is_overdue(self) -> bool:
        if self.returned_at is not None or self.due_back_at is None:
            return False
        return self.due_back_at < utcnow()


# ---------------------------------------------------------------------------
# Attachments, links and tags - polymorphic over item OR location
# ---------------------------------------------------------------------------

class AttachedToMixin:
    """Attach a row to exactly one of an item or a location.

    Two nullable foreign keys with a CHECK enforcing exactly one, rather than
    a generic (object_type, object_id) pair.  The generic shape looks tidier
    and quietly discards referential integrity: nothing stops it pointing at a
    row that no longer exists, and no cascade can follow it.  Here the database
    still guarantees the target exists and still deletes children with it.
    """

    @staticmethod
    def _target_columns():
        return (
            mapped_column(
                UUID(as_uuid=True), ForeignKey("items.id", ondelete="CASCADE")
            ),
            mapped_column(
                UUID(as_uuid=True), ForeignKey("locations.id", ondelete="CASCADE")
            ),
        )


class Attachment(UUIDMixin, db.Model):
    """An uploaded photograph or document.

    Only ``stored_name`` ever reaches the filesystem, and it is a generated
    UUID.  ``original_name`` is retained purely for display and is never
    joined to a path - which is what makes traversal impossible by
    construction rather than by sanitising (T-11).
    """

    __tablename__ = "attachments"

    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    #: Who owns the data (D-55): the workspace, not the person who made the row.
    #: ``owner_id`` above is the creator and stays, but every read is scoped by
    #: this column. Filled from the creator's workspace when not given.
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    item_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("items.id", ondelete="CASCADE")
    )
    location_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("locations.id", ondelete="CASCADE")
    )

    kind: Mapped[str] = mapped_column(
        Enum("photo", "document", name="attachment_kind"), nullable=False
    )
    #: NOT unique. Deduplication means one file on disk can back several
    #: attachment rows — the same photo attached to two items costs one blob.
    #: Uniqueness of the *content* is what sha256 provides; this column is a
    #: pointer, and pointers repeat.
    stored_name: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    thumbnail_name: Mapped[str | None] = mapped_column(String(80))
    original_name: Mapped[str] = mapped_column(String(255), nullable=False)

    #: The type we determined by sniffing content, not the one the client
    #: claimed.  Responses are served with this value plus nosniff.
    content_type: Mapped[str] = mapped_column(String(80), nullable=False)
    byte_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    #: The photo chosen as its Item's cover (#47). At most one per item (a partial
    #: unique index below); none means the oldest photo is the cover, as before.
    is_cover: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "num_nonnulls(item_id, location_id) = 1",
            name="ck_attachments_one_target",
        ),
        CheckConstraint(
            f"byte_size > 0 AND byte_size <= {v.UPLOAD_MAX_BYTES}",
            name="ck_attachments_size",
        ),
        Index("ix_attachments_item", "item_id"),
        Index("uq_attachments_item_cover", "item_id", unique=True,
              postgresql_where=text("is_cover")),
        Index("ix_attachments_location", "location_id"),
        # Dedup lookup: "has this owner already stored these exact bytes?"
        Index("ix_attachments_workspace_sha", "workspace_id", "sha256"),
        # Filename search (#128).
        trgm_index("ix_attachments_original_name_trgm", "original_name"),
    )


class DocLink(UUIDMixin, db.Model):
    """A link to external documentation - a manual, a how-to, a datasheet.

    The URL is stored and rendered, never fetched.  Fetching it server-side
    would make this field a request-forgery primitive pointed straight at the
    internal network, where ``db`` and ``cache`` resolve by hostname (T-25).
    """

    __tablename__ = "doc_links"

    item_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("items.id", ondelete="CASCADE")
    )
    location_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("locations.id", ondelete="CASCADE")
    )

    label: Mapped[str] = mapped_column(String(v.LINK_LABEL_MAX), nullable=False)
    url: Mapped[str] = mapped_column(String(v.URL_MAX), nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "num_nonnulls(item_id, location_id) = 1", name="ck_doc_links_one_target"
        ),
        # Scheme allowlisting also happens in the form validator; restated here
        # so a direct database write cannot introduce a javascript: URL.
        CheckConstraint(
            "url LIKE 'http://%' OR url LIKE 'https://%'",
            name="ck_doc_links_url_scheme",
        ),
        # Link-label search (#128).
        trgm_index("ix_doc_links_label_trgm", "label"),
    )


class NfcTag(UUIDMixin, db.Model):
    """A physical NFC tag bound to a node.

    ``tag_uid`` is the serial number reported by the reader.  It is an
    identifier, never a credential: NDEF tags are cheap, unauthenticated and
    trivially cloned, so nothing is authorised on the strength of a UID alone
    (T-13).
    """

    __tablename__ = "nfc_tags"

    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    #: Who owns the data (D-55): the workspace, not the person who made the row.
    #: ``owner_id`` above is the creator and stays, but every read is scoped by
    #: this column. Filled from the creator's workspace when not given.
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    item_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("items.id", ondelete="CASCADE")
    )
    location_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("locations.id", ondelete="CASCADE")
    )

    tag_uid: Mapped[str] = mapped_column(String(64), nullable=False)
    written_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "num_nonnulls(item_id, location_id) = 1", name="ck_nfc_tags_one_target"
        ),
        # Scoped per workspace: two workspaces may legitimately record the same
        # cloned UID, and a global unique constraint would leak that fact between them.
        UniqueConstraint("workspace_id", "tag_uid", name="uq_nfc_tags_workspace_uid"),
    )


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------

#: First link in the hash chain. A row whose ``prev_hash`` is this is claiming
#: to be the beginning of history, which is itself a checkable fact.
GENESIS_HASH = "0" * 64


class AuditLog(UUIDMixin, db.Model):
    """Append-only, tamper-evident record of security-relevant events.

    Denied access is recorded as well as granted: a run of 404s against
    identifiers belonging to another account is the signature of enumeration,
    and it is invisible unless the misses are written down (T-16, T-18).

    **Two mechanisms make this history hard to rewrite quietly (T-45).**

    *Append-only at the database.* ``UPDATE`` and ``DELETE`` are revoked on this
    table for the application's role, so even a complete SQL injection through
    the app can only add rows to it. The revoke lives in ``flask db-grants``,
    run by ``make upgrade`` — not in ``db/init/01-roles.sh``, which grants the
    broad four-verb default, and not in a migration, which would tie a security
    control to a schema revision (D-38). Other tables keep full DML.
    ``make verify-db-roles`` asserts it.

    *Hash-chained.* Each row carries the hash of the one before it, so editing
    or removing any row invalidates every hash after it. ``flask audit-verify``
    walks the chain and names the first divergence.

    **Self-contained by design.** ``actor_user_id`` deliberately has no foreign
    key, and ``actor_username`` is denormalised at write time. A cascade would
    be an ``UPDATE`` — which the revoke above forbids — and, more importantly,
    an audit trail should outlive the accounts it describes. Deleting a user
    must not rewrite what they did.
    """

    __tablename__ = "audit_log"

    #: No ForeignKey, on purpose. See the class docstring.
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))

    #: Captured at write time so the row still names a person after the account
    #: is gone.
    actor_username: Mapped[str | None] = mapped_column(String(v.USERNAME_MAX))

    action: Mapped[str] = mapped_column(String(64), nullable=False)
    object_type: Mapped[str | None] = mapped_column(String(32))
    object_id: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[str | None] = mapped_column(String(500))
    ip: Mapped[str | None] = mapped_column(String(64))

    #: The workspace the actor was acting in (#67, D-55). No ForeignKey either, for the
    #: same reason as ``actor_user_id``: the trail outlives what it describes. Rows
    #: written before this column existed, and events with no workspace (a failed
    #: sign-in), have None.
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    # --- chain ---------------------------------------------------------------
    #: Monotonic position. A gap in this sequence is evidence on its own, even
    #: before the hashes are checked.
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False, unique=True)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        Index("ix_audit_actor_created", "actor_user_id", "created_at"),
        Index("ix_audit_action_created", "action", "created_at"),
        Index("ix_audit_workspace_created", "workspace_id", "created_at"),
        Index("ix_audit_seq", "seq"),
    )

    def canonical(self) -> str:
        """Deterministic serialisation of the fields the chain protects.

        Field order and separator are fixed, values are never omitted, and the
        separator is a character that cannot appear in a hex hash or a
        timestamp. Any ambiguity here would let two different rows produce the
        same digest, which is the whole property being relied on.
        """
        parts = [
            str(self.seq),
            self.created_at.isoformat() if self.created_at else "",
            str(self.actor_user_id or ""),
            self.actor_username or "",
            self.action or "",
            self.object_type or "",
            self.object_id or "",
            self.detail or "",
            self.ip or "",
        ]
        # Added after rows already existed. A row with no workspace serialises
        # exactly as before, so every earlier hash still verifies; a row with one
        # protects it too. The prefix and the separator keep the two shapes apart.
        if self.workspace_id is not None:
            parts.append(f"ws:{self.workspace_id}")
        return "\x1f".join(parts)

    def compute_hash(self) -> str:
        payload = f"{self.prev_hash}\x1e{self.canonical()}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Workspaces (#67, D-55)
# ---------------------------------------------------------------------------

class Workspace(UUIDMixin, TimestampMixin, db.Model):
    """The household or organisation that owns an inventory.

    Ownership is moving from a user to a workspace: a member leaving must not
    take the inventory with them. This is the first step. Every user is the
    owner of a personal workspace, and the inventory tables still say
    ``owner_id`` until a later change moves them, so nothing here changes who
    can see what yet.
    """

    __tablename__ = "workspaces"

    name: Mapped[str] = mapped_column(String(v.WORKSPACE_NAME_MAX), nullable=False)
    #: True for the workspace made for one user when their account is created.
    personal: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    #: A backstop for missed offboarding, off unless an owner switches it on.
    inactivity_lockout_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    inactivity_lockout_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=v.INACTIVITY_LOCKOUT_DAYS_DEFAULT,
        server_default=text(str(v.INACTIVITY_LOCKOUT_DAYS_DEFAULT)),
    )

    members: Mapped[list["WorkspaceMember"]] = relationship(
        back_populates="workspace", cascade="all, delete-orphan"
    )

    __table_args__ = (
        CheckConstraint("inactivity_lockout_days >= 1", name="ck_workspaces_lockout_days"),
    )


class WorkspaceMember(UUIDMixin, db.Model):
    """One person's role in one workspace."""

    __tablename__ = "workspace_members"

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    role: Mapped[str] = mapped_column(
        Enum(*v.WORKSPACE_ROLES, name="workspace_role"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    #: Set when the workspace's inactivity lockout caught this member (D-55). A locked
    #: member keeps the row but cannot act in the workspace until an owner reactivates
    #: them. Owners are never locked.
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    workspace: Mapped["Workspace"] = relationship(back_populates="members")
    user: Mapped["User"] = relationship()

    __table_args__ = (
        UniqueConstraint("workspace_id", "user_id", name="uq_workspace_members_user"),
    )


class WorkspaceInvite(UUIDMixin, db.Model):
    """A single-use code that lets a signed-in person join a workspace in a role.

    Only the SHA-256 of the code is kept. The code is 144 bits from the CSPRNG, so a
    fast hash is enough (it is not a password), and the page that shows it shows it
    once. It expires, can be revoked, and is spent on first use.
    """

    __tablename__ = "workspace_invites"

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    role: Mapped[str] = mapped_column(
        Enum(*v.WORKSPACE_ROLES, name="workspace_role", create_type=False), nullable=False
    )
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    used_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )

    @property
    def is_usable(self) -> bool:
        return self.used_at is None and self.expires_at > utcnow()


class UserPasskey(UUIDMixin, db.Model):
    """A WebAuthn / FIDO2 discoverable passkey bound to one account (#372).

    Stores the raw credential identifier, CBOR-encoded COSE public key, and
    signature counter for cloned-authenticator detection. Uses ``user.id.bytes``
    as the opaque WebAuthn user handle so no PII is written to authenticators.
    """

    __tablename__ = "user_passkeys"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    credential_id: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sign_count: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    name: Mapped[str] = mapped_column(String(v.PASSKEY_NAME_MAX), nullable=False)
    transports: Mapped[str | None] = mapped_column(String(120))
    backup_eligible: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    backup_state: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    user: Mapped["User"] = relationship(back_populates="passkeys")

    __table_args__ = (
        Index("ix_user_passkeys_user", "user_id"),
        CheckConstraint(
            f"char_length(name) BETWEEN 1 AND {v.PASSKEY_NAME_MAX}",
            name="ck_user_passkeys_name_length",
        ),
        CheckConstraint("sign_count >= 0", name="ck_user_passkeys_sign_count"),
    )

    @property
    def transport_list(self) -> list[str]:
        if not self.transports:
            return []
        return [t for t in self.transports.split(",") if t in v.PASSKEY_TRANSPORTS]


# ---------------------------------------------------------------------------
# Invariants kept by the model layer, so no creation path can forget them
# ---------------------------------------------------------------------------

from sqlalchemy import event, insert  # noqa: E402


@event.listens_for(User, "after_insert")
def _give_the_user_a_personal_workspace(mapper, connection, user):
    """Every user owns a workspace of their own from the moment they exist (#67, D-55).

    Core inserts, because a session cannot be used inside a flush. Registering,
    seeding, the tests and any future creation path all get it without calling
    anything.
    """
    workspace_id = uuid.uuid4()
    name = f"{user.display_name or user.username}'s workspace"[: v.WORKSPACE_NAME_MAX]
    connection.execute(insert(Workspace.__table__).values(
        id=workspace_id, name=name, personal=True,
        inactivity_lockout_enabled=False,
        inactivity_lockout_days=v.INACTIVITY_LOCKOUT_DAYS_DEFAULT,
    ))
    connection.execute(insert(WorkspaceMember.__table__).values(
        id=uuid.uuid4(), workspace_id=workspace_id, user_id=user.id, role="owner",
    ))


def _fill_workspace_from_creator(mapper, connection, row):
    """A row made without a workspace belongs to its creator's personal workspace."""
    if row.workspace_id is not None:
        return
    row.workspace_id = connection.execute(
        select(WorkspaceMember.workspace_id)
        .join(Workspace, Workspace.id == WorkspaceMember.workspace_id)
        .where(WorkspaceMember.user_id == row.owner_id, Workspace.personal.is_(True))
        .order_by(WorkspaceMember.created_at)
        .limit(1)
    ).scalar_one()


for _model in (Location, Item, Attachment, NfcTag):
    event.listen(_model, "before_insert", _fill_workspace_from_creator)


# ---------------------------------------------------------------------------
# A trashed item is invisible to every ordinary query (#75, D-58)
# ---------------------------------------------------------------------------

from sqlalchemy import event as _event  # noqa: E402
from sqlalchemy.orm import Session as _Session, with_loader_criteria  # noqa: E402


@_event.listens_for(_Session, "do_orm_execute")
def _hide_trashed_items(state):
    """Add ``deleted_at IS NULL`` to every SELECT that touches Item.

    One rule here instead of a filter in each of the dozens of places that read items
    (lists, search, locations, labels, share links, movements, the account counts):
    a filter someone forgets would show a deleted item, or let a share link outlive
    the delete. A query that needs trashed rows says so with the execution option
    ``include_trashed=True``; only the trash page, restore and purge do.

    Relationship loads are left alone on purpose, so deleting a location still sees
    every item under it, trashed or not, and cascades work on the whole set.
    """
    if (
        state.is_select
        and not state.is_column_load
        and not state.is_relationship_load
        and not state.execution_options.get("include_trashed", False)
    ):
        state.statement = state.statement.options(
            with_loader_criteria(Item, lambda cls: cls.deleted_at.is_(None), include_aliases=True)
        )
