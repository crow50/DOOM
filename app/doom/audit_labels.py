"""The one place an audit action is given a human name.

Two screens show audit actions: the account activity feed (and its filter), and
the history on an item or location.  They used to keep a map each, and the maps
drifted - actions were added to the code and to neither.

Each action has a *feed* wording, phrased for the person whose activity it is
("Added an item"), and optionally a *history* wording phrased for the object
("Item deleted").  Where the two read the same, only the feed wording is given.

Adding a call to ``record_audit(action="...")`` without an entry here fails
``tests/test_audit_labels.py``.  An unlisted action still displays, through a
readable fallback, because a feed that hides events it does not recognise is
worse than an ugly one - but it should never get that far.
"""

from __future__ import annotations

from typing import NamedTuple


class AuditLabel(NamedTuple):
    feed: str
    #: Wording on an item or location's history; the feed wording when absent.
    history: str | None = None


AUDIT_LABELS: dict[str, AuditLabel] = {
    # Signing in and out
    "login": AuditLabel("Signed in"),
    "logout": AuditLabel("Signed out"),
    "login_failed": AuditLabel("Failed sign-in attempt"),
    "login_blocked": AuditLabel("Sign-in blocked (account locked)"),
    "account_locked": AuditLabel("Account locked after repeated failures"),
    "login_password_accepted": AuditLabel("Password accepted, second factor pending"),
    "login_recovery_code": AuditLabel("Signed in with a recovery code"),
    "login_second_factor_failed": AuditLabel("Failed second-factor check"),
    # The account itself
    "register": AuditLabel("Account created"),
    "register_conflict": AuditLabel("Registration refused (username taken)"),
    "profile_updated": AuditLabel("Profile updated"),
    "email_changed": AuditLabel("Email address changed"),
    "email_change_denied": AuditLabel("Email change refused"),
    "password_changed": AuditLabel("Password changed"),
    "password_change_failed": AuditLabel("Failed password change"),
    "audit_exported": AuditLabel("Exported the activity log"),
    # Two-factor authentication
    "totp_enrolment_started": AuditLabel("Started two-factor setup"),
    "totp_enrol_denied": AuditLabel("Two-factor setup refused"),
    "totp_confirm_failed": AuditLabel("Failed two-factor confirmation"),
    "totp_enabled": AuditLabel("Two-factor enabled"),
    "totp_disabled": AuditLabel("Two-factor disabled"),
    "totp_disable_denied": AuditLabel("Two-factor disable refused"),
    "recovery_codes_regenerated": AuditLabel("Recovery codes regenerated"),
    # Sessions
    "session_revoked": AuditLabel("Ended a session"),
    "session_revoke_failed": AuditLabel("Failed to end a session"),
    "other_sessions_ended": AuditLabel("Ended all other sessions"),
    "sessions_revoked_by_operator": AuditLabel("Sessions ended by the operator"),
    # Locations
    "location_created": AuditLabel("Created a location", "Location created"),
    "location_updated": AuditLabel("Updated a location", "Details edited"),
    "location_deleted": AuditLabel("Deleted a location", "Location deleted"),
    # Items
    "item_created": AuditLabel("Added an item"),
    "item_updated": AuditLabel("Updated an item", "Details edited"),
    "item_deleted": AuditLabel("Deleted an item", "Item deleted"),
    "item_moved": AuditLabel("Moved an item"),
    "item_quantity_adjusted": AuditLabel("Adjusted a quantity"),
    "item_checked_out": AuditLabel("Checked an item out"),
    "item_returned": AuditLabel("Returned an item"),
    "barcode_lookup": AuditLabel("Looked up a barcode"),
    "barcode_lookup_failed": AuditLabel("Barcode lookup failed"),
    # Files and links
    "upload_stored": AuditLabel("Uploaded a file", "File uploaded"),
    "upload_rejected": AuditLabel("Upload rejected"),
    "upload_deleted": AuditLabel("Deleted a file", "File deleted"),
    "link_added": AuditLabel("Added a documentation link", "Documentation link added"),
    # Sharing
    "share_updated": AuditLabel("Changed sharing settings", "Sharing settings changed"),
    "share_token_rotated": AuditLabel(
        "Issued a new share link",
        "Share link rotated - previous labels stopped working",
    ),
    "share_viewed": AuditLabel("A shared link was opened", "Shared link opened"),
    "share_pin_accepted": AuditLabel("Share PIN accepted"),
    "share_pin_rejected": AuditLabel("Share PIN rejected"),
    # NFC tags
    "nfc_tag_registered": AuditLabel("Registered an NFC tag", "NFC tag registered"),
    "nfc_tag_reassigned": AuditLabel("Reassigned an NFC tag", "NFC tag reassigned"),
    # Refusals
    "access_denied": AuditLabel("Blocked access attempt"),
}


def _fallback(action: str) -> str:
    return action.replace("_", " ").capitalize()


def feed_label(action: str) -> str:
    """Wording for the activity feed and its filter."""
    entry = AUDIT_LABELS.get(action)
    return entry.feed if entry else _fallback(action)


def history_label(action: str) -> str:
    """Wording for an item or location's history."""
    entry = AUDIT_LABELS.get(action)
    if entry is None:
        return _fallback(action)
    return entry.history or entry.feed
