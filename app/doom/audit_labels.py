"""The one place an audit action is named, and given its human wording.

Every audit action is a member of ``AuditAction``, a ``StrEnum`` whose value is exactly the
string stored in ``audit_log.action`` (so nothing stored changes, and neither does the hash
chain) and whose ``label`` is the wording shown wherever it appears: the account activity
feed and its filter, the workspace audit page, the CSV export and the history on an item or
place. They used to keep a map each, and the maps drifted (#110); then one dict beside 73
bare-string call sites (#200). Now a call site names a member, so a misspelled or unlabelled
action fails at import, and ``record_audit`` refuses anything that is not a member.

Adding an action is one member below. An old row whose action the code no longer emits still
displays, through a readable fallback, because a feed that hides events it does not recognise
is worse than an ugly one; it is not offered as a filter. Never rename a value: rows already
written carry it (``tests/audit_labels_frozen.json`` pins every stored value and its wording).
"""

from __future__ import annotations

from enum import StrEnum


class AuditAction(StrEnum):
    """An audit action: its stored value, and its label."""

    label: str

    def __new__(cls, value: str, label: str):
        member = str.__new__(cls, value)
        member._value_ = value
        member.label = label
        return member

    @classmethod
    def known(cls, value: object) -> bool:
        """Whether ``value`` is a stored action this code can still emit."""
        return isinstance(value, str) and value in cls._value2member_map_

    # Signing in and out
    LOGIN = ("login", "Signed in")
    LOGOUT = ("logout", "Signed out")
    LOGIN_FAILED = ("login_failed", "Failed sign-in attempt")
    LOGIN_BLOCKED = ("login_blocked", "Sign-in blocked (account locked)")
    ACCOUNT_LOCKED = ("account_locked", "Account locked after repeated failures")
    LOGIN_PASSWORD_ACCEPTED = ("login_password_accepted", "Password accepted, second factor pending")
    LOGIN_RECOVERY_CODE = ("login_recovery_code", "Signed in with a recovery code")
    LOGIN_SECOND_FACTOR_FAILED = ("login_second_factor_failed", "Failed second-factor check")
    LOGIN_PASSKEY = ("login_passkey", "Signed in with a passkey")
    LOGIN_PASSKEY_FAILED = ("login_passkey_failed", "Failed passkey sign-in")
    PASSKEY_CLONE_SUSPECTED = ("passkey_clone_suspected", "Passkey sign-in refused (counter mismatch)")
    # The account itself
    REGISTER = ("register", "Account created")
    REGISTER_CONFLICT = ("register_conflict", "Registration refused (username taken)")
    PROFILE_UPDATED = ("profile_updated", "Profile updated")
    EMAIL_CHANGED = ("email_changed", "Email address changed")
    EMAIL_CHANGE_DENIED = ("email_change_denied", "Email change refused")
    EMAIL_VERIFICATION_SENT = ("email_verification_sent", "Email verification code sent")
    EMAIL_VERIFIED = ("email_verified", "Email address verified")
    EMAIL_VERIFY_FAILED = ("email_verify_failed", "Email verification code refused")
    PASSWORD_CHANGED = ("password_changed", "Password changed")
    PASSWORD_CHANGE_FAILED = ("password_change_failed", "Failed password change")
    AUDIT_EXPORTED = ("audit_exported", "Exported the activity log")
    # Two-factor authentication
    TOTP_ENROLMENT_STARTED = ("totp_enrolment_started", "Started two-factor setup")
    TOTP_ENROL_DENIED = ("totp_enrol_denied", "Two-factor setup refused")
    TOTP_CONFIRM_FAILED = ("totp_confirm_failed", "Failed two-factor confirmation")
    TOTP_ENABLED = ("totp_enabled", "Two-factor enabled")
    TOTP_DISABLED = ("totp_disabled", "Two-factor disabled")
    TOTP_RESET_BY_OPERATOR = ("totp_reset_by_operator", "Two-factor cleared by the operator")
    PASSKEY_REGISTERED = ("passkey_registered", "Added a passkey")
    PASSKEY_REGISTER_DENIED = ("passkey_register_denied", "Adding a passkey refused")
    PASSKEY_RENAMED = ("passkey_renamed", "Renamed a passkey")
    PASSKEY_DELETED = ("passkey_deleted", "Removed a passkey")
    PASSKEY_DELETE_DENIED = ("passkey_delete_denied", "Removing a passkey refused")
    PASSKEYS_RESET_BY_OPERATOR = ("passkeys_reset_by_operator", "Passkeys cleared by the operator")
    PASSWORD_RESET_CODE_ISSUED = ("password_reset_code_issued", "Password reset code issued by the operator")
    PASSWORD_RESET_BY_CODE = ("password_reset_by_code", "Password reset with an operator code")
    PASSWORD_RESET_CODE_REFUSED = ("password_reset_code_refused", "Password reset code refused")
    PASSWORD_RESET_REQUESTED = ("password_reset_requested", "Password reset requested by email")
    PASSWORD_RESET_BY_EMAIL = ("password_reset_by_email", "Password reset with an email link")
    PASSWORD_RESET_TOKEN_REFUSED = ("password_reset_token_refused", "Password reset token refused")
    SHARE_ENABLE_DENIED = ("share_enable_denied", "Turning sharing on refused (wrong password)")
    SHARE_ROTATE_DENIED = ("share_rotate_denied", "Issuing a new share link refused (wrong password)")
    TRASH_EMPTY_DENIED = ("trash_empty_denied", "Emptying the trash refused (wrong password)")
    LOCATION_DELETE_DENIED = ("location_delete_denied", "Deleting a location refused (wrong password)")
    ACCOUNT_DELETE_DENIED = ("account_delete_denied", "Deleting the account refused (wrong password)")
    ACCOUNT_DELETED = ("account_deleted", "Deleted an account")
    ACCOUNT_SESSIONS_ENDED = ("account_sessions_ended", "Sessions ended because the account was deleted")
    WORKSPACE_DELETED_WITH_ACCOUNT = ("workspace_deleted_with_account", "Workspace erased with its last member's account")
    TOTP_DISABLE_DENIED = ("totp_disable_denied", "Two-factor disable refused")
    RECOVERY_CODES_REGENERATED = ("recovery_codes_regenerated", "Recovery codes regenerated")
    RECOVERY_CODES_REGENERATE_DENIED = ("recovery_codes_regenerate_denied", "Recovery code regeneration refused")
    # Sessions
    SESSION_REVOKED = ("session_revoked", "Ended a session")
    SESSION_REVOKE_FAILED = ("session_revoke_failed", "Failed to end a session")
    OTHER_SESSIONS_ENDED = ("other_sessions_ended", "Ended all other sessions")
    SESSIONS_REVOKED_BY_OPERATOR = ("sessions_revoked_by_operator", "Sessions ended by the operator")
    # Locations
    LOCATION_CREATED = ("location_created", "Created a location")
    LOCATION_UPDATED = ("location_updated", "Updated a location")
    LOCATION_DELETED = ("location_deleted", "Deleted a location")
    # Items
    ITEM_CREATED = ("item_created", "Added an item")
    ITEM_UPDATED = ("item_updated", "Updated an item")
    ITEM_DELETED = ("item_deleted", "Deleted an item")
    ITEM_TRASHED = ("item_trashed", "Moved an item to the trash")
    ITEM_RESTORED = ("item_restored", "Restored an item from the trash")
    ITEM_PURGED = ("item_purged", "Permanently deleted an item from the trash")
    ITEM_MOVED = ("item_moved", "Moved an item")
    ITEM_QUANTITY_ADJUSTED = ("item_quantity_adjusted", "Adjusted a quantity")
    ITEM_CHECKED_OUT = ("item_checked_out", "Checked an item out")
    ITEM_RETURNED = ("item_returned", "Returned an item")
    BARCODE_LOOKUP = ("barcode_lookup", "Looked up a barcode")
    BARCODE_LOOKUP_FAILED = ("barcode_lookup_failed", "Barcode lookup failed")
    # Files and links
    UPLOAD_STORED = ("upload_stored", "Uploaded a file")
    UPLOAD_REJECTED = ("upload_rejected", "Upload rejected")
    UPLOAD_DELETED = ("upload_deleted", "Deleted a file")
    PHOTO_COVER_SET = ("photo_cover_set", "Chose a cover photo")
    ITEMS_IMPORTED = ("items_imported", "Imported items from a CSV file")
    LINK_ADDED = ("link_added", "Added a documentation link")
    # Sharing
    SHARE_UPDATED = ("share_updated", "Changed sharing settings")
    SHARE_TOKEN_ROTATED = ("share_token_rotated", "Issued a new share link (old labels stopped working)")
    SHARE_VIEWED = ("share_viewed", "A shared link was opened")
    SHARE_PIN_ACCEPTED = ("share_pin_accepted", "Share PIN accepted")
    SHARE_PIN_REJECTED = ("share_pin_rejected", "Share PIN rejected")
    # NFC tags
    NFC_TAG_REGISTERED = ("nfc_tag_registered", "Registered an NFC tag")
    NFC_TAG_REASSIGNED = ("nfc_tag_reassigned", "Reassigned an NFC tag")
    # Refusals
    ACCESS_DENIED = ("access_denied", "Blocked access attempt")
    PERMISSION_DENIED = ("permission_denied", "Refused: the role does not allow it")
    # Workspaces
    WORKSPACE_SWITCHED = ("workspace_switched", "Switched workspace")
    WORKSPACE_INVITE_CREATED = ("workspace_invite_created", "Created a workspace invitation")
    WORKSPACE_INVITE_DENIED = ("workspace_invite_denied", "Workspace invitation refused (password check failed)")
    WORKSPACE_INVITE_REVOKED = ("workspace_invite_revoked", "Revoked a workspace invitation")
    WORKSPACE_JOINED = ("workspace_joined", "Joined a workspace")
    WORKSPACE_JOIN_REFUSED = ("workspace_join_refused", "Workspace code refused")
    WORKSPACE_LEFT = ("workspace_left", "Left a workspace")
    WORKSPACE_MEMBER_REMOVED = ("workspace_member_removed", "Removed a member from a workspace")
    WORKSPACE_MEMBER_SESSIONS_ENDED = ("workspace_member_sessions_ended", "Ended a removed member's sessions")
    WORKSPACE_ROLE_CHANGED = ("workspace_role_changed", "Changed a member's role")
    WORKSPACE_SETTINGS_CHANGED = ("workspace_settings_changed", "Changed the workspace settings")
    WORKSPACE_MEMBER_LOCKED = ("workspace_member_locked", "A member was locked out for inactivity")
    WORKSPACE_MEMBER_REACTIVATED = ("workspace_member_reactivated", "Reactivated a locked-out member")
    WORKSPACE_ROLE_DENIED = ("workspace_role_denied", "Role change refused (password check failed)")


def audit_label(action: str) -> str:
    """Wording for an action, member or stored string, wherever it is shown."""
    member = AuditAction._value2member_map_.get(str(action))
    return member.label if member is not None else str(action).replace("_", " ").capitalize()
