"""The one place an audit action is given a human name.

Three things name audit actions: the account activity feed, its action filter,
and the history on an item or location.  They used to keep a map each, and the
maps drifted - actions were added to the code and to none of them, so the
filter offered choices it then ignored (#110).  There is one wording per action
now, and every consumer reads it from here.

Adding a call to ``record_audit(action="...")`` without an entry here fails
``tests/test_audit_labels.py``.  An unlisted action in an old row still
displays, through a readable fallback, because a feed that hides events it does
not recognise is worse than an ugly one - but it is not offered as a filter.
"""

from __future__ import annotations

AUDIT_LABELS: dict[str, str] = {  # nosec B105 - action names that happen to contain "password" or "token"
    # Signing in and out
    "login": "Signed in",
    "logout": "Signed out",
    "login_failed": "Failed sign-in attempt",
    "login_blocked": "Sign-in blocked (account locked)",
    "account_locked": "Account locked after repeated failures",
    "login_password_accepted": "Password accepted, second factor pending",
    "login_recovery_code": "Signed in with a recovery code",
    "login_second_factor_failed": "Failed second-factor check",
    # The account itself
    "register": "Account created",
    "register_conflict": "Registration refused (username taken)",
    "profile_updated": "Profile updated",
    "email_changed": "Email address changed",
    "email_change_denied": "Email change refused",
    "password_changed": "Password changed",
    "password_change_failed": "Failed password change",
    "audit_exported": "Exported the activity log",
    # Two-factor authentication
    "totp_enrolment_started": "Started two-factor setup",
    "totp_enrol_denied": "Two-factor setup refused",
    "totp_confirm_failed": "Failed two-factor confirmation",
    "totp_enabled": "Two-factor enabled",
    "totp_disabled": "Two-factor disabled",
    "totp_reset_by_operator": "Two-factor cleared by the operator",
    "password_reset_code_issued": "Password reset code issued by the operator",
    "password_reset_by_code": "Password reset with an operator code",
    "password_reset_code_refused": "Password reset code refused",
    "share_enable_denied": "Turning sharing on refused (wrong password)",
    "share_rotate_denied": "Issuing a new share link refused (wrong password)",
    "trash_empty_denied": "Emptying the trash refused (wrong password)",
    "location_delete_denied": "Deleting a location refused (wrong password)",
    "account_delete_denied": "Deleting the account refused (wrong password)",
    "account_deleted": "Deleted an account",
    "account_sessions_ended": "Sessions ended because the account was deleted",
    "workspace_deleted_with_account": "Workspace erased with its last member's account",
    "totp_disable_denied": "Two-factor disable refused",
    "recovery_codes_regenerated": "Recovery codes regenerated",
    "recovery_codes_regenerate_denied": "Recovery code regeneration refused",
    # Sessions
    "session_revoked": "Ended a session",
    "session_revoke_failed": "Failed to end a session",
    "other_sessions_ended": "Ended all other sessions",
    "sessions_revoked_by_operator": "Sessions ended by the operator",
    # Locations
    "location_created": "Created a location",
    "location_updated": "Updated a location",
    "location_deleted": "Deleted a location",
    # Items
    "item_created": "Added an item",
    "item_updated": "Updated an item",
    "item_deleted": "Deleted an item",
    "item_trashed": "Moved an item to the trash",
    "item_restored": "Restored an item from the trash",
    "item_purged": "Permanently deleted an item from the trash",
    "item_moved": "Moved an item",
    "item_quantity_adjusted": "Adjusted a quantity",
    "item_checked_out": "Checked an item out",
    "item_returned": "Returned an item",
    "barcode_lookup": "Looked up a barcode",
    "barcode_lookup_failed": "Barcode lookup failed",
    # Files and links
    "upload_stored": "Uploaded a file",
    "upload_rejected": "Upload rejected",
    "upload_deleted": "Deleted a file",
    "photo_cover_set": "Chose a cover photo",
    "items_imported": "Imported items from a CSV file",
    "link_added": "Added a documentation link",
    # Sharing
    "share_updated": "Changed sharing settings",
    "share_token_rotated": "Issued a new share link (old labels stopped working)",
    "share_viewed": "A shared link was opened",
    "share_pin_accepted": "Share PIN accepted",
    "share_pin_rejected": "Share PIN rejected",
    # NFC tags
    "nfc_tag_registered": "Registered an NFC tag",
    "nfc_tag_reassigned": "Reassigned an NFC tag",
    # Refusals
    "access_denied": "Blocked access attempt",
    "permission_denied": "Refused: the role does not allow it",
    # Workspaces
    "workspace_switched": "Switched workspace",
    "workspace_invite_created": "Created a workspace invitation",
    "workspace_invite_denied": "Workspace invitation refused (password check failed)",
    "workspace_invite_revoked": "Revoked a workspace invitation",
    "workspace_joined": "Joined a workspace",
    "workspace_join_refused": "Workspace code refused",
    "workspace_left": "Left a workspace",
    "workspace_member_removed": "Removed a member from a workspace",
    "workspace_member_sessions_ended": "Ended a removed member's sessions",
    "workspace_role_changed": "Changed a member's role",
    "workspace_settings_changed": "Changed the workspace settings",
    "workspace_member_locked": "A member was locked out for inactivity",
    "workspace_member_reactivated": "Reactivated a locked-out member",
    "workspace_role_denied": "Role change refused (password check failed)",
}


def audit_label(action: str) -> str:
    """Wording for an action, wherever it is shown."""
    return AUDIT_LABELS.get(action) or action.replace("_", " ").capitalize()
