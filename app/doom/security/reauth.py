"""Re-authentication: ask for the current password again, and say so when it is refused.

ASVS 5.0.0-7.5.1 wants the password again before a change that affects how an
account authenticates. Six routes do it - email change, password change, enrolling,
regenerating and disabling the second factor, and ending sessions - and each used
to write the same three steps by hand: check the password, append a denial row,
tell the person. The first two live here. The third differs by page (a form
error, a flash and a redirect), so it stays with the route.
"""

from __future__ import annotations

from flask_login import current_user

from ..audit_labels import AuditAction
from .audit import record_audit
from .passwords import verify_password


def reauthenticate(
    password: str | None,
    *,
    action: AuditAction,
    detail: str | None = None,
    also: bool = True,
) -> bool:
    """True if ``password`` is the signed-in user's; otherwise audit a denial and return False.

    ``action`` is the audit action written on refusal. It is a keyword named
    ``action`` on purpose, so the one name is searched for. It must be a member of
    ``AuditAction`` (``audit_labels.py``), as for ``record_audit``.

    ``also`` is a second proof the route has already evaluated and that must
    hold too - disabling two-factor needs a current code as well as the
    password. The password is always checked, whatever ``also`` is, so the time
    taken does not say which of the two was wrong, and either failing writes the
    one denial row. The row is committed here because every caller returns
    straight after a refusal, with no later write for it to ride along with.
    """
    password_ok = verify_password(current_user.password_hash, password or "")
    if password_ok and also:
        return True

    record_audit(
        action=action,
        object_type="user",
        object_id=str(current_user.id),
        detail=detail,
        commit=True,
    )
    return False
