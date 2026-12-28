"""Ending sessions in bulk, with the audit row that says so.

A session ends by setting ``revoked_at`` on its row, never by deleting it, so the
fact survives as evidence. Three callers end a set of one user's sessions and
differ only in which ones and in what they call it in the audit trail: the account
page (one device, or every other), the two-factor confirm flow (every other) and
the operator command (all of them). This is that shared part. Each caller keeps its
own audit action, because ``session_revoked``, ``other_sessions_ended`` and
``sessions_revoked_by_operator`` mean different things to the person reading the feed.

Not here: the idle and lifetime limits and the concurrent-session cap in
``blueprints/auth.py``, which end one known row (``UserSession.end``) and each write
their own reason; and the ``session_version`` bump the operator command adds, which
is what invalidates cookies and is not part of ending the rows.
"""

from __future__ import annotations

import uuid

from ..extensions import db
from ..models import UserSession
from ..audit_labels import AuditAction
from .audit import record_audit


def end_sessions(
    user,
    *,
    action: AuditAction,
    keep: uuid.UUID | None = None,
    only: uuid.UUID | None = None,
    detail: str | None = None,
    audit_empty: bool = True,
) -> int:
    """End ``user``'s live sessions and append one audit row. Returns how many ended.

    ``keep`` spares one session (the device making the request); ``only`` narrows
    to one. Does not commit: the caller's transaction carries the revocations and
    the audit row together. ``detail`` defaults to "N session(s)". With
    ``audit_empty=False`` nothing is written when nothing ended.

    ``action`` must be a member of ``AuditAction`` (``audit_labels.py``), as for
    ``record_audit``.
    """
    statement = UserSession.live_for(user)
    if keep is not None:
        statement = statement.where(UserSession.id != keep)
    if only is not None:
        statement = statement.where(UserSession.id == only)

    ended = sum(row.end() for row in db.session.execute(statement).scalars().all())

    if ended or audit_empty:
        record_audit(
            action=action,
            object_type="user",
            object_id=str(user.id),
            detail=detail if detail is not None else f"{ended} session(s)",
        )
    return ended
