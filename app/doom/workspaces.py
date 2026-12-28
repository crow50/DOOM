"""Workspaces: who belongs to which household or organisation (#67, D-55).

Every user owns a personal workspace, made by the model layer the moment the user
exists (see the listener at the end of ``models.py``). Data belongs to a
workspace: every read is scoped by ``workspace_id``, and ``owner_id`` on a row is
only who created it. Which workspace a request acts in is decided here, in one
place.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from flask import g, has_app_context, has_request_context, session
from flask_login import current_user
from sqlalchemy import select

from .audit_labels import AuditAction
from .extensions import db
from .models import Workspace, WorkspaceMember, utcnow
from .security.audit import record_audit


#: The session key that remembers which workspace the signed-in user switched to.
SESSION_KEY = "workspace_id"


def workspace_id_for_user(user_id: uuid.UUID) -> uuid.UUID:
    """The workspace ``user_id`` acts in.

    The one they switched to, if they still belong to it; otherwise their personal
    one. A workspace id in the session is only a request, never trusted: it is
    checked against the memberships the database holds, so a forged or stale value
    falls back instead of opening someone else's workspace.

    Cached for the length of the app context, so a request asks the database once
    per user however many queries it scopes.
    """
    cache = g.__dict__.setdefault("_workspace_ids", {}) if has_app_context() else {}
    if user_id not in cache:
        member_of = list(db.session.execute(
            select(WorkspaceMember.workspace_id)
            .join(Workspace, Workspace.id == WorkspaceMember.workspace_id)
            .where(WorkspaceMember.user_id == user_id, WorkspaceMember.locked_at.is_(None))
            .order_by(Workspace.personal.desc(), WorkspaceMember.created_at)
        ).scalars())
        chosen = None
        if (
            has_request_context()
            and current_user.is_authenticated
            and current_user.id == user_id
        ):
            requested = session.get(SESSION_KEY)
            chosen = next((w for w in member_of if str(w) == requested), None)
        cache[user_id] = chosen or member_of[0]
    return cache[user_id]


def current_workspace_id() -> uuid.UUID:
    """The workspace the signed-in user is acting in."""
    return workspace_id_for_user(current_user.id)


def lock_inactive_memberships(user, previous_activity) -> int:
    """Lock the memberships of ``user`` that the inactivity lockout catches. Returns how many.

    Called at sign-in, with the time of the *previous* sign-in, before it is updated:
    a person who comes back after the period is locked out on arrival, not welcomed
    back by the sign-in that is happening now. Measured from the later of that sign-in
    and when they joined, so someone who has never signed in since joining gets the
    full period from the day they joined.

    Owners are never locked. A sole owner away for the period would otherwise lock
    themselves out of their own data with nobody left to reactivate them, and an
    owner is who offboards, so the backstop is for everyone else.

    Does not commit; the sign-in does.
    """
    now = utcnow()
    caught = db.session.execute(
        select(WorkspaceMember, Workspace)
        .join(Workspace, Workspace.id == WorkspaceMember.workspace_id)
        .where(
            WorkspaceMember.user_id == user.id,
            WorkspaceMember.role != "owner",
            WorkspaceMember.locked_at.is_(None),
            Workspace.inactivity_lockout_enabled.is_(True),
        )
    ).all()
    locked = 0
    for member, workspace in caught:
        baseline = max(t for t in (previous_activity, member.created_at) if t is not None)
        if now - baseline > timedelta(days=workspace.inactivity_lockout_days):
            member.locked_at = now
            record_audit(
                action=AuditAction.WORKSPACE_MEMBER_LOCKED, object_type="workspace",
                object_id=str(workspace.id), workspace_id=workspace.id, actor_id=user.id,
                detail=f"no sign-in for over {workspace.inactivity_lockout_days} days",
            )
            locked += 1
    return locked
