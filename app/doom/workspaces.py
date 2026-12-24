"""Workspaces: who belongs to which household or organisation (#67, D-55).

Every user owns a personal workspace, made by the model layer the moment the user
exists (see the listener at the end of ``models.py``). Data belongs to a
workspace: every read is scoped by ``workspace_id``, and ``owner_id`` on a row is
only who created it. Which workspace a request acts in is decided here, in one
place.
"""

from __future__ import annotations

import uuid

from flask import g, has_app_context, has_request_context, session
from flask_login import current_user
from sqlalchemy import select

from .extensions import db
from .models import Workspace, WorkspaceMember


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
            .where(WorkspaceMember.user_id == user_id)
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
