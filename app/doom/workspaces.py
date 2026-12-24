"""Workspaces: who belongs to which household or organisation (#67, D-55).

Every user owns a personal workspace, made by the model layer the moment the user
exists (see the listener at the end of ``models.py``). Data belongs to a
workspace: every read is scoped by ``workspace_id``, and ``owner_id`` on a row is
only who created it. Which workspace a request acts in is decided here, in one
place.
"""

from __future__ import annotations

import uuid

from flask import g, has_app_context
from flask_login import current_user
from sqlalchemy import select

from .extensions import db
from .models import Workspace, WorkspaceMember


def workspace_id_for_user(user_id: uuid.UUID) -> uuid.UUID:
    """The workspace ``user_id`` acts in: their personal one, until they can switch.

    Cached for the length of the app context, so a request asks the database once
    per user however many queries it scopes.
    """
    cache = g.__dict__.setdefault("_workspace_ids", {}) if has_app_context() else {}
    if user_id not in cache:
        cache[user_id] = db.session.execute(
            select(WorkspaceMember.workspace_id)
            .join(Workspace, Workspace.id == WorkspaceMember.workspace_id)
            .where(WorkspaceMember.user_id == user_id)
            .order_by(Workspace.personal.desc(), WorkspaceMember.created_at)
            .limit(1)
        ).scalar_one()
    return cache[user_id]


def current_workspace_id() -> uuid.UUID:
    """The workspace the signed-in user is acting in."""
    return workspace_id_for_user(current_user.id)
