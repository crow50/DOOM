"""Workspaces: who belongs to which household or organisation (#67, D-55).

Only the foundation lives here. Every user is the owner of a personal workspace;
the role checks, and moving the inventory's ownership from a user to a workspace,
come in later changes. Nothing in this module decides who may see what yet.
"""

from __future__ import annotations

from . import validation as v
from .extensions import db
from .models import User, Workspace, WorkspaceMember


def create_personal_workspace(user: User) -> Workspace:
    """Make ``user`` the owner of a workspace of their own.

    Added to the session, not committed: the caller commits it together with
    the account. ``user`` must already be added, so it has an id (flushed here).
    """
    db.session.flush()
    name = f"{user.label}'s workspace"[: v.WORKSPACE_NAME_MAX]
    workspace = Workspace(name=name, personal=True)
    workspace.members.append(WorkspaceMember(user_id=user.id, role="owner"))
    db.session.add(workspace)
    return workspace
