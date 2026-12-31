"""Deleting an account (#304, D-73).

What "delete" means here, decided by EJ on 27 Dec 2026:

* **The identity is erased.** Username, password, email, display name, time zone, the
  second factor, recovery codes, reset code, and every session row are removed or
  blanked, and the account can never sign in again.
* **The history is kept.** The ``users`` row stays as an empty tombstone. It has to:
  ``owner_id`` on items, locations, files and tags (the creator, ``ON DELETE CASCADE``),
  and ``actor_id`` on movements and checkouts point at it, and a workspace owns its data
  (D-55), so a member leaving must never take what they added. The audit log has no
  foreign key to the person: its rows keep the username they were written with, and
  stay as they are (append-only, and the hash chain covers them).
* **Workspaces.** One where the person is the only member goes with them, data and files
  included (that is their personal workspace, usually). One where they are one of several
  members is left; they just stop being a member. One where they are the *only owner* of
  a workspace that has other members blocks the deletion: someone else has to be made an
  owner first, or the members removed. Nothing is half-done.

The same function backs ``flask delete-account`` and the Delete account page, so the two
cannot disagree about what is erased.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass, field

from flask import current_app
from sqlalchemy import delete, func, select

from ..audit_labels import AuditAction
from ..extensions import db
from ..models import (
    Attachment,
    Item,
    Location,
    PasswordResetToken,
    RecoveryCode,
    User,
    UserPasskey,
    UserSession,
    Workspace,
    WorkspaceInvite,
    WorkspaceMember,
    utcnow,
)
from .audit import record_audit
from .passwords import hash_password
from .revocation import end_sessions
from .uploads import blobs_of, delete_orphaned


class AccountBlocked(Exception):
    """The person is the only owner of a workspace that has other members."""

    def __init__(self, workspaces: list[Workspace]):
        self.workspaces = workspaces
        super().__init__(", ".join(w.name for w in workspaces))


@dataclass
class Erased:
    """A workspace that goes with the account, and what is in it."""

    workspace: Workspace
    items: int
    locations: int
    files: int


@dataclass
class Plan:
    """What deleting this account would do, worked out without doing it."""

    blocked: list[Workspace] = field(default_factory=list)
    erased: list[Erased] = field(default_factory=list)
    left: list[Workspace] = field(default_factory=list)


def _count(model, workspace_id) -> int:
    return db.session.scalar(
        select(func.count()).select_from(model).where(model.workspace_id == workspace_id)
    ) or 0


def plan_for(user: User) -> Plan:
    plan = Plan()
    memberships = db.session.execute(
        select(WorkspaceMember).where(WorkspaceMember.user_id == user.id)
    ).scalars().all()
    for member in memberships:
        workspace = member.workspace
        members = db.session.scalar(
            select(func.count()).select_from(WorkspaceMember)
            .where(WorkspaceMember.workspace_id == workspace.id)
        )
        owners = db.session.scalar(
            select(func.count()).select_from(WorkspaceMember)
            .where(WorkspaceMember.workspace_id == workspace.id, WorkspaceMember.role == "owner")
        )
        if members == 1:
            plan.erased.append(Erased(
                workspace, _count(Item, workspace.id), _count(Location, workspace.id),
                _count(Attachment, workspace.id),
            ))
        elif member.role == "owner" and owners == 1:
            plan.blocked.append(workspace)
        else:
            plan.left.append(workspace)
    return plan


def delete_account(user: User, *, how: str) -> Plan:
    """Erase ``user``'s identity and leave their history. Raises AccountBlocked first.

    ``how`` is "by the person" or "by the operator", for the audit row. Commits, then
    unlinks the files of any workspace that went with the account.
    """
    plan = plan_for(user)
    if plan.blocked:
        raise AccountBlocked(plan.blocked)

    # Audit first: the row names the account by the username it still has.
    record_audit(
        action=AuditAction.ACCOUNT_DELETED, object_type="user", object_id=str(user.id),
        actor_id=user.id,
        detail=(
            f"{how}; {len(plan.erased)} workspace(s) erased with it, "
            f"{len(plan.left)} left"
        ),
    )

    blobs: set[str] = set()
    for gone in plan.erased:
        workspace = gone.workspace
        blobs |= blobs_of(Attachment.workspace_id == workspace.id)
        record_audit(
            action=AuditAction.WORKSPACE_DELETED_WITH_ACCOUNT, object_type="workspace",
            object_id=str(workspace.id), workspace_id=workspace.id, actor_id=user.id,
            detail=f"{gone.items} item(s), {gone.locations} location(s), {gone.files} file(s)",
        )
        db.session.delete(workspace)          # members, items, places, files, tags: cascade

    for workspace in plan.left:
        record_audit(
            action=AuditAction.WORKSPACE_LEFT, object_type="workspace",
            object_id=str(workspace.id), workspace_id=workspace.id, actor_id=user.id,
            detail="account deleted",
        )
        db.session.execute(delete(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace.id, WorkspaceMember.user_id == user.id,
        ))
    # An invite this person issued and nobody used would still let someone in.
    db.session.execute(delete(WorkspaceInvite).where(
        WorkspaceInvite.created_by_id == user.id, WorkspaceInvite.used_at.is_(None),
    ))

    # Every device signed out now, then the rows themselves: ip and user agent are
    # personal, and nothing needs them once the account is gone.
    user.session_version += 1
    end_sessions(user, action=AuditAction.ACCOUNT_SESSIONS_ENDED, detail="account deleted",
                 audit_empty=False)
    db.session.flush()
    db.session.execute(delete(UserSession).where(UserSession.user_id == user.id))
    db.session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    db.session.execute(delete(UserPasskey).where(UserPasskey.user_id == user.id))
    db.session.execute(delete(PasswordResetToken).where(PasswordResetToken.user_id == user.id))

    user.username = "deleted-" + uuid.uuid4().hex[:24]       # 32 characters, the limit
    user.password_hash = hash_password(secrets.token_urlsafe(48))   # nobody knows it
    user.is_active_flag = False
    user.email = None
    user.email_verified_at = None
    user.email_verify_code_hash = None
    user.email_verify_expires_at = None
    user.email_verify_sent_at = None
    user.email_verify_attempts = 0
    user.display_name = None
    user.timezone = None
    user.totp_secret = None
    user.totp_confirmed_at = None
    user.totp_last_step = None
    user.reset_code_hash = None
    user.reset_code_expires_at = None
    user.reset_code_attempts = 0
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = None
    db.session.commit()

    delete_orphaned(current_app.config["UPLOAD_DIR"], blobs)
    return plan
