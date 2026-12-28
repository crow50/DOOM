"""Workspaces: who is in the one you are acting in, invitations, switching, leaving (#67, D-55).

A workspace owns an inventory (D-55). This is where its members are managed:

* **Invitations.** An owner makes a single-use code for a role, shown once, and hands
  it over in person. The person redeems it while signed in. Only its hash is stored;
  it expires; a wrong code is a generic refusal that says nothing about which codes
  exist. There is no email: DOOM does not assume a mail server.
* **Offboarding.** Removing a member ends their sessions at once, so the access they
  held in this workspace stops now and not when a cookie expires. The inventory stays:
  the workspace owns it, not whoever made it.
* **The last owner cannot leave or be demoted**, so a workspace is never left with
  nobody who can manage it.

Who may do each thing is the role table in ``security/roles.py``; this file does not
repeat it. Everything here acts on the workspace the person is acting in, addressed by
the session and never by an id from the request, except the id of a member or an
invitation, which is looked up *inside* that workspace.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import timedelta

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required
from sqlalchemy import func, select

from .. import validation as v
from ..extensions import db, limiter
from ..forms import (
    InviteForm,
    JoinForm,
    MemberRoleForm,
    SwitchWorkspaceForm,
    WorkspaceActionForm,
    WorkspaceSettingsForm,
)
from ..audit_labels import AuditAction, audit_label
from ..models import AuditLog, User, Workspace, WorkspaceInvite, WorkspaceMember, utcnow
from ..security.redirects import is_safe_redirect
from ..security.audit import record_audit
from ..security.authz import coerce_uuid
from ..security.reauth import reauthenticate
from ..security.revocation import end_sessions
from ..security.roles import can, current_role
from ..workspaces import SESSION_KEY, current_workspace_id

logger = logging.getLogger(__name__)

bp = Blueprint("workspaces", __name__, url_prefix="/workspaces")


def _code_hash(code: str) -> str:
    return hashlib.sha256(code.strip().encode()).hexdigest()


def _owner_count(workspace_id) -> int:
    return db.session.scalar(
        select(func.count()).select_from(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id, WorkspaceMember.role == "owner"
        )
    )


def _member_in_this_workspace(user_id) -> WorkspaceMember:
    """A member of the workspace being acted in, or 404. The id is looked up inside it."""
    parsed = coerce_uuid(user_id)
    row = db.session.execute(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == current_workspace_id(),
            WorkspaceMember.user_id == parsed,
        )
    ).scalar_one_or_none() if parsed else None
    if row is None:
        abort(404)
    return row


def _render(*, new_code: str | None = None, new_code_role: str | None = None, status: int = 200,
            invite_form: InviteForm | None = None, join_form: JoinForm | None = None,
            settings_form: WorkspaceSettingsForm | None = None):
    workspace_id = current_workspace_id()
    workspace = db.session.get(Workspace, workspace_id)

    mine = db.session.execute(
        select(Workspace, WorkspaceMember.role)
        .join(WorkspaceMember, WorkspaceMember.workspace_id == Workspace.id)
        .where(WorkspaceMember.user_id == current_user.id)
        .order_by(Workspace.personal.desc(), Workspace.name)
    ).all()

    members = db.session.execute(
        select(WorkspaceMember, User)
        .join(User, User.id == WorkspaceMember.user_id)
        .where(WorkspaceMember.workspace_id == workspace_id)
        .order_by(WorkspaceMember.created_at)
    ).all()

    invites = []
    if can("manage_members"):
        invites = db.session.execute(
            select(WorkspaceInvite)
            .where(WorkspaceInvite.workspace_id == workspace_id, WorkspaceInvite.used_at.is_(None))
            .order_by(WorkspaceInvite.created_at.desc())
        ).scalars().all()

    return render_template(
        "workspaces/index.html",
        workspace=workspace,
        role=current_role(),
        mine=mine,
        members=members,
        invites=invites,
        owner_count=_owner_count(workspace_id),
        role_labels=v.ROLE_LABELS,
        settings_form=settings_form or WorkspaceSettingsForm(obj=workspace),
        invite_form=invite_form or InviteForm(),
        join_form=join_form or JoinForm(),
        action_form=WorkspaceActionForm(),
        role_choices=v.WORKSPACE_ROLES,
        new_code=new_code,
        new_code_role=new_code_role,
        invite_days=v.INVITE_LIFETIME_DAYS,
    ), status


@bp.route("/")
@login_required
def index():
    return _render()


@bp.route("/switch", methods=["POST"])
@login_required
def switch():
    form = SwitchWorkspaceForm()
    target = coerce_uuid(form.workspace_id.data) if form.validate_on_submit() else None
    member = db.session.execute(
        select(WorkspaceMember).where(
            WorkspaceMember.user_id == current_user.id, WorkspaceMember.workspace_id == target
        )
    ).scalar_one_or_none() if target else None
    if member is None:
        abort(404)

    session[SESSION_KEY] = str(member.workspace_id)
    record_audit(
        action=AuditAction.WORKSPACE_SWITCHED, object_type="workspace",
        object_id=str(member.workspace_id), workspace_id=member.workspace_id,
        detail=f"as {member.role}",
    )
    db.session.commit()
    # Back to the link that was not found in the workspace acted in (#301), when it is a
    # path on this site; otherwise the workspace page, as before.
    if is_safe_redirect(form.next.data):
        return redirect(form.next.data)
    return redirect(url_for("workspaces.index"))


@bp.route("/invites", methods=["POST"])
@login_required
@limiter.limit(v.WRITE_RATE_LIMIT)
def invite_create():
    form = InviteForm()
    if not form.validate_on_submit():
        return _render(invite_form=form, status=400)

    if not reauthenticate(
        form.current_password.data, action=AuditAction.WORKSPACE_INVITE_DENIED,
        detail="wrong password",
    ):
        form.current_password.errors.append("That is not your current password.")
        return _render(invite_form=form, status=400)

    code = secrets.token_urlsafe(v.INVITE_CODE_BYTES)
    db.session.add(WorkspaceInvite(
        workspace_id=current_workspace_id(),
        role=form.role.data,
        code_hash=_code_hash(code),
        created_by_id=current_user.id,
        expires_at=utcnow() + timedelta(days=v.INVITE_LIFETIME_DAYS),
    ))
    record_audit(
        action=AuditAction.WORKSPACE_INVITE_CREATED, object_type="workspace",
        object_id=str(current_workspace_id()), detail=f"role {form.role.data}",
    )
    db.session.commit()
    # Shown by this response only: the code is not stored anywhere that can show it again.
    return _render(new_code=code, new_code_role=form.role.data)


@bp.route("/invites/<uuid:invite_id>/revoke", methods=["POST"])
@login_required
def invite_revoke(invite_id):
    if not WorkspaceActionForm().validate_on_submit():
        abort(400)
    invite = db.session.execute(
        select(WorkspaceInvite).where(
            WorkspaceInvite.id == invite_id,
            WorkspaceInvite.workspace_id == current_workspace_id(),
        )
    ).scalar_one_or_none()
    if invite is None:
        abort(404)

    record_audit(
        action=AuditAction.WORKSPACE_INVITE_REVOKED, object_type="workspace",
        object_id=str(invite.workspace_id), detail=f"role {invite.role}",
    )
    db.session.delete(invite)
    db.session.commit()
    flash("Invitation revoked.", "success")
    return redirect(url_for("workspaces.index"))


@bp.route("/join", methods=["POST"])
@login_required
@limiter.limit(v.JOIN_RATE_LIMIT)
def join():
    form = JoinForm()
    if not form.validate_on_submit():
        return _render(join_form=form, status=400)

    invite = db.session.execute(
        select(WorkspaceInvite)
        .where(WorkspaceInvite.code_hash == _code_hash(form.code.data))
        .with_for_update()
    ).scalar_one_or_none()

    # One answer for unknown, used, revoked and expired: which codes exist is not
    # something a guess should be able to learn.
    if invite is None or not invite.is_usable:
        record_audit(action=AuditAction.WORKSPACE_JOIN_REFUSED, detail="unknown, used or expired code", commit=True)
        flash("That code is not valid, or it has expired.", "error")
        return redirect(url_for("workspaces.index"))

    already = db.session.execute(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == invite.workspace_id,
            WorkspaceMember.user_id == current_user.id,
        )
    ).scalar_one_or_none()
    if already is not None:
        flash("You are already in that workspace.", "info")
        return redirect(url_for("workspaces.index"))

    db.session.add(WorkspaceMember(
        workspace_id=invite.workspace_id, user_id=current_user.id, role=invite.role,
    ))
    invite.used_at = utcnow()
    invite.used_by_id = current_user.id
    record_audit(
        action=AuditAction.WORKSPACE_JOINED, object_type="workspace",
        object_id=str(invite.workspace_id), workspace_id=invite.workspace_id,
        detail=f"as {invite.role}",
    )
    db.session.commit()

    session[SESSION_KEY] = str(invite.workspace_id)
    flash("You have joined the workspace.", "success")
    return redirect(url_for("workspaces.index"))


@bp.route("/members/<uuid:user_id>/role", methods=["POST"])
@login_required
def member_role(user_id):
    form = MemberRoleForm()
    if not form.validate_on_submit():
        abort(400)
    member = _member_in_this_workspace(user_id)
    new_role = form.role.data

    if member.role == "owner" and new_role != "owner" and _owner_count(member.workspace_id) <= 1:
        flash("A workspace must keep at least one owner.", "error")
        return redirect(url_for("workspaces.index"))

    if new_role == "owner" and member.role != "owner" and not reauthenticate(
        form.current_password.data, action=AuditAction.WORKSPACE_ROLE_DENIED, detail="wrong password",
    ):
        flash("Making someone an owner needs your password. It was not changed.", "error")
        return redirect(url_for("workspaces.index"))

    if new_role != member.role:
        record_audit(
            action=AuditAction.WORKSPACE_ROLE_CHANGED, object_type="workspace",
            object_id=str(member.workspace_id),
            detail=f"{member.user.username}: {member.role} to {new_role}"[:200],
        )
        member.role = new_role
        db.session.commit()
        flash("Role changed.", "success")
    return redirect(url_for("workspaces.index"))


@bp.route("/members/<uuid:user_id>/remove", methods=["POST"])
@login_required
def member_remove(user_id):
    if not WorkspaceActionForm().validate_on_submit():
        abort(400)
    member = _member_in_this_workspace(user_id)

    if member.user_id == current_user.id:
        flash("To remove yourself, use Leave this workspace.", "error")
        return redirect(url_for("workspaces.index"))
    if member.role == "owner" and _owner_count(member.workspace_id) <= 1:
        flash("A workspace must keep at least one owner.", "error")
        return redirect(url_for("workspaces.index"))

    removed = member.user
    record_audit(
        action=AuditAction.WORKSPACE_MEMBER_REMOVED, object_type="workspace",
        object_id=str(member.workspace_id), detail=f"{removed.username} ({member.role})"[:200],
    )
    db.session.delete(member)
    # Their access stops now, not when a cookie runs out.
    end_sessions(
        removed, action=AuditAction.WORKSPACE_MEMBER_SESSIONS_ENDED,
        detail=f"removed from workspace {member.workspace_id}", audit_empty=False,
    )
    db.session.commit()
    flash(f"{removed.username} was removed and signed out.", "success")
    return redirect(url_for("workspaces.index"))


@bp.route("/leave", methods=["POST"])
@login_required
def leave():
    if not WorkspaceActionForm().validate_on_submit():
        abort(400)
    member = db.session.execute(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == current_workspace_id(),
            WorkspaceMember.user_id == current_user.id,
        )
    ).scalar_one_or_none()
    if member is None:
        abort(404)
    if member.role == "owner" and _owner_count(member.workspace_id) <= 1:
        flash("You are the only owner. Make someone else an owner first.", "error")
        return redirect(url_for("workspaces.index"))

    record_audit(
        action=AuditAction.WORKSPACE_LEFT, object_type="workspace",
        object_id=str(member.workspace_id), workspace_id=member.workspace_id,
        detail=f"{member.role}",
    )
    db.session.delete(member)
    db.session.commit()
    session.pop(SESSION_KEY, None)
    flash("You left the workspace.", "success")
    return redirect(url_for("workspaces.index"))


@bp.route("/settings", methods=["POST"])
@login_required
def settings():
    form = WorkspaceSettingsForm()
    if not form.validate_on_submit():
        return _render(settings_form=form, status=400)

    workspace = db.session.get(Workspace, current_workspace_id())
    enabled = bool(form.inactivity_lockout_enabled.data)
    days = form.inactivity_lockout_days.data
    changed = (enabled, days) != (workspace.inactivity_lockout_enabled, workspace.inactivity_lockout_days)
    if changed:
        workspace.inactivity_lockout_enabled = enabled
        workspace.inactivity_lockout_days = days
        record_audit(
            action=AuditAction.WORKSPACE_SETTINGS_CHANGED, object_type="workspace",
            object_id=str(workspace.id),
            detail=f"inactivity lockout {'on' if enabled else 'off'}, {days} days",
        )
        db.session.commit()
    flash("Settings saved.", "success")
    return redirect(url_for("workspaces.index"))


@bp.route("/members/<uuid:user_id>/reactivate", methods=["POST"])
@login_required
def member_reactivate(user_id):
    if not WorkspaceActionForm().validate_on_submit():
        abort(400)
    member = _member_in_this_workspace(user_id)
    if member.locked_at is None:
        return redirect(url_for("workspaces.index"))

    member.locked_at = None
    record_audit(
        action=AuditAction.WORKSPACE_MEMBER_REACTIVATED, object_type="workspace",
        object_id=str(member.workspace_id), detail=member.user.username[:200],
    )
    db.session.commit()
    flash(f"{member.user.username} can use the workspace again.", "success")
    return redirect(url_for("workspaces.index"))


@bp.route("/audit")
@login_required
def audit():
    """What happened in this workspace, for its owners (#67, D-55).

    Every audit row records the workspace it was acting in (inside the hash chain),
    so this is one indexed read of that column. It shows who did what and when; it
    carries no address, because the aim is accountability within the workspace and
    not a sign-in forensics tool. Only an owner may read it (the role table).
    """
    workspace_id = current_workspace_id()
    present = db.session.execute(
        select(AuditLog.action)
        .where(AuditLog.workspace_id == workspace_id)
        .group_by(AuditLog.action)
        .order_by(AuditLog.action)
    ).scalars().all()
    action = request.args.get("action") or ""
    if not AuditAction.known(action):
        action = ""

    query = select(AuditLog).where(AuditLog.workspace_id == workspace_id)
    if action:
        query = query.where(AuditLog.action == action)
    pagination = db.paginate(
        query.order_by(AuditLog.created_at.desc()),
        per_page=v.ACTIVITY_PAGE_SIZE,
        max_per_page=v.ACTIVITY_PAGE_SIZE,
        error_out=False,
    )
    actor_ids = {e.actor_user_id for e in pagination.items if e.actor_user_id}
    names = dict(
        db.session.execute(select(User.id, User.username).where(User.id.in_(actor_ids))).all()
    ) if actor_ids else {}
    return render_template(
        "workspaces/audit.html",
        entries=[(e, names.get(e.actor_user_id), audit_label(e.action)) for e in pagination.items],
        pagination=pagination,
        action=action,
        actions=[(a, audit_label(a)) for a in present if AuditAction.known(a)],
    )
