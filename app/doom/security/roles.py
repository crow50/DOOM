"""Who may do what in a workspace: roles, and a deny-by-default route table (#67, D-55).

Four roles, weakest first: read-only, member, manager, owner. What each may do is
written once, here, as a permission each endpoint needs. A request hook checks it
before any view runs, so a route that is not in :data:`ROUTE_ACCESS` is refused
rather than served. ``tests/test_roles.py`` fails when a route is missing from the
table, and walks every route as every role.

This is separate from *scoping* (``security/authz.py``), which decides which rows
a person can reach at all and answers 404 for anything outside their workspace.
A role decides what they may do with rows they can already see, and refuses with
403: the object is not a secret from them, so there is nothing to hide.

What the roles may do (D-55):

* **read-only** - look at everything in the workspace.
* **member** - also add and change things: capture, create, edit, move, check out,
  upload, link, tag. Children are ordinary members.
* **manager** - also delete, and decide what is shared outside the workspace.
* **owner** - also manage the workspace itself: members and settings.
"""

from __future__ import annotations

import logging

from flask import abort, g, has_request_context, request
from flask_login import current_user
from sqlalchemy import select

from ..audit_labels import AuditAction
from ..extensions import db
from ..workspaces import current_workspace_id
from .audit import record_audit

logger = logging.getLogger(__name__)

ROLE_RANK = {"read_only": 0, "member": 1, "manager": 2, "owner": 3}

#: The weakest role that holds each permission.
PERMISSIONS = {
    "view": "read_only",
    "edit": "member",
    "delete": "manager",
    "share": "manager",
    "manage_members": "owner",
    "settings": "owner",
}

#: Needs no workspace role: it acts only on the signed-in person (their password,
#: their sessions, their own activity), or is a landing page.
SELF = "self"
#: Reachable without signing in; guarded by something else (a share token, a form).
PUBLIC = "public"

#: Every endpoint, and what it needs. A dict gives a permission per HTTP method; a
#: method that is not listed is refused. A new route has no entry until someone
#: decides, and until then it is refused.
ROUTE_ACCESS: dict[str, str | dict[str, str]] = {
    "static": PUBLIC,
    "main.healthz": PUBLIC,
    "main.robots": PUBLIC,
    "main.index": SELF,
    "auth.register": PUBLIC,
    "auth.login": PUBLIC,
    "auth.login_passkey_begin": PUBLIC,
    "auth.login_passkey_complete": PUBLIC,
    "auth.reset": PUBLIC,
    "auth.reset_request": PUBLIC,
    "auth.reset_email": PUBLIC,
    "auth.verify": PUBLIC,
    "auth.logout": SELF,
    "auth.change_password": SELF,
    "share.open_share": PUBLIC,
    "share.unlock": PUBLIC,
    "share.view": PUBLIC,

    # Workspaces: anyone can see and switch between theirs, join with a code and leave;
    # only an owner changes who is in the one they are acting in.
    "workspaces.index": SELF,
    "workspaces.switch": SELF,
    "workspaces.join": SELF,
    "workspaces.leave": SELF,
    "workspaces.invite_create": "manage_members",
    "workspaces.invite_revoke": "manage_members",
    "workspaces.member_role": "manage_members",
    "workspaces.member_remove": "manage_members",
    "workspaces.member_reactivate": "manage_members",
    "workspaces.settings": "settings",
    "workspaces.audit": {"GET": "settings"},

    "account.profile": SELF,
    "account.send_email_verification": SELF,
    "account.verify_email": SELF,
    "account.activity": SELF,
    "account.export_csv": SELF,
    "account.revoke_session": SELF,
    "account.two_factor": SELF,
    "account.two_factor_begin": SELF,
    "account.two_factor_confirm": SELF,
    "account.two_factor_disable": SELF,
    "account.regenerate_recovery_codes": SELF,
    "account.passkeys": SELF,
    "account.passkey_register_begin": SELF,
    "account.passkey_register_complete": SELF,
    "account.passkey_rename": SELF,
    "account.passkey_delete": SELF,
    "account.delete": SELF,

    "locations.index": "view",
    "locations.detail": "view",
    "locations.create": "edit",
    "locations.edit": "edit",
    "locations.delete": "delete",

    "items.index": "view",
    "items.detail": "view",
    "items.create": "edit",
    "items.quick": "edit",
    "items.edit": "edit",
    "items.move": "edit",
    "items.adjust": "edit",
    "items.checkout": "edit",
    "items.quick_checkout": "edit",
    "items.batch_checkout": "edit",
    "items.check_in": "edit",
    "checkouts.index": "view",
    "imports.index": "edit",
    "imports.template": "edit",
    "imports.preview": "edit",
    "imports.commit": "edit",
    "items.barcode_lookup": "edit",
    "items.delete": "delete",
    # The trash: anyone who can see the workspace can see what is in it; putting an item
    # back is an edit; making a deletion permanent is a delete.
    "items.trash_view": "view",
    "items.restore": "edit",
    "items.trash_empty": "delete",

    "files.download": "view",
    "files.thumbnail": "view",
    "files.upload": "edit",
    "files.delete": "delete",
    "files.set_cover": "edit",

    "links.add": "edit",
    "links.delete": "delete",

    "nfc.index": "view",
    "nfc.register": "edit",

    "search.index": "view",

    # Printing a label only reads; turning sharing on or rotating the token decides
    # what leaves the workspace.
    "labels.sheet": "view",
    "labels.label": {"GET": "view", "POST": "share"},
    "labels.share_sheet": "share",
    "labels.rotate": "share",
}


def role_rank(role: str | None) -> int:
    return ROLE_RANK.get(role or "", -1)


def allows(role: str | None, permission: str) -> bool:
    """True when ``role`` holds ``permission``. An unknown role or permission is False."""
    needed = PERMISSIONS.get(permission)
    return needed is not None and role_rank(role) >= role_rank(needed)


def current_role() -> str | None:
    """The signed-in user's role in the workspace they are acting in, or None."""
    if not current_user.is_authenticated:
        return None
    if not has_request_context():
        return _lookup_role()
    if "_workspace_role" not in g.__dict__:
        g._workspace_role = _lookup_role()
    return g._workspace_role


def _lookup_role() -> str | None:
    from ..models import WorkspaceMember

    return db.session.execute(
        select(WorkspaceMember.role).where(
            WorkspaceMember.workspace_id == current_workspace_id(),
            WorkspaceMember.user_id == current_user.id,
        )
    ).scalar_one_or_none()


def can(permission: str) -> bool:
    """For templates and views: may the signed-in user do this here?"""
    return allows(current_role(), permission)


def _needed(rule: str | dict[str, str], method: str) -> str | None:
    if isinstance(rule, dict):
        return rule.get("GET" if method == "HEAD" else method)
    return rule


def enforce_route_access():
    """Refuse a request the table does not allow, before any view runs.

    Deny by default: an endpoint missing from the table, or a method the table
    does not list, is a 403. Someone who is not signed in is left to the view's
    own ``login_required``, which sends them to sign in rather than refusing.
    """
    endpoint = request.endpoint
    if endpoint is None or request.method == "OPTIONS":
        return None  # no route matched: the 404 handler answers

    rule = ROUTE_ACCESS.get(endpoint)
    needed = _needed(rule, request.method) if rule is not None else None
    if needed is None:
        logger.warning("route_not_classified", extra={"extra_fields": {"endpoint": endpoint, "method": request.method}})
        abort(403)
    if needed in (PUBLIC, SELF) or not current_user.is_authenticated:
        return None

    role = current_role()
    if not allows(role, needed):
        record_audit(
            action=AuditAction.PERMISSION_DENIED,
            object_type="workspace",
            object_id=str(current_workspace_id()),
            detail=f"{role or 'no role'} may not {needed}: {endpoint}",
            commit=True,
        )
        abort(403)
    return None
