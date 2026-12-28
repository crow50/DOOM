"""Audit events carry the workspace they were acting in (#67, D-55).

Three properties: an event written while someone acts in a workspace says which one,
the hash chain protects that field, and rows written before the field existed (or
events with no workspace) still verify, because a row without one serialises exactly
as it always did.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta

import pytest
from conftest import audit, login
from sqlalchemy import select, text

from doom.audit_labels import AuditAction
from doom.extensions import db
from doom.models import AuditLog, Item, WorkspaceMember, utcnow
from doom.security.audit import record_audit, verify_chain
from doom.workspaces import SESSION_KEY, workspace_id_for_user

PASSWORD = "a-long-enough-passphrase"


def last_row(action):
    return db.session.execute(
        select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.seq.desc()).limit(1)
    ).scalar_one()


class TestEventsCarryTheWorkspace:
    def test_a_signed_in_event_names_the_workspace_being_acted_in(self, client, alice):
        login(client, "alice")

        row = last_row("login")

        assert row.workspace_id == workspace_id_for_user(alice.id)

    def test_acting_in_a_shared_workspace_is_recorded_as_that_workspace(self, client, alice, bob):
        shared = workspace_id_for_user(alice.id)
        db.session.add(WorkspaceMember(workspace_id=shared, user_id=bob.id, role="member"))
        db.session.commit()
        login(client, "bob")
        with client.session_transaction() as s:
            s[SESSION_KEY] = str(shared)

        client.post("/items/new", data={"name": "Drill", "quantity": "1"})
        client.post("/workspaces/leave")     # about the workspace being left

        left = last_row("workspace_left")
        assert left.workspace_id == shared and left.actor_user_id == bob.id
        assert workspace_id_for_user(bob.id) != shared

    def test_switching_is_recorded_against_the_workspace_switched_to(self, client, alice, bob):
        shared = workspace_id_for_user(alice.id)
        db.session.add(WorkspaceMember(workspace_id=shared, user_id=bob.id, role="member"))
        db.session.commit()
        login(client, "bob")

        client.post("/workspaces/switch", data={"workspace_id": str(shared)})

        assert last_row("workspace_switched").workspace_id == shared

    def test_an_event_with_nobody_signed_in_has_no_workspace(self, client, alice):
        client.post("/login", data={"username": "alice", "password": "wrong-password-here"})

        assert last_row("login_failed").workspace_id is None

    def test_an_event_can_name_a_workspace_explicitly(self, alice):
        elsewhere = workspace_id_for_user(alice.id)

        record_audit(action=AuditAction.WORKSPACE_JOINED, workspace_id=elsewhere, commit=True)

        assert last_row("workspace_joined").workspace_id == elsewhere


class TestTheChainProtectsIt:
    def test_a_workspace_on_a_row_is_part_of_its_hash(self, alice):
        record_audit(action=AuditAction.WORKSPACE_JOINED, workspace_id=workspace_id_for_user(alice.id), commit=True)
        row = last_row("workspace_joined")
        assert row.row_hash == row.compute_hash()

        row.workspace_id = None
        assert row.compute_hash() != row.row_hash

    def test_changing_the_workspace_on_a_stored_row_is_detected(self, alice, bob):
        record_audit(action=AuditAction.WORKSPACE_JOINED, workspace_id=workspace_id_for_user(alice.id), commit=True)
        assert verify_chain()["ok"] is True

        # As the privileged role, which is the only thing that can: the app role cannot UPDATE.
        db.session.execute(
            text("UPDATE audit_log SET workspace_id = :other WHERE action = 'workspace_joined'"),
            {"other": workspace_id_for_user(bob.id)},
        )
        db.session.commit()

        result = verify_chain()
        assert result["ok"] is False and "hash" in result["problem"].lower()

    def test_a_row_without_a_workspace_hashes_exactly_as_it_always_did(self, alice):
        audit("item_created", actor=alice, detail="written before workspaces")
        row = last_row("item_created")
        assert row.workspace_id is None

        # The pre-workspace serialisation, written out: nine fields, no extra part.
        parts = [
            str(row.seq), row.created_at.isoformat(), str(row.actor_user_id or ""),
            row.actor_username or "", row.action or "", row.object_type or "",
            row.object_id or "", row.detail or "", row.ip or "",
        ]
        expected = hashlib.sha256(f"{row.prev_hash}\x1e{'\x1f'.join(parts)}".encode()).hexdigest()
        assert row.row_hash == expected

    def test_a_chain_of_old_style_and_new_style_rows_verifies(self, client, alice):
        audit("item_created", actor=alice)                    # no workspace
        login(client, "alice")                                # with one
        audit("item_updated", actor=alice)                    # no request: none
        record_audit(action=AuditAction.WORKSPACE_JOINED, workspace_id=workspace_id_for_user(alice.id), commit=True)

        result = verify_chain()

        assert result["ok"] is True, result["problem"]
        assert result["checked"] == result["total"] >= 4
