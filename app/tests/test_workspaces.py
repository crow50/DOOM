"""The workspace foundation (#67, D-55): an entity, members with a role, and a
personal workspace for every user. Nothing reads these tables yet, so the tests
pin what is there to be built on, not behaviour that depends on it."""

from __future__ import annotations

import pathlib

import pytest
from flask_migrate import upgrade
from sqlalchemy import select, text
from sqlalchemy.exc import DataError, IntegrityError

import doom
from doom import create_app
from doom import validation as v
from doom.config import TestConfig
from doom.extensions import db
from doom.models import Attachment, Item, Location, NfcTag, User, Workspace, WorkspaceMember
from doom.workspaces import workspace_id_for_user

from conftest import login, make_user

MIGRATIONS = pathlib.Path(doom.__file__).parent.parent / "migrations"
SCRATCH = "workspace_backfill"
BEFORE_WORKSPACES = "d7a3e9c51f28"


def membership(user):
    return db.session.execute(
        select(WorkspaceMember).where(WorkspaceMember.user_id == user.id)
    ).scalars().all()


class TestRoles:
    def test_the_role_names_are_the_ones_eJ_chose(self):
        assert v.WORKSPACE_ROLES == ("owner", "manager", "member", "read_only")

    def test_an_unknown_role_is_refused_by_the_database(self, alice):
        workspace = Workspace(name="Home")
        db.session.add(workspace)
        db.session.flush()
        db.session.add(WorkspaceMember(workspace_id=workspace.id, user_id=alice.id, role="admin"))
        with pytest.raises((DataError, IntegrityError)):
            db.session.flush()
        db.session.rollback()

    def test_a_user_is_in_a_workspace_once(self, alice):
        workspace = Workspace(name="Home")
        workspace.members.append(WorkspaceMember(user_id=alice.id, role="owner"))
        workspace.members.append(WorkspaceMember(user_id=alice.id, role="member"))
        db.session.add(workspace)
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


class TestSettings:
    def test_the_inactivity_lockout_is_off_with_a_90_day_default(self):
        workspace = Workspace(name="Home")
        db.session.add(workspace)
        db.session.commit()
        db.session.refresh(workspace)

        assert workspace.inactivity_lockout_enabled is False
        assert workspace.inactivity_lockout_days == 90 == v.INACTIVITY_LOCKOUT_DAYS_DEFAULT
        assert workspace.personal is False

    def test_a_lockout_period_must_be_at_least_a_day(self):
        db.session.add(Workspace(name="Home", inactivity_lockout_days=0))
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


class TestPersonalWorkspace:
    def test_registering_makes_the_new_user_the_owner_of_a_personal_workspace(self, client):
        client.post("/register", data={
            "username": "newbie",
            "password": "relentless-kettle-mango-ribbon",
            "confirm": "relentless-kettle-mango-ribbon",
        })

        user = db.session.query(User).filter_by(username="newbie").one()
        (member,) = membership(user)
        assert member.role == "owner"
        assert member.workspace.personal is True
        assert "newbie" in member.workspace.name

    def test_a_refused_registration_makes_no_workspace(self, client):
        before = db.session.query(Workspace).count()

        client.post("/register", data={"username": "newbie", "password": "short", "confirm": "short"})

        assert db.session.query(Workspace).count() == before

    def test_deleting_a_user_removes_their_membership(self, alice):
        workspace = Workspace(name="Home")
        workspace.members.append(WorkspaceMember(user_id=alice.id, role="owner"))
        db.session.add(workspace)
        db.session.commit()

        db.session.delete(alice)
        db.session.commit()

        assert db.session.query(WorkspaceMember).count() == 0

    def test_seeding_the_demo_account_gives_it_a_workspace(self, app):
        from click.testing import CliRunner  # noqa: F401  (the Flask runner wraps it)

        result = app.test_cli_runner().invoke(args=["seed"])

        assert result.exit_code == 0, result.output
        demo = db.session.query(User).filter_by(username="demo").one()
        assert [m.role for m in membership(demo)] == ["owner"]


class _ScratchConfig(TestConfig):
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"options": f"-csearch_path={SCRATCH},public"}
    }


class TestMigrationBackfill:
    def test_every_existing_user_becomes_the_owner_of_a_personal_workspace(self, app):
        db.session.execute(text(f"DROP SCHEMA IF EXISTS {SCRATCH} CASCADE"))
        db.session.execute(text(f"CREATE SCHEMA {SCRATCH}"))
        db.session.commit()
        scratch = create_app(_ScratchConfig)
        try:
            with scratch.app_context():
                upgrade(directory=str(MIGRATIONS), revision=BEFORE_WORKSPACES)
                for name in ("ada", "grace"):
                    db.session.execute(
                        text("INSERT INTO users (id, username, password_hash, is_active, "
                             "session_version, failed_login_count) "
                             "VALUES (gen_random_uuid(), :n, 'x', true, 1, 0)"),
                        {"n": name},
                    )
                db.session.execute(
                    text("UPDATE users SET display_name = 'Grace H.' WHERE username = 'grace'")
                )
                db.session.commit()

                upgrade(directory=str(MIGRATIONS))

                rows = db.session.execute(text(
                    "SELECT u.username::text, m.role::text, w.name, w.personal "
                    "FROM workspace_members m JOIN users u ON u.id = m.user_id "
                    "JOIN workspaces w ON w.id = m.workspace_id ORDER BY u.username"
                )).all()
                assert rows == [
                    ("ada", "owner", "ada's workspace", True),
                    ("grace", "owner", "Grace H.'s workspace", True),
                ]
                assert db.session.execute(text("SELECT count(*) FROM workspaces")).scalar() == 2
                db.session.remove()
                db.engine.dispose()
        finally:
            db.session.rollback()
            db.session.execute(text(f"DROP SCHEMA IF EXISTS {SCRATCH} CASCADE"))
            db.session.commit()


class TestEveryUserHasAPersonalWorkspace:
    """The model layer keeps this true for every creation path (D-55)."""

    def test_a_user_made_anywhere_owns_one_workspace(self, alice):
        (member,) = membership(alice)
        assert member.role == "owner" and member.workspace.personal is True

    def test_the_workspace_a_user_acts_in_is_their_personal_one(self, alice):
        (member,) = membership(alice)
        assert workspace_id_for_user(alice.id) == member.workspace_id


class TestRowsBelongToTheCreatorsWorkspace:
    def test_a_row_made_without_a_workspace_gets_its_creators(self, alice):
        location = Location(owner_id=alice.id, kind="bin", name="Tote", depth=0)
        db.session.add(location)
        db.session.flush()
        item = Item(owner_id=alice.id, location_id=location.id, name="Drill", quantity=1)
        tag = NfcTag(owner_id=alice.id, item_id=None, location_id=location.id, tag_uid="04AABB")
        db.session.add_all([item, tag])
        db.session.commit()

        mine = workspace_id_for_user(alice.id)
        assert location.workspace_id == item.workspace_id == tag.workspace_id == mine

    def test_two_users_do_not_share_a_workspace(self, alice, bob):
        assert workspace_id_for_user(alice.id) != workspace_id_for_user(bob.id)


class TestAccessFollowsTheWorkspaceNotTheCreator:
    """Reads are scoped by workspace_id. owner_id is only who created the row."""

    def _item_in_alices_workspace_created_by_bob(self, alice, bob):
        location = Location(owner_id=alice.id, kind="bin", name="Shared tote", depth=0)
        db.session.add(location)
        db.session.flush()
        item = Item(
            owner_id=bob.id, workspace_id=workspace_id_for_user(alice.id),
            location_id=location.id, name="Made by bob, owned by the workspace", quantity=1,
        )
        db.session.add(item)
        db.session.commit()
        return item

    def test_the_workspace_member_can_open_a_row_someone_else_created(self, client, alice, bob):
        item = self._item_in_alices_workspace_created_by_bob(alice, bob)

        login(client, "alice")

        assert client.get(f"/items/{item.id}").status_code == 200

    def test_the_creator_loses_nothing_by_being_the_creator_but_gains_nothing_either(
        self, client, alice, bob
    ):
        """bob made it, but it is not in bob's workspace, so bob cannot see it (404, not 403)."""
        item = self._item_in_alices_workspace_created_by_bob(alice, bob)

        login(client, "bob")

        assert client.get(f"/items/{item.id}").status_code == 404

    def test_the_account_page_renders_for_a_workspace_holding_rows_others_created(self, client, alice, bob):
        self._item_in_alices_workspace_created_by_bob(alice, bob)

        login(client, "alice")
        page = client.get("/account/")

        assert page.status_code == 200


class TestOwnershipBackfill:
    """The migration that moves ownership to the workspace files every existing row under its creator's workspace."""

    def test_existing_rows_end_up_in_their_creators_workspace(self, app):
        db.session.execute(text(f"DROP SCHEMA IF EXISTS {SCRATCH} CASCADE"))
        db.session.execute(text(f"CREATE SCHEMA {SCRATCH}"))
        db.session.commit()
        scratch = create_app(_ScratchConfig)
        try:
            with scratch.app_context():
                upgrade(directory=str(MIGRATIONS), revision="e1b4a7c2d905")
                for name in ("ada", "grace"):
                    db.session.execute(
                        text("INSERT INTO users (id, username, password_hash, is_active, "
                             "session_version, failed_login_count) "
                             "VALUES (gen_random_uuid(), :n, 'x', true, 1, 0)"),
                        {"n": name},
                    )
                    # Users made before the workspaces migration have a workspace only
                    # because that migration gave them one.
                db.session.commit()
                db.session.execute(text("DELETE FROM workspace_members"))
                db.session.execute(text("DELETE FROM workspaces"))
                db.session.commit()      # grace and ada now have none: the backfill must cope
                for name in ("ada", "grace"):
                    db.session.execute(text(
                        "INSERT INTO locations (id, owner_id, kind, name, depth, visibility) "
                        "SELECT gen_random_uuid(), id, 'bin', :loc, 0, 'private' FROM users WHERE username = :n"
                    ), {"n": name, "loc": name + " bin"})
                    db.session.execute(text(
                        "INSERT INTO items (id, owner_id, name, quantity, visibility) "
                        "SELECT gen_random_uuid(), id, :item, 1, 'private' FROM users WHERE username = :n"
                    ), {"n": name, "item": name + " drill"})
                db.session.commit()

                # Through the deploy guard, with no confirmation: this migration must not
                # be mistaken for one that drops or rewrites data, or make up would refuse it.
                from doom import migrate_guard

                # Up to this migration only: later ones (a widened column, say) are judged on their own.
                result = migrate_guard.deploy(str(MIGRATIONS), to_revision="f3a9c6b1d204")
                assert "f3a9c6b1d204" in result.applied

                rows = db.session.execute(text(
                    "SELECT u.username::text, w.personal, count(*) "
                    "FROM items i JOIN workspaces w ON w.id = i.workspace_id "
                    "JOIN workspace_members m ON m.workspace_id = w.id AND m.user_id = i.owner_id "
                    "JOIN users u ON u.id = i.owner_id GROUP BY 1, 2 ORDER BY 1"
                )).all()
                assert rows == [("ada", True, 1), ("grace", True, 1)]
                located = db.session.execute(text(
                    "SELECT count(*) FROM locations l JOIN workspace_members m "
                    "ON m.workspace_id = l.workspace_id AND m.user_id = l.owner_id"
                )).scalar()
                assert located == 2
                assert db.session.execute(text(
                    "SELECT count(*) FROM items WHERE workspace_id IS NULL")).scalar() == 0
                db.session.remove()
                db.engine.dispose()
        finally:
            db.session.rollback()
            db.session.execute(text(f"DROP SCHEMA IF EXISTS {SCRATCH} CASCADE"))
            db.session.commit()
