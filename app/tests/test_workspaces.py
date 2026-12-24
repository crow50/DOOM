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
from doom.models import User, Workspace, WorkspaceMember

from conftest import make_user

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
