"""The deploy-time migration step refuses on a breaking conflict (#41, #50).

Three cases count, and each must leave the database untouched and say which one
it hit: a migration that fails part-way (1), a database ahead of this build (2),
a migration that would drop or rewrite data (3). The tests run against a scratch
schema of the real test database, as test_migrations_match_models does, with a
copy of the migrations directory that a test can add a revision to.
"""

from __future__ import annotations

import pathlib
import shutil

import pytest
from sqlalchemy import text

import doom
from doom import create_app, migrate_guard
from doom.config import TestConfig
from doom.extensions import db

SCRATCH = "deploy_check"
REAL_MIGRATIONS = pathlib.Path(doom.__file__).parent.parent / "migrations"


class _ScratchConfig(TestConfig):
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"options": f"-csearch_path={SCRATCH},public"}
    }


@pytest.fixture
def scratch_app(app):
    def drop():
        db.session.rollback()
        db.session.execute(text(f"DROP SCHEMA IF EXISTS {SCRATCH} CASCADE"))
        db.session.commit()

    drop()
    db.session.execute(text(f"CREATE SCHEMA {SCRATCH}"))
    db.session.commit()
    scratch = create_app(_ScratchConfig)
    try:
        yield scratch
    finally:
        with scratch.app_context():
            db.session.remove()
            db.engine.dispose()
        drop()


@pytest.fixture
def migrations(tmp_path):
    """A private copy of the migrations directory a test may extend."""
    target = tmp_path / "migrations"
    shutil.copytree(REAL_MIGRATIONS, target, ignore=shutil.ignore_patterns("__pycache__"))
    return target


def add_revision(directory: pathlib.Path, name: str, upgrade_body: str) -> str:
    """Write a revision on top of the current head and return its id."""
    from alembic.script import ScriptDirectory

    # The config comes from a throwaway Alembic Config, not the app, so this can
    # run outside a scratch app context.
    from alembic.config import Config

    config = Config(str(directory / "alembic.ini"))
    config.set_main_option("script_location", str(directory))
    head = ScriptDirectory.from_config(config).get_current_head()
    revision = f"t{abs(hash(name)) % 10**10:010d}"
    (directory / "versions" / f"{revision}_{name}.py").write_text(
        f'''"""{name}"""
import sqlalchemy as sa
from alembic import op

revision = "{revision}"
down_revision = "{head}"
branch_labels = None
depends_on = None


def upgrade():
{upgrade_body}


def downgrade():
    pass
'''
    )
    return revision


def recorded() -> tuple[str, ...]:
    with db.engine.connect() as connection:
        from alembic.runtime.migration import MigrationContext

        return MigrationContext.configure(connection).get_current_heads()


def migrate_to_head(directory) -> migrate_guard.DeployResult:
    migrate_guard.ensure_extensions()
    return migrate_guard.deploy(str(directory))


def has_column(table: str, column: str) -> bool:
    return bool(
        db.session.execute(
            text(
                "SELECT 1 FROM information_schema.columns "
                "WHERE table_schema = :s AND table_name = :t AND column_name = :c"
            ),
            {"s": SCRATCH, "t": table, "c": column},
        ).first()
    )


class TestFindDestructive:
    @pytest.mark.parametrize(
        "sql",
        [
            "ALTER TABLE items DROP COLUMN note;",
            "DROP TABLE nfc_tags;",
            "TRUNCATE items;",
            "DELETE FROM items WHERE qty = 0;",
            "UPDATE items SET name = lower(name);",
            "ALTER TABLE items ALTER COLUMN qty TYPE bigint;",
            "UPDATE items SET workspace_id = (SELECT 1) WHERE name IS NULL;",
            "UPDATE items SET a = 1, b = 2 WHERE a IS NULL;",
            "UPDATE items SET a = 1 WHERE b IN (SELECT id FROM x WHERE a IS NULL) AND qty > 0;",
            "alter table items\n  alter column qty set data type bigint;",
        ],
    )
    def test_flags_statements_that_remove_or_rewrite_data(self, sql):
        assert migrate_guard.find_destructive(sql)

    @pytest.mark.parametrize(
        "sql",
        [
            "-- Running upgrade a -> b\nALTER TABLE items ADD COLUMN note TEXT;",
            "CREATE INDEX ix_items_name ON items (name);",
            "DROP INDEX ix_items_name;",
            "ALTER TABLE items ALTER COLUMN note SET NOT NULL;",
            "ALTER TABLE items RENAME COLUMN note TO memo;",
            "CREATE TABLE extras (id INTEGER PRIMARY KEY);",
            "UPDATE items SET workspace_id = (SELECT m.id FROM m WHERE m.u = items.owner_id LIMIT 1) WHERE workspace_id IS NULL;",
            "UPDATE items SET a = 1, b = 2 WHERE a IS NULL AND b IS NULL;",
            "UPDATE alembic_version SET version_num='abc' WHERE alembic_version.version_num = 'def';",
        ],
    )
    def test_lets_additive_and_neutral_changes_through(self, sql):
        assert migrate_guard.find_destructive(sql) == []


class TestDeploy:
    def test_an_empty_database_is_brought_to_head(self, scratch_app, migrations):
        with scratch_app.app_context():
            result = migrate_to_head(migrations)

            assert result.before is None and result.applied
            assert recorded() == (result.after,)

    def test_a_current_database_is_left_alone(self, scratch_app, migrations):
        with scratch_app.app_context():
            migrate_to_head(migrations)
            result = migrate_guard.deploy(str(migrations))

            assert result.applied == []
            assert "up to date" in result.summary()

    def test_an_additive_migration_is_applied_without_asking(self, scratch_app, migrations):
        with scratch_app.app_context():
            migrate_to_head(migrations)
            new = add_revision(
                migrations, "add_note",
                '    op.add_column("items", sa.Column("memo", sa.Text(), nullable=True))',
            )
            result = migrate_guard.deploy(str(migrations))

            assert result.after == new
            assert has_column("items", "memo")

    def test_a_build_with_no_migration_files_applies_nothing(self, scratch_app, migrations):
        # `make baseline` deletes the history, then runs make up before it writes
        # the new one; that start must not be refused.
        for f in (migrations / "versions").glob("*.py"):
            f.unlink()
        with scratch_app.app_context():
            result = migrate_guard.deploy(str(migrations))

            assert result.applied == [] and "no migration files" in result.summary()

    def test_a_build_with_no_migration_files_still_refuses_a_migrated_database(
        self, scratch_app, migrations
    ):
        with scratch_app.app_context():
            migrate_to_head(migrations)
            for f in (migrations / "versions").glob("*.py"):
                f.unlink()

            with pytest.raises(migrate_guard.MigrationBlocked) as blocked:
                migrate_guard.deploy(str(migrations))

            assert blocked.value.case == 2

    # --- case 2 -------------------------------------------------------------
    def test_case_2_a_database_ahead_of_the_build_is_refused(self, scratch_app, migrations):
        with scratch_app.app_context():
            migrate_to_head(migrations)
            db.session.execute(text("UPDATE alembic_version SET version_num = 'feedface0001'"))
            db.session.commit()

            with pytest.raises(migrate_guard.MigrationBlocked) as blocked:
                migrate_guard.deploy(str(migrations))

            assert blocked.value.case == 2
            assert "feedface0001" in blocked.value.render()
            assert recorded() == ("feedface0001",)

    # --- case 3 -------------------------------------------------------------
    def test_case_3_a_migration_that_drops_a_column_is_refused_and_changes_nothing(
        self, scratch_app, migrations
    ):
        with scratch_app.app_context():
            head = migrate_to_head(migrations).after
            add_revision(migrations, "drop_barcode", '    op.drop_column("items", "barcode")')

            with pytest.raises(migrate_guard.MigrationBlocked) as blocked:
                migrate_guard.deploy(str(migrations))

            assert blocked.value.case == 3
            assert "drops a column" in blocked.value.render()
            assert "DOOM_ALLOW_DESTRUCTIVE_MIGRATION" in blocked.value.render()
            assert has_column("items", "barcode")
            assert recorded() == (head,)

    def test_case_3_can_be_accepted_on_purpose(self, scratch_app, migrations):
        with scratch_app.app_context():
            migrate_to_head(migrations)
            new = add_revision(migrations, "drop_barcode", '    op.drop_column("items", "barcode")')

            result = migrate_guard.deploy(str(migrations), allow_destructive=True)

            assert result.after == new
            assert not has_column("items", "barcode")

    def test_a_first_install_is_not_asked_about_data_it_does_not_have(self, scratch_app, migrations):
        with scratch_app.app_context():
            add_revision(migrations, "drop_barcode", '    op.drop_column("items", "barcode")')

            # An empty database has nothing to lose, so no confirmation is needed.
            result = migrate_to_head(migrations)

            assert result.before is None

    # --- case 1 -------------------------------------------------------------
    def test_case_1_a_migration_that_fails_part_way_rolls_back_everything(
        self, scratch_app, migrations
    ):
        with scratch_app.app_context():
            head = migrate_to_head(migrations).after
            add_revision(
                migrations, "half_done",
                '    op.add_column("items", sa.Column("half", sa.Text(), nullable=True))\n'
                '    op.execute("SELECT 1/0")',
            )

            with pytest.raises(migrate_guard.MigrationBlocked) as blocked:
                migrate_guard.deploy(str(migrations))

            assert blocked.value.case == 1
            text_out = blocked.value.render()
            assert "rolled back" in text_out and head in text_out
            assert not has_column("items", "half")
            assert recorded() == (head,)

    def test_case_1_two_heads_in_the_build_are_refused(self, scratch_app, migrations):
        with scratch_app.app_context():
            migrate_to_head(migrations)
            (migrations / "versions" / "aaaa11112222_fork.py").write_text(
                '"""fork"""\nrevision = "aaaa11112222"\ndown_revision = "372bba4db7ea"\n'
                "branch_labels = None\ndepends_on = None\n"
                "def upgrade():\n    pass\ndef downgrade():\n    pass\n"
            )

            with pytest.raises(migrate_guard.MigrationBlocked) as blocked:
                migrate_guard.deploy(str(migrations))

            assert blocked.value.case == 1


class TestDeployCommand:
    """``flask db-deploy``: the command the migrate service runs."""

    @staticmethod
    def _invoke(scratch_app):
        # The autouse fixture has the main app's context pushed, and Flask's
        # with_appcontext does not push another when one exists, so the command
        # would run against the wrong database. Push the scratch app's first.
        with scratch_app.app_context():
            return scratch_app.test_cli_runner().invoke(args=["db-deploy"])

    def _role_exists(self):
        return db.session.execute(text("SELECT 1 FROM pg_roles WHERE rolname = 'doom_app'")).first()

    def test_a_blocked_deploy_exits_non_zero_and_prints_the_case(self, scratch_app, monkeypatch):
        with scratch_app.app_context():
            migrate_guard.ensure_extensions()
            migrate_to_head(REAL_MIGRATIONS)
            db.session.execute(text("UPDATE alembic_version SET version_num = 'feedface0002'"))
            db.session.commit()

        result = self._invoke(scratch_app)

        assert result.exit_code == 1
        assert "MIGRATION BLOCKED - case 2 of 3" in result.output
        assert "NOT started" in result.output

    def test_a_clean_deploy_migrates_then_applies_the_privilege_rules(self, scratch_app):
        with scratch_app.app_context():
            if not self._role_exists():
                pytest.skip("no doom_app role in this database; CI's db container has one")

        result = self._invoke(scratch_app)

        assert result.exit_code == 0, result.output
        assert "Applied" in result.output
        assert "audit_log is append-only" in result.output


class TestTheBarcodeMigration:
    """D-76 widens items.barcode. The guard calls any column type change a rewrite, so the operator accepts
    this one on purpose after a backup; this pins both halves of that, so a deploy never surprises."""

    def test_it_is_flagged_and_says_why(self, scratch_app):
        with scratch_app.app_context():
            sql = migrate_guard._render_pending_sql(str(REAL_MIGRATIONS), "c4e8a1d7b930", "e7a2c9d41b58")
            assert any("column's type" in line for line in migrate_guard.find_destructive(sql))

    def test_a_target_revision_stops_there(self, scratch_app):
        with scratch_app.app_context():
            result = migrate_guard.deploy(str(REAL_MIGRATIONS), to_revision="c4e8a1d7b930")
            assert result.after == "c4e8a1d7b930" and "e7a2c9d41b58" not in result.applied

    def test_it_applies_once_accepted_and_keeps_what_was_stored(self, scratch_app):
        with scratch_app.app_context():
            migrate_guard.deploy(str(REAL_MIGRATIONS), to_revision="c4e8a1d7b930")
            with pytest.raises(migrate_guard.MigrationBlocked) as blocked:
                db.session.execute(text("INSERT INTO workspaces (id, name, personal, inactivity_lockout_enabled, "
                                        "inactivity_lockout_days, created_at, updated_at) VALUES "
                                        "(gen_random_uuid(), 'w', true, false, 90, now(), now())"))
                db.session.execute(text("INSERT INTO users (id, username, password_hash, is_active, session_version, "
                                        "failed_login_count, reset_code_attempts, created_at, updated_at) VALUES "
                                        "(gen_random_uuid(), 'uuu', 'x', true, 1, 0, 0, now(), now())"))
                db.session.execute(text(
                    "INSERT INTO items (id, owner_id, workspace_id, name, quantity, barcode, visibility, created_at, updated_at) "
                    "SELECT gen_random_uuid(), u.id, w.id, 'old', 1, '4006381333931', 'private', now(), now() "
                    "FROM users u, workspaces w"))
                db.session.commit()
                migrate_guard.deploy(str(REAL_MIGRATIONS), to_revision="e7a2c9d41b58")
            assert blocked.value.case == 3
            result = migrate_guard.deploy(
                str(REAL_MIGRATIONS), to_revision="e7a2c9d41b58", allow_destructive=True
            )
            assert result.after == "e7a2c9d41b58"
            assert db.session.execute(text("SELECT barcode FROM items")).scalar() == "4006381333931"
            db.session.execute(text("UPDATE items SET barcode = 'AB-1234-C'"))
            db.session.commit()

            # Follow-on email reset migration is purely additive and needs no override.
            next_result = migrate_guard.deploy(str(REAL_MIGRATIONS), to_revision="a3f9b2c1d847")
            assert next_result.after == "a3f9b2c1d847"
