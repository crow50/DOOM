"""Migrations produce the schema the models describe.

The suite builds its schema with ``db.create_all()`` (from the models);
production builds it with ``flask db upgrade`` (from the migrations).  Nothing
else compares the two, so a model change without a migration, or a migration
that drifts from the model, passes every test and then fails in production.

Alembic's ``compare_metadata`` does not compare CHECK constraints, and the
schema leans on them, so this diffs what PostgreSQL reports instead: columns,
indexes and constraints, by name.

The migrated copy is built in a scratch *schema* of the same database, so the
test needs no CREATE DATABASE privilege and cannot touch the schema the rest of
the suite is using.
"""

from __future__ import annotations

import pathlib
import re

import pytest
from flask_migrate import upgrade
from sqlalchemy import text

import doom
from doom import create_app
from doom.config import TestConfig
from doom.extensions import db

SCRATCH = "migration_check"
MIGRATIONS = pathlib.Path(doom.__file__).parent.parent / "migrations"


class _ScratchSchemaConfig(TestConfig):
    # Every connection of this app resolves unqualified names in the scratch
    # schema first, so alembic creates (and versions) its tables there.  public
    # stays on the path for the citext type.
    SQLALCHEMY_ENGINE_OPTIONS = {
        "connect_args": {"options": f"-csearch_path={SCRATCH},public"}
    }


#: Drift that is known, harmless, and not fixed here: (kind, table, name).
#:
#: The baseline migration writes ck_doc_links_url_scheme as ``LIKE 'http://%%'``
#: (alembic rendered the model's ``%`` doubled), so a database built by
#: migrations stores ``%%`` where one built from the models stores ``%``.  In a
#: LIKE pattern the two match exactly the same strings, so nothing behaves
#: differently; correcting the stored text would take a new migration.  The test
#: fails if an entry stops being needed, so this list cannot go stale.
KNOWN_DRIFT = {("constraint", "doc_links", "ck_doc_links_url_scheme")}

COLUMNS = """
    SELECT c.relname, a.attname,
           format_type(a.atttypid, a.atttypmod), a.attnotnull,
           pg_get_expr(d.adbin, d.adrelid)
      FROM pg_attribute a
      JOIN pg_class c ON c.oid = a.attrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
      LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
     WHERE n.nspname = :schema AND c.relkind = 'r'
       AND a.attnum > 0 AND NOT a.attisdropped
       AND c.relname <> 'alembic_version'
"""

INDEXES = """
    SELECT tablename, indexname, indexdef
      FROM pg_indexes
     WHERE schemaname = :schema AND tablename <> 'alembic_version'
"""

CONSTRAINTS = """
    SELECT c.relname, k.conname, k.contype, pg_get_constraintdef(k.oid)
      FROM pg_constraint k
      JOIN pg_class c ON c.oid = k.conrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = :schema AND c.relname <> 'alembic_version'
"""


def _normalise(row, schema: str) -> tuple:
    """Strip the schema qualifier, the only thing that legitimately differs."""
    return tuple(
        re.sub(rf"\b{schema}\.", "", v) if isinstance(v, str) else v for v in row
    )


def _snapshot(schema: str) -> dict[str, set[tuple]]:
    out = {}
    for label, sql in (("column", COLUMNS), ("index", INDEXES), ("constraint", CONSTRAINTS)):
        rows = db.session.execute(text(sql), {"schema": schema}).all()
        out[label] = {_normalise(r, schema) for r in rows}
    return out


@pytest.fixture
def migrated_schema(app):
    def drop():
        db.session.execute(text(f"DROP SCHEMA IF EXISTS {SCRATCH} CASCADE"))
        db.session.commit()

    drop()
    db.session.execute(text(f"CREATE SCHEMA {SCRATCH}"))
    db.session.commit()
    try:
        scratch_app = create_app(_ScratchSchemaConfig)
        with scratch_app.app_context():
            upgrade(directory=str(MIGRATIONS))
            db.session.remove()
            db.engine.dispose()
        yield SCRATCH
    finally:
        db.session.rollback()
        drop()


def test_migrations_build_the_schema_the_models_describe(migrated_schema):
    models = _snapshot("public")
    migrations = _snapshot(migrated_schema)

    assert models["column"], "the models produced no tables; the comparison is vacuous"
    assert migrations["column"], "the migrations produced no tables; the comparison is vacuous"

    problems, seen = [], set()
    for kind in ("column", "index", "constraint"):
        for side, rows in (
            ("the models, not the migrations", models[kind] - migrations[kind]),
            ("the migrations, not the models", migrations[kind] - models[kind]),
        ):
            for row in sorted(rows):
                # Tables first in every row; the second field is the column,
                # index or constraint name.
                key = (kind, row[0], row[1])
                if key in KNOWN_DRIFT:
                    seen.add(key)
                else:
                    problems.append(f"{kind} in {side}: {row}")

    assert not problems, "\n" + "\n".join(problems)
    assert seen == KNOWN_DRIFT, (
        f"KNOWN_DRIFT lists drift that no longer exists: {sorted(KNOWN_DRIFT - seen)}; remove it"
    )
