"""Apply pending migrations at deploy time, or refuse and say exactly why (#41).

``flask db-deploy`` runs this from the one-shot ``migrate`` service (#50) before
``web`` starts. It exits non-zero on a *breaking conflict*, so ``web`` waits on
``service_completed_successfully`` and never starts on a schema its code does
not match. Three cases count, in EJ's words "all three":

1. a migration that fails part-way;
2. a database already ahead of this build (a rollback to an older version);
3. a migration that would drop or rewrite data.

Each is reported by number, with what to do next. Case 3 is judged *before*
anything runs: the pending migrations are rendered to SQL with Alembic's offline
mode and scanned for statements that remove or rewrite rows or columns. A
fresh database has nothing to lose, so the scan only applies to a database that
already holds a revision. The operator can accept a case-3 migration on purpose
(``DOOM_ALLOW_DESTRUCTIVE_MIGRATION=1``, after ``make backup``).

Case 1 needs no special code to be safe: Postgres DDL is transactional and the
migrations run in one transaction, so a failure leaves the database exactly as
it was. The message says so, and names the revision it is still at.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass, field

from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from flask import current_app
from flask_migrate import upgrade
from sqlalchemy import text

from .extensions import db

#: Statements in rendered migration SQL that remove or rewrite stored data,
#: with a plain-words label for the warning. Upper-cased text is matched, so
#: this is deliberately conservative: a string literal that merely contains
#: one of these words also trips it, which is the safe way to be wrong.
DESTRUCTIVE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), label)
    for pattern, label in (
        (r"\bDROP\s+TABLE\b", "drops a table"),
        (r"\bDROP\s+COLUMN\b", "drops a column"),
        (r"\bDROP\s+SCHEMA\b", "drops a schema"),
        (r"\bTRUNCATE\b", "empties a table"),
        (r"\bDELETE\s+FROM\b", "deletes rows"),
        (r"\bUPDATE\s+\S+\s+SET\b", "rewrites rows"),
        (r"\bALTER\s+COLUMN\s+\S+\s+(?:SET\s+DATA\s+)?TYPE\b", "changes a column's type (rewrites the column)"),
    )
)


class MigrationBlocked(Exception):
    """A breaking conflict. ``case`` is 1, 2 or 3, as the module docstring lists."""

    def __init__(self, case: int, title: str, detail: list[str], next_steps: list[str]):
        super().__init__(title)
        self.case = case
        self.title = title
        self.detail = detail
        self.next_steps = next_steps

    def render(self) -> str:
        lines = [
            "",
            f"MIGRATION BLOCKED - case {self.case} of 3: {self.title}",
            "",
            *(f"  {line}" for line in self.detail),
            "",
            "  The web service was NOT started on this database.",
            "",
            "  What to do next:",
            *(f"    {line}" for line in self.next_steps),
            "",
        ]
        return "\n".join(lines)


@dataclass
class DeployResult:
    before: str | None
    after: str | None
    applied: list[str] = field(default_factory=list)

    def summary(self) -> str:
        if self.after is None:
            return "This build has no migration files; nothing to apply."
        if not self.applied:
            return f"Database schema is up to date (revision {self.after})."
        return (
            f"Applied {len(self.applied)} migration(s): "
            f"{self.before or 'empty database'} -> {self.after}."
        )


_ASSIGNMENT = re.compile(r"(?:\bSET|,)\s*(\w+)\s*=")


def _top_level_where(upper: str) -> int:
    """Index of the UPDATE's own WHERE, ignoring any inside parentheses; -1 if none."""
    depth, found = 0, -1
    for i, char in enumerate(upper):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif depth == 0 and upper.startswith("WHERE", i) and (i == 0 or not upper[i - 1].isalnum()):
            found = i
    return found


def _only_fills_empty_cells(upper: str) -> bool:
    """True for ``UPDATE t SET c = ... WHERE ... c IS NULL``: a backfill.

    An UPDATE that can only write to cells that are still empty cannot overwrite
    anything a person put there, so it is additive, the same as adding the column.
    Every assigned column must be guarded by its own ``IS NULL``; anything else
    (no WHERE, a different condition, a second column) is still a rewrite.
    """
    update = re.search(r"\bUPDATE\s+\S+\s+SET\b", upper)
    where = _top_level_where(upper)
    if not update or where < update.end():
        return False
    assigned = _ASSIGNMENT.findall("SET" + upper[update.end():where])
    condition = upper[where + len("WHERE"):]
    # Only a top-level IS NULL guards the write; one inside a subquery does not.
    while re.search(r"\([^()]*\)", condition):
        condition = re.sub(r"\([^()]*\)", " ", condition)
    return bool(assigned) and all(
        re.search(rf"\b{name}\s+IS\s+NULL\b", condition) for name in assigned
    )


def find_destructive(sql: str) -> list[str]:
    """The statements in ``sql`` that remove or rewrite data, as short lines."""
    found: list[str] = []
    for statement in sql.split(";"):
        # Alembic's own "-- Running upgrade a -> b" comments are not SQL.
        body = " ".join(
            line for line in statement.splitlines() if not line.lstrip().startswith("--")
        ).strip()
        upper = re.sub(r"\s+", " ", body.upper())
        # Alembic's own bookkeeping (UPDATE alembic_version ...) is not data.
        if "ALEMBIC_VERSION" in upper:
            continue
        if _only_fills_empty_cells(upper):
            continue
        for pattern, label in DESTRUCTIVE_PATTERNS:
            if pattern.search(upper):
                short = body if len(body) <= 100 else body[:97] + "..."
                found.append(f"{label}: {short}")
                break
    return found


def get_config(directory: str):
    """Alembic's Config for ``directory``, built by the app's Flask-Migrate."""
    return current_app.extensions["migrate"].migrate.get_config(directory)


def _recorded_revisions() -> tuple[str, ...]:
    with db.engine.connect() as connection:
        return MigrationContext.configure(connection).get_current_heads()


def _render_pending_sql(directory: str, current: str | None, target: str = "head") -> str:
    """The SQL the pending migrations would run, without touching the database."""
    import alembic.command

    config = get_config(directory)
    buffer = io.StringIO()
    config.output_buffer = buffer
    alembic.command.upgrade(config, f"{current}:{target}" if current else target, sql=True)
    return buffer.getvalue()


def deploy(directory: str, *, allow_destructive: bool = False, to_revision: str = "head") -> DeployResult:
    """Bring the database to the newest revision this build knows, or raise.

    Raises :class:`MigrationBlocked` for each of the three cases. Does not
    touch roles or grants; ``flask db-deploy`` does that after this returns.

    ``to_revision`` is for tests that look at one migration in a history that has since grown: the
    default, and everything ``flask db-deploy`` does, is the newest.
    """
    script = ScriptDirectory.from_config(get_config(directory))

    heads = script.get_heads()
    if len(heads) > 1:
        raise MigrationBlocked(
            1,
            "this build has two migration histories",
            [
                f"The migration files end in {len(heads)} places: {', '.join(heads)}.",
                "That is a build problem, not a database problem. Nothing was changed.",
            ],
            ["Do not run this build. Tell whoever made it, or check out a release tag and run make up again."],
        )
    # No migration files at all is `make baseline` between deleting the old
    # history and generating the new one; it has nothing to apply.
    head = heads[0] if heads else None

    recorded = _recorded_revisions()
    unknown: list[str] = []
    for revision in recorded:
        try:
            script.get_revision(revision)
        except CommandError:
            unknown.append(revision)
    if unknown or len(recorded) > 1:
        raise MigrationBlocked(
            2,
            "the database is ahead of this build",
            [
                f"The database says it is at revision {', '.join(recorded)}.",
                f"This build only knows migrations up to {head or 'none'}"
                + (f", and has never heard of {', '.join(unknown)}." if unknown else "."),
                "That usually means an older version was started after a newer one ran.",
                "Nothing was changed.",
            ],
            [
                "Start the newer version again: git checkout main, git pull, make up.",
                "Or, to really go back, restore a backup taken before the upgrade: "
                "make restore DB=backups/doom-db-<stamp>.sql.gz UPLOADS=backups/doom-uploads-<stamp>.tar.gz FORCE=1",
            ],
        )

    if head is None:
        return DeployResult(before=None, after=None)

    target = head if to_revision == "head" else script.get_revision(to_revision).revision
    current = recorded[0] if recorded else None
    if current == target:
        return DeployResult(before=current, after=target)

    pending = [r.revision for r in script.iterate_revisions(target, current)][::-1]

    # A database with no revision recorded is a new one: nothing to lose.
    if current is not None and not allow_destructive:
        risky = find_destructive(_render_pending_sql(directory, current, target))
        if risky:
            raise MigrationBlocked(
                3,
                "a migration would drop or rewrite data",
                [
                    f"The database is at {current}; this build would move it to {target}.",
                    "These statements remove or rewrite stored data:",
                    *(f"  - {line}" for line in risky),
                    "Nothing was changed.",
                ],
                [
                    "Take a backup first: make backup",
                    "Then accept the change on purpose: make upgrade DOOM_ALLOW_DESTRUCTIVE_MIGRATION=1",
                    "Then start the rest of the stack: make up",
                    "Or stay on the previous version, which is safe to keep running.",
                ],
            )

    try:
        upgrade(directory=directory, revision=target)
    except Exception as exc:  # noqa: BLE001 - whatever the migration raised, it is case 1
        db.session.rollback()
        db.engine.dispose()
        still = _recorded_revisions()
        raise MigrationBlocked(
            1,
            "a migration failed part-way",
            [
                f"Moving from {current or 'an empty database'} to {target} failed with:",
                f"  {type(exc).__name__}: {_first_line(exc)}",
                "The migrations run in one transaction, so the database was rolled back and is still at "
                f"{', '.join(still) if still else 'no revision (empty)'}.",
            ],
            [
                "Read the full error: make logs-dump (or docker compose logs migrate).",
                "Fix the cause, or start the previous version, then make up again.",
            ],
        ) from exc

    return DeployResult(before=current, after=target, applied=pending)


def _first_line(exc: BaseException) -> str:
    return (str(exc).strip().splitlines() or [""])[0][:300]


def ensure_extensions() -> None:
    """The extensions the baseline needs, made as the schema owner before it runs.

    ``db/init/01-roles.sh`` creates them on a fresh volume; a volume that
    predates one would otherwise fail on the first column that uses it.
    """
    db.session.execute(text("CREATE EXTENSION IF NOT EXISTS citext"))
    db.session.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    db.session.commit()
