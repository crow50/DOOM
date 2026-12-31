"""Operator commands.

Recovery lives here rather than in an email flow.  DOOM is self-hosted and
cannot assume SMTP, and a self-service password reset is the most attacked
path in web authentication - it is an unauthenticated endpoint that, by
design, hands out account access.  Declining to build one and pointing the
operator at a shell command is a deliberate reduction in attack surface,
recorded in docs/DECISIONS.md.
"""

from __future__ import annotations

import secrets

import click
from flask import Flask
from sqlalchemy import delete, func, inspect, select

from .audit_labels import AuditAction
from . import movements, validation as v
from .config import app_db_role
from .extensions import db
from .models import Location, PasswordResetToken, User, UserPasskey, utcnow
from .security.revocation import end_sessions
from .security.passwords import (
    PasswordPolicyError,
    check_policy,
    hash_password,
)


def _user_or_fail(username: str) -> User:
    """The account called ``username``, or a Click failure that says so.

    The one place the operator commands look a user up, so a missing account is
    reported the same way by every command: ``Error: No such user: ...`` on
    stderr and exit status 1, which is what ``click.ClickException`` does.
    The name is normalised first, so ``Alice`` finds ``alice``.
    """
    name = v.normalize_username(username)
    user = db.session.execute(
        select(User).where(User.username == name)
    ).scalar_one_or_none()
    if user is None:
        raise click.ClickException(f"No such user: {name}")
    return user


def register_cli(app: Flask) -> None:

    @app.cli.command("unlock-user")
    @click.argument("username")
    def unlock_user(username: str) -> None:
        """Clear a lockout immediately.

        Rarely needed: lockouts expire on their own within fifteen minutes by
        design (T-31).  This exists for the operator who does not want to
        wait.
        """
        user = _user_or_fail(username)

        user.failed_login_count = 0
        user.locked_until = None
        db.session.commit()
        click.echo(f"Unlocked {user.username}.")

    @app.cli.command("revoke-sessions")
    @click.argument("username", required=False)
    @click.option("--all-users", is_flag=True,
                  help="Every account, not one. For a suspected key compromise.")
    def revoke_sessions(username: str | None, all_users: bool) -> None:
        """End every active session for one user, or for everybody.

        ASVS 5.0.0-7.4.5. There is no administrative surface inside the
        application - deliberately, because an in-application admin role is a
        privilege-escalation target reachable over HTTP - so this lives where
        the other operator verbs do: a command run against the container by
        somebody who already has the host.

        Both halves are done, because either alone leaves a way back in:
        session_version is bumped, which invalidates every cookie ever issued
        for the account, and the UserSession rows are marked revoked, which is
        what the account page reads and what the per-request check consults.
        """
        if all_users == bool(username):
            raise click.UsageError("Name one user, or pass --all-users.")

        if all_users:
            users = db.session.execute(select(User)).scalars().all()
        else:
            users = [_user_or_fail(username)]

        ended = 0
        for user in users:
            user.session_version += 1
            ended += end_sessions(user, action=AuditAction.SESSIONS_REVOKED_BY_OPERATOR)

        db.session.commit()
        click.echo(
            f"Ended {ended} session(s) across {len(users)} account(s). "
            f"Every previously issued cookie is now invalid."
        )

    @app.cli.command("set-password")
    @click.argument("username")
    @click.password_option()
    def set_password(username: str, password: str) -> None:
        """Set a password directly. The operator's recovery path."""
        user = _user_or_fail(username)
        name = user.username

        try:
            check_policy(password, username=name)
        except PasswordPolicyError as exc:
            click.echo(f"Rejected: {exc}")
            raise SystemExit(1) from exc

        user.password_hash = hash_password(password)
        # Every existing session dies with the old password (T-06).
        user.session_version += 1
        user.failed_login_count = 0
        user.locked_until = None
        db.session.execute(
            delete(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.used_at.is_(None),
            )
        )
        db.session.commit()
        click.echo(f"Password updated for {name}. All sessions invalidated.")

    @app.cli.command("delete-account")
    @click.argument("username")
    @click.option("--yes", is_flag=True, help="Do it without asking.")
    def delete_account_command(username: str, yes: bool) -> None:
        """Delete an account: erase the identity, keep the history (#304, D-73).

        Removes the username, password, email, second factor and every session, and the
        account can never sign in again. What the person added to a workspace stays with
        the workspace, and the audit trail keeps the name it was written under. A
        workspace where they were the only member goes with them, files included. Refused,
        with nothing changed, while they are the only owner of a workspace that has other
        members: make someone else an owner first.
        """
        from .security.account_deletion import AccountBlocked, delete_account, plan_for

        user = _user_or_fail(username)
        name = user.username
        plan = plan_for(user)
        if plan.blocked:
            names = ", ".join(f"{w.name!r}" for w in plan.blocked)
            click.echo(f"Refused: {name} is the only owner of {names}, which has other members.")
            click.echo("Make someone else an owner (or remove the members) and run this again.")
            raise SystemExit(1)
        for gone in plan.erased:
            click.echo(
                f"Goes with the account: workspace {gone.workspace.name!r} "
                f"({gone.items} items, {gone.locations} locations, {gone.files} files)."
            )
        for workspace in plan.left:
            click.echo(f"Left in place: workspace {workspace.name!r} (they stop being a member).")
        if not yes:
            click.confirm(f"Delete the account {name}? This cannot be undone.", abort=True)
        try:
            delete_account(user, how="by the operator")
        except AccountBlocked as exc:     # someone changed a role while this was open
            click.echo(f"Refused: {exc}")
            raise SystemExit(1) from exc
        click.echo(f"Deleted {name}. The history stays; the identity is gone.")

    @app.cli.command("issue-reset-code")
    @click.argument("username")
    def issue_reset_code(username: str) -> None:
        """Issue a one-time code that lets this person set a new password (CONTROL-6.4.3).

        DOOM sends no email, so a forgotten password is recovered in person: run this on
        the host, read the code to the person, and they enter it at /reset with a new
        password. The code works once, for an hour, and five wrong tries burn it; issuing
        another replaces it. It does not touch their second factor, which is still asked
        for at the next sign-in. The code is shown here once and only its hash is stored.
        """
        from datetime import timedelta

        from .security.audit import record_audit

        user = _user_or_fail(username)
        code = "-".join(secrets.token_hex(2) for _ in range(4))      # e.g. 3f9a-0c1d-b7e2-44aa
        user.reset_code_hash = hash_password(code)
        user.reset_code_expires_at = utcnow() + timedelta(minutes=v.RESET_CODE_MINUTES)
        user.reset_code_attempts = 0
        record_audit(action=AuditAction.PASSWORD_RESET_CODE_ISSUED, object_type="user", object_id=str(user.id))
        db.session.commit()
        click.echo(f"Reset code for {user.username}: {code}")
        click.echo(f"Valid once, for {v.RESET_CODE_MINUTES} minutes, at /reset. Their second factor is unchanged.")

    @app.cli.command("audit-verify")
    @click.option("--limit", type=int, default=None,
                  help="Check only the first N rows.")
    def audit_verify(limit: int | None) -> None:
        """Verify the audit hash chain.

        Reports the first divergence, if any, and prints the head hash. Note
        that hash somewhere outside this system: doing so is what makes the
        chain evidence against someone who could otherwise recompute it.
        """
        from .security.audit import verify_chain

        result = verify_chain(limit=limit)

        if result["ok"]:
            click.echo(f"Audit chain intact: {result['checked']} of "
                       f"{result['total']} rows verified.")
            if result["head"]:
                click.echo(f"Head hash: {result['head']}")
                click.echo("Record that hash somewhere outside this system.")
            return

        click.echo("AUDIT CHAIN BROKEN")
        click.echo(f"  {result['problem']}")
        click.echo(f"  verified {result['checked']} of {result['total']} rows")
        raise SystemExit(2)

    @app.cli.command("db-grants")
    def db_grants() -> None:
        """Apply the privilege rules that are not schema.

        These used to live inside a schema migration, which was a bad home for
        them in two ways.  They depended on a *particular revision*
        having run, so a database initialised but never migrated had a fully
        writable audit log; and that revision's ``downgrade()`` handed the verbs
        back, so rolling back one schema change quietly removed a security
        control.  Now that the migration history is a single regenerable
        baseline (D-38), anything durable has to live outside it entirely.

        Idempotent by construction, and run by ``flask db-deploy`` after the
        migrations (the ``migrate`` service, ``make up`` and ``make upgrade``).
        ``make verify-db-roles`` proves the outcome.
        """
        _apply_db_grants()

    @app.cli.command("db-deploy")
    @click.option(
        "--allow-destructive",
        is_flag=True,
        envvar="DOOM_ALLOW_DESTRUCTIVE_MIGRATION",
        help="Run a migration that drops or rewrites data, after a backup (case 3).",
    )
    def db_deploy(allow_destructive: bool) -> None:
        """Migrate the database to this build, then apply the privilege rules.

        Run by the one-shot ``migrate`` service before ``web`` starts, so
        ``make up`` ends with a schema that matches the code (#41). Exits
        non-zero on a breaking conflict, and the message says which of three
        cases it was and what to do; ``web`` then stays down (see
        ``doom.migrate_guard``). Idempotent: when the database is current it
        changes nothing but re-applies the (idempotent) privilege rules.
        """
        import pathlib

        from . import migrate_guard

        directory = str(pathlib.Path(__file__).resolve().parent.parent / "migrations")
        migrate_guard.ensure_extensions()
        try:
            result = migrate_guard.deploy(directory, allow_destructive=allow_destructive)
        except migrate_guard.MigrationBlocked as blocked:
            click.echo(blocked.render(), err=True)
            raise SystemExit(1) from None
        click.echo(result.summary())
        _apply_db_grants()
        # Seal any second-factor seed still in plain text (#65). A no-op once
        # every seed is sealed; runs here because this is the one place that
        # holds both the new schema and the key.
        _reencrypt_totp(only_unsealed=True)

    @app.cli.command("totp-reencrypt")
    def totp_reencrypt() -> None:
        """Seal every second-factor seed with the current TOTP key (#65).

        Seals seeds still in plain text, and, after a key rotation, moves seeds
        sealed with TOTP_KEY_PREVIOUS to TOTP_KEY. Idempotent. A seed that cannot
        be opened with the keys held is reported and left alone, never dropped.
        Rotating the key: keep the old file as secrets/totp_key_previous and
        point TOTP_KEY_PREVIOUS_FILE at it, put the new key in secrets/totp_key,
        run this, then remove the previous key once it prints nothing to fix.
        """
        if not _reencrypt_totp(only_unsealed=False):
            raise SystemExit(1)

    @app.cli.command("reset-totp")
    @click.argument("username")
    def reset_totp(username: str) -> None:
        """Switch an account's second factor off, so the person can enrol again.

        For the account whose seed cannot be opened (the TOTP key was lost), or
        who has lost the authenticator and every recovery code. Needs the host,
        like set-password; the person's password still protects the account
        until they enrol again. Ends their sessions, and says so in the audit
        trail.
        """
        from .security.audit import record_audit

        user = _user_or_fail(username)
        user.totp_secret = None
        user.totp_confirmed_at = None
        user.totp_last_step = None
        for code in list(user.recovery_codes):
            db.session.delete(code)
        user.session_version += 1
        end_sessions(user, action=AuditAction.SESSIONS_REVOKED_BY_OPERATOR)
        record_audit(
            action=AuditAction.TOTP_RESET_BY_OPERATOR, object_type="user",
            object_id=str(user.id),
        )
        db.session.commit()
        click.echo(
            f"Second factor cleared for {user.username}. Sessions ended. "
            f"They can enrol again from the account page."
        )

    @app.cli.command("reset-passkeys")
    @click.argument("username")
    def reset_passkeys(username: str) -> None:
        """Remove all registered passkeys for an account and end its sessions (#372).

        Mirrors ``flask reset-totp`` for operator recovery when a hardware key or
        device is lost or suspected compromised.
        """
        from .security.audit import record_audit

        user = _user_or_fail(username)
        removed = db.session.execute(
            delete(UserPasskey).where(UserPasskey.user_id == user.id)
        ).rowcount or 0
        user.session_version += 1
        end_sessions(user, action=AuditAction.SESSIONS_REVOKED_BY_OPERATOR)
        record_audit(
            action=AuditAction.PASSKEYS_RESET_BY_OPERATOR,
            object_type="user",
            object_id=str(user.id),
            detail=f"{removed} removed",
        )
        db.session.commit()
        click.echo(
            f"Removed {removed} passkey(s) for {user.username}. Sessions ended."
        )

    @app.cli.command("purge-trash")
    def purge_trash() -> None:
        """Permanently delete trashed items that are past retention, in every workspace.

        There is no scheduler (D-58), so nothing purges by itself: the "Empty trash"
        button does it for one workspace, and this does it for all of them. Run it from
        cron or by hand. Items trashed less than ``TRASH_RETENTION_DAYS`` ago are never
        touched. Each purge is an audit event.
        """
        from . import trash

        purged = trash.purge_eligible(None)
        click.echo(f"Purged {purged} item(s) past {app.config['TRASH_RETENTION_DAYS']} days.")

    @app.cli.command("seed")
    def seed() -> None:
        """Create a demo account and a small warehouse tree.

        The password is generated here and printed once.  It used to be the
        constant ``correct-horse-battery-staple``, which made ``demo`` a
        default account with a published credential - ASVS 5.0.0-6.3.2 asks
        that those not exist, and "it is only for demos" is exactly the
        reasoning behind every shipped ``admin/admin``.  A value nobody can
        know in advance costs the demo nothing.

        Refusing to run against a database that already holds other accounts
        is the second half.  Demo data belongs in an empty instance; a
        populated one is somebody's real inventory, and adding a throwaway
        login to it is not a demo, it is a back door.
        """
        # An unmigrated database has no tables at all, and the first query
        # below would surface that as `relation "users" does not exist` out of
        # the driver - true, and no help to someone who has just run
        # `make init && make up && make seed` (#42).
        present = inspect(db.engine)
        missing = [t for t in db.metadata.tables if not present.has_table(t)]
        if missing:
            raise click.ClickException(
                "The database schema is missing (no table named "
                f"{missing[0]!r}). Run `make upgrade` first to apply the "
                "migrations, then `make seed` again."
            )

        existing = db.session.execute(
            select(User).where(User.username == "demo")
        ).scalar_one_or_none()

        if existing is not None:
            click.echo("Demo data already present.")
            return

        others = db.session.scalar(
            select(func.count()).select_from(User).where(User.username != "demo")
        )
        if others:
            raise click.ClickException(
                f"This database already has {others} account(s). `flask seed` "
                f"only populates an empty instance - it will not add a demo "
                f"login to a system already in use."
            )

        # token_urlsafe(24) is 32 characters, well past PASSWORD_MIN, and is
        # drawn from the same CSPRNG as every other secret in this codebase.
        password = secrets.token_urlsafe(24)

        user = User(
            username="demo",
            password_hash=hash_password(password),
            last_login_at=utcnow(),
        )
        db.session.add(user)
        db.session.flush()

        # Demonstrates all four tiers, including a shelf sitting directly in a
        # zone (no intervening building) and an item parked straight in a zone -
        # both legal, and both impossible under the old kind restrictions.
        tree = {
            "Elm Street Yard": {
                "kind": "site",
                "address": "12 Elm Street, Springfield",
                "children": {
                    "North Garage": {
                        "kind": "zone",
                        "children": {
                            "Rack A": {
                                "kind": "shelf",
                                "children": {
                                    "Tote A1": {"kind": "bin", "items": [
                                        ("Cordless drill", "18V, two batteries", 1),
                                        ("Drill bit set", "Titanium, 29 piece", 1),
                                    ]},
                                    "Tote A2": {"kind": "bin", "items": [
                                        ("Extension cords", "15m, outdoor rated", 4),
                                    ]},
                                },
                            },
                        },
                    },
                    "Back Yard": {
                        "kind": "zone",
                        # An item directly in a zone, and a shelf standing
                        # outdoors - flammables racked in the open.
                        "items": [("Ride-on mower", "Needs a service", 1)],
                        "children": {
                            "Flammables rack": {"kind": "shelf", "items": [
                                ("Petrol cans", "20L, full", 2),
                            ]},
                        },
                    },
                },
            },
            "Workshop Store": {
                "kind": "zone",
                "children": {
                    "Shelf 1": {"kind": "shelf", "items": [
                        ("Wood screws", "4x40mm, boxed", 800),
                        ("Safety goggles", "Impact rated", 6),
                    ]},
                },
            },
        }

        def build(name: str, spec: dict, parent: Location | None, depth: int) -> None:
            node = Location(
                owner_id=user.id,
                parent_id=parent.id if parent else None,
                kind=spec.get("kind", "bin"),
                name=name,
                address=spec.get("address"),
                depth=depth,
            )
            db.session.add(node)
            db.session.flush()

            for item_name, description, qty in spec.get("items", []):
                movements.capture(
                    user.id, name=item_name, location_id=node.id, quantity=qty,
                    description=description, kind=movements.Kind.CREATED,
                )

            for child_name, child_spec in spec.get("children", {}).items():
                build(child_name, child_spec, node, depth + 1)

        for root_name, root_spec in tree.items():
            build(root_name, root_spec, None, 0)

        db.session.commit()
        click.echo("Seeded demo account.")
        click.echo("  username: demo")
        click.echo(f"  password: {password}")
        click.echo("")
        click.echo("This password is shown once and is not stored anywhere in")
        click.echo("plaintext. Run `flask set-password demo` if you lose it.")




def _reencrypt_totp(*, only_unsealed: bool) -> bool:
    """Seal seeds with the current key. Returns False when any could not be opened.

    ``only_unsealed`` touches just the rows still in plain text (what a deploy
    needs); otherwise rows under another key are moved to the current one too.
    """
    from .security import secretbox, totp_seed

    sealed = moved = 0
    unreadable: list[str] = []
    users = db.session.execute(select(User)).scalars().all()
    for user in users:
        legacy = user._totp_secret_legacy
        if user.totp_secret_enc:
            if only_unsealed or totp_seed.sealed_with_current_key(user.totp_secret_enc):
                continue
            try:
                seed = secretbox.open_(user.totp_secret_enc, user.id, keys=totp_seed.keys())
            except secretbox.SecretBoxError:
                unreadable.append(str(user.id))
                continue
            user.totp_secret = seed
            moved += 1
        elif legacy:
            user.totp_secret = legacy   # the setter seals it and empties the plain column
            sealed += 1
    db.session.commit()
    click.echo(f"totp seeds: {sealed} sealed, {moved} moved to the current key, "
               f"{len(unreadable)} unreadable.")
    for uid in unreadable:
        click.echo(f"  cannot open the seed of user {uid}: its key is not configured. "
                   f"Restore that key as TOTP_KEY_PREVIOUS, or run reset-totp for them.",
                   err=True)
    return not unreadable


def _apply_db_grants() -> None:
    """The privilege rules that are not schema; see ``flask db-grants``."""
    import re

    from sqlalchemy import text

    app_user = app_db_role()

    # There is no bind parameter for an identifier, so the role name has to
    # be spliced into the statement text.  db/init/01-roles.sh makes the
    # same point about its own bootstrap and hands the job to psql's
    # :"var" quoting; this is the Python equivalent - the dialect's
    # identifier preparer, which always double-quotes and doubles any
    # embedded quote.  The pattern check in front of it is belt and braces:
    # the value comes from the operator's .env, not from a request, but a
    # project that argues about injection should not carry an f-string
    # into SQL anywhere, including here.
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", app_user):
        raise click.ClickException(
            f"APP_DB_USER {app_user!r} is not a plain lowercase identifier."
        )
    role = db.engine.dialect.identifier_preparer.quote_identifier(app_user)

    # citext is created by db/init/01-roles.sh at first initialisation, but
    # the users table declares a CITEXT column, so saying it here too costs
    # nothing and removes a hidden ordering dependency between the two.
    db.session.execute(text("CREATE EXTENSION IF NOT EXISTS citext"))
    # The search indexes use pg_trgm (#128); the migration that creates them
    # creates it too, so a database that never re-ran init still has it.
    db.session.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))

    # The load-bearing one (T-45, D-33).  REVOKE is idempotent: revoking a
    # privilege the role does not hold is a no-op, not an error.
    #
    # The nosemgrep below is for avoid-sqlalchemy-text: REVOKE has no ORM
    # form, and the only interpolated value is the identifier validated
    # and dialect-quoted above.
    db.session.execute(
        # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text
        text(f"REVOKE UPDATE, DELETE ON audit_log FROM {role}")
    )
    db.session.commit()

    click.echo(f"Applied privilege rules: audit_log is append-only for '{app_user}'.")

