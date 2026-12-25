#!/usr/bin/env python3
"""Fail when a secret value reaches a container environment or a Makefile argv.

`make verify-secrets` is the runtime half: no secret value in any running
container's process environment or `docker inspect`. This is the static half,
and it covers what a running container cannot show:

1. The Compose render. Every service's `environment`, `command` and
   `entrypoint` is searched for the VALUE of each file in secrets/ (not for a
   variable name: a check that names what it expects can only find the leak it
   already knows about). Compose reads `.env` itself, so this sees what an
   operator's `docker compose up` would see.
2. The Makefile. A recipe line that hands a secret to `docker` with `-e`, or any
   `PGPASSWORD=` other than reading `/run/secrets/<file>` inside the container. A text match, so a tripwire
   rather than proof; it catches the sites that never appear in a Compose
   render.

The render is taken with `.env` present, on purpose. Compose reads `.env`
itself, so that is the strictest case: a render with `.env` stripped or the
environment emptied can only hold fewer values, never more, so a clean render
here is clean there too (#53: "with or without `.env`").

It needs `make init` to have run (secrets/ and .env), and Docker Compose.

Known gaps are listed in tools/secret-env-allowlist.txt, one per line, each
with the issue that removes it. The check fails on a leak that is NOT listed (a
regression) and on a listed entry that NO LONGER leaks (so the change that fixes
a leak must delete its line, and the list cannot go stale). When it is empty,
delete it and the exception logic.

Output names the service and the secret FILE, or the Makefile target and the
variable, and never a value: findings are compared in-process and the render is
not printed.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST = ROOT / "tools" / "secret-env-allowlist.txt"

# The files under secrets/ that hold a value an attacker could use. The TLS
# material and the CA are public or per-hostname; these five are the
# application's credentials.
SECRET_FILES = ("secret_key", "totp_key", "postgres_password", "app_db_password", "redis_password")

# A profile a later fix adds (e.g. `migrate`) goes here, so its service is
# rendered and checked too.
PROFILES = ("test",)


class CheckError(Exception):
    """The check could not run. Never carries a secret or a render."""


# --------------------------------------------------------------- compose render
def parse_render(text):
    try:
        return json.loads(text)
    except ValueError:
        # No `from`, no text: the render holds every interpolated password.
        raise CheckError("`docker compose config` did not return JSON") from None


def _strings(service):
    """Every string a service puts in front of its process."""
    env = service.get("environment") or {}
    values = list(env.values()) if isinstance(env, dict) else list(env)
    for key in ("command", "entrypoint"):
        value = service.get(key)
        if isinstance(value, list):
            values.extend(value)
        elif value is not None:
            values.append(value)
    return [str(v) for v in values if v is not None]


def compose_leaks(render, secrets):
    """{'compose:<service>:<secret file>'}, one per service and secret."""
    found = set()
    for name, service in (render.get("services") or {}).items():
        strings = _strings(service)
        for filename, value in secrets.items():
            # An empty secret would match every string.
            if value and any(value in s for s in strings):
                found.add("compose:%s:%s" % (name, filename))
    return found


# ------------------------------------------------------------------ Makefile
_TARGET = re.compile(r"^([A-Za-z0-9_-][\w.-]*)\s*:(?![=:])")
_DASH_E = re.compile(
    r"""(?<![\w-])(?:-e|--env)[ =]\s*([A-Za-z_]\w*)=("(?:[^"\\]|\\.)*"|'[^']*'|\S*)""")
# Any PGPASSWORD assignment is a leak (it is on a command line, or in a shell
# variable that was) except the one form that never leaves the db container:
# reading the secret FILE there.
_PGPASSWORD = re.compile(r"\bPGPASSWORD=(\"\$\$\(cat /run/secrets/[\w.-]+\)\"|\S*)")
_PGPASSWORD_FROM_FILE = re.compile(r'"\$\$\(cat /run/secrets/[\w.-]+\)"')
# Whole words only, so SECRET_KEY_FILE (a path) does not match SECRET_KEY.
_SECRET_REF = re.compile(
    r"\b(?:SECRET_KEY|TOTP_KEY|\w*_PASSWORD|ADMIN_DSN|DATABASE_URL|REDIS_URL)\b")


def _logical_lines(text):
    pending = ""
    for line in text.splitlines():
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        yield pending + line
        pending = ""
    if pending:
        yield pending


def makefile_leaks(text):
    """{'makefile:<target>:<variable>'} for each recipe site that hands docker a secret."""
    found, target = set(), None
    for line in _logical_lines(text):
        if not line.startswith("\t"):
            match = _TARGET.match(line)
            if match:
                target = match.group(1)
            continue
        if target is None or line.lstrip("\t @-+").startswith("#"):
            continue
        for name, value in _DASH_E.findall(line):
            if name == "PGPASSWORD" or _SECRET_REF.search(value):
                found.add("makefile:%s:%s" % (target, name))
        for value in _PGPASSWORD.findall(line):
            if not _PGPASSWORD_FROM_FILE.fullmatch(value):
                found.add("makefile:%s:PGPASSWORD" % target)
    return found


# -------------------------------------------------------------------- ratchet
def parse_allowlist(text):
    """{key: '#issue'}. A line without an issue is a mistake, not a comment."""
    entries = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"(\S+)\s+(#\d+)(?:\s.*)?", line)
        if not match:
            raise ValueError(
                "allow-list line %d: want '<key>  #<issue that removes it>'" % number)
        if match.group(1) in entries:
            raise ValueError("allow-list line %d: duplicate entry" % number)
        entries[match.group(1)] = match.group(2)
    return entries


def describe(key):
    kind, where, what = key.split(":", 2)
    if kind == "compose":
        return "service '%s' carries the value of secrets/%s" % (where, what)
    return "Makefile target '%s' hands a secret to docker through %s" % (where, what)


def evaluate(found, allowlist):
    """The problems, empty when the check passes."""
    problems = []
    for key in sorted(found - set(allowlist)):
        problems.append("NEW LEAK [%s]: %s (not on the allow-list)" % (key, describe(key)))
    for key in sorted(set(allowlist) - found):
        problems.append(
            "STALE ALLOW-LIST ENTRY [%s]: %s no longer leaks; delete the line from %s (%s)"
            % (key, describe(key), ALLOWLIST.relative_to(ROOT), allowlist[key]))
    return problems


# ------------------------------------------------------------------------ CLI
def load_secrets(directory):
    secrets = {}
    for filename in SECRET_FILES:
        try:
            secrets[filename] = (directory / filename).read_text().rstrip("\n")
        except OSError:
            raise CheckError("secrets/%s is missing or unreadable - run `make init`" % filename) from None
    return secrets


def compose_render(secrets):
    command = ["docker", "compose"]
    for profile in PROFILES:
        command += ["--profile", profile]
    command += ["config", "--format", "json"]
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if done.returncode != 0:
        message = done.stderr.strip()
        for value in secrets.values():
            if value:
                message = message.replace(value, "<redacted>")
        raise CheckError("`docker compose config` failed: %s" % message)
    return parse_render(done.stdout)


def main():
    try:
        secrets = load_secrets(ROOT / "secrets")
        found = compose_leaks(compose_render(secrets), secrets)
        found |= makefile_leaks((ROOT / "Makefile").read_text())
        allowlist = parse_allowlist(ALLOWLIST.read_text()) if ALLOWLIST.exists() else {}
    except (CheckError, ValueError, OSError) as error:
        print("cannot run: %s" % error, file=sys.stderr)
        return 2
    problems = evaluate(found, allowlist)
    for problem in problems:
        print("FAIL: %s" % problem)
    if problems:
        return 1
    print("ok: no secret value in a Compose render or a Makefile argv "
          "(%d known gap%s allow-listed in %s)"
          % (len(allowlist), "" if len(allowlist) == 1 else "s", ALLOWLIST.relative_to(ROOT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
