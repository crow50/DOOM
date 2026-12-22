*For: contributors changing code, docs or CI. Read first: the README. Covers: how to set up, what to check, and how to propose a change.*

# Contributing to DOOM

## Status

DOOM is in development and runs in one homelab today. Until the licence is decided
(issue #95), open an issue first and wait for a reply before you write a pull request.
Draft pull requests are welcome.

## Set up

Clone the repo, then run:

    cp .env.example .env
    make init
    make up
    make upgrade

`make seed` is optional. `make` is the contributor interface; operators run a published
version with plain `docker compose`.

## Before you open a pull request

- Run `make test`. CI also runs `make verify-db-roles` and `make verify-secrets` on every
  push and pull request.
- Read [docs/PIPELINE-NOTES.md](docs/PIPELINE-NOTES.md) for what CI runs today and what it
  does not.
- If you add or change a security control, update
  [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and [docs/SECURITY.md](docs/SECURITY.md) in
  the same pull request. A control that is not built yet is marked Planned, never described
  as present.
- If your change settles a tradeoff, add an entry to [docs/DECISIONS.md](docs/DECISIONS.md).
- Keep code comments to one to three lines saying what a constraint is for, with a link to
  its D-number. History belongs in the commit message.

## Clean rebuild for changes that touch the build

If your change touches Compose, the Makefile, images or secrets, run a clean rebuild before
you ask for review:

    make clean
    make init
    make up
    make upgrade

Do this on a fresh clone or a throwaway machine, never on a host that runs a live stack.
Long-lived local state hides problems that an operator starting from nothing would hit (the
cases behind #37 and #38), and `make clean` destroys the stack's database, uploads, `.env`
and secrets. If you run a live stack yourself, read the warning in the operator docs first
(issue #180).

Summarise the result in the pull request. You do not need to attach test output: CI is the
record of a clean run, because it already runs init, up, upgrade, seed, test and the verify
targets on a fresh runner. A change that does not touch the build, a docs fix for example,
needs no rebuild. This is advice for outside contributors, not a gate, and bot pull requests
are exempt.

## Reporting a vulnerability

Do not open a public issue. Use the "Report a security vulnerability" link in the issue
menu, or see [SECURITY.md](SECURITY.md).

## Licence and contributions

PLACEHOLDER. The licence and any contributor agreement are not decided yet (issue #95).
This section is filled in once they are, and until then outside pull requests are not
accepted without a prior issue.
