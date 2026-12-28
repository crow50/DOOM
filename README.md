# D.O.O.M.

**Don't Organize Only Move** - a self-hosted inventory system for people with
more sites, shelves and bins than memory.

Label a container once. Scan it forever.

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/crow50/DOOM/badge)](https://scorecard.dev/viewer/?uri=github.com/crow50/DOOM)
The badge is a supply-chain hygiene signal about how this repository is run, not a certification
and not an ASVS level.

---

## What it does

Build a tree of physical places and record items anywhere in it:

| Kind | What it is | Examples |
|---|---|---|
| **Site** | A geographic place, usually with an address | North Yard, Workshop |
| **Zone** | A building or open yard within a site | Bay 1, Back Room |
| **Shelf** | Fixed storage: shelving, racking, a cabinet | Rack A, Cabinet 2 |
| **Bin** | Something you can carry | Tote A1, Crate 12 |

Any location can hold items directly, and the tiers need not nest in order - a
shelf can stand straight in a zone, which is how flammables end up racked in an
open yard.

Attach photographs, documents and links to manuals. Print QR labels or write
NFC tags, then scan a bin to see what is inside without opening it.

**Capture takes one action.** Photograph a thing and you are done - naming,
filing and counting are all optional and all later. That is the point of the
name: *Didn't Organize, Only Moved* is the ADHD term for the pile that migrates
from table to chair to floor because deciding where each item belongs is
expensive. Requiring a decision at capture time is how you get a pile.

Scan barcodes to find what you already have. An optional, off-by-default lookup
can suggest a product name; nothing leaves your machine unless you turn it on.

Sign things out to a person or a crew and check them back in - custody is
tracked without moving the item, so it still knows where it lives.

Every add, removal, move and checkout is written to a ledger, which is where
the name comes from. Each item and location shows one merged history:
movements, custody, edits, uploads, sharing changes, and every time a shared
link was opened - or a plausible one was refused.

**Also in the box**

- **One button to add.** *Add item* takes a photo or a name and nothing else; quantity, description,
  location and barcode sit behind *More details*.
- **Labels on demand.** Lists show no tick boxes while you browse. *Print labels* turns them on and
  raises a bar at the foot of the screen (*Print N labels*, *Cancel*); the sheet is laid out for
  Avery 5160. If some of the labels are not shared, the sheet can turn sharing on for them, behind your password.
  *Check out several* works the same way for custody.
- **Scan your own label while signed in and it opens the page in the app**, shared or not, never
  a PIN. Anyone else gets the public, read-only view of a shared label, or nothing. Sharing is
  per item or location, with an optional PIN and expiry.
- **Workspaces and roles.** A workspace owns the inventory, not the person who added it. Owner, Manager,
  Member and Read-only roles, single-use invitations, offboarding that ends sessions at once, and an
  optional inactivity lockout. There is no administrator account inside the application, on purpose.
- **Your account.** Two-factor sign-in with recovery codes, a list of your signed-in devices you can end,
  your own activity trail (with a CSV export), and **Delete account**: it erases who you are, keeps what you
  added to shared workspaces and the audit trail, and is refused while you are the only owner of a workspace that has other
  people in it ([D-73](docs/DECISIONS.md)).
- **Trash.** Deleting an item moves it to a trash that can be undone for 30 days.
- **Import.** A CSV preview checks every row and writes nothing; the commit is all or nothing. Nothing is
  ever fetched from a link in the file.
- **Light and dark themes**, following the device, with the contrast of every text pair pinned by a test.

---

## Quick start

```bash
cp .env.example .env
make init      # generates strong secrets with openssl
make up        # builds, migrates the database, then starts everything
make seed      # optional: a demo account and a small site
```

Then open **https://localhost:8443** - the certificate is self-signed by
Caddy's internal CA, so expect a browser warning on first visit.

Demo account: `demo`. `make seed` generates its password and prints it once -
there is no default credential to forget to change (ASVS 5.0.0-6.3.2). It
refuses to run against a database that already holds other accounts.

Serving this on a real domain, or behind the reverse proxy that already holds
your certificates? `caddy/conf.d/README.md` covers the three ways to get a
publicly trusted certificate without rebuilding the image, and
`make verify-cert` checks that the one you are serving is the one you think
you are. Before pointing `DOOM_DOMAIN` at a public name, run
`make verify-public-reachability` (and read the pre-flight checklist and the
note on testing from the same LAN under topology C in that README): it tells
you from this host alone whether DNS, a CGNAT address or the local ports will
stop the certificate being issued, and it never contacts anything else.

Want it reachable only by a private name - Tailscale, say - with nothing public?
`DOOM_EXTRA_HOSTS` and `DOOM_TRUSTED_PROXIES` in `.env` do that without editing the
Caddyfile: [docs/PRIVATE-ACCESS.md](docs/PRIVATE-ACCESS.md).

> **Set `PUBLIC_BASE_URL` in `.env` before printing labels.** It is encoded
> into every QR code and NFC tag, and a label printed against the wrong
> address is permanently useless.
>
> A session cookie belongs to one address. If you use DOOM at a private name (a Tailscale name, say)
> but the labels point at a public one, a phone signed in at the first is a stranger at the second:
> scanning shows the public page and asks for a PIN or says the code did not work. Sign in once at the
> address the labels point to, or print labels for the address you use. The label page and the sheet
> warn when the two differ, and the page a stranger sees says it.

`make help` lists everything else.

---

## Architecture

```
[browser / phone] ──HTTPS──▶ caddy ──TLS──▶ web (gunicorn + flask)
                                            │
                                            ├──TLS───▶ db      (postgres)
                                            ├──TLS───▶ cache   (redis)
                                            ├─plain──▶ clamav  (clamd)
                                            └───────▶ uploads volume
```

Only Caddy publishes a port. `db`, `cache` and `clamav` sit on an internal
Docker network with no route off the host - `clamav` alone has one narrow,
permanent exception to reach `database.clamav.net` for signature updates.
caddy→web, web→db and web→cache all require TLS, verified against an internal
CA; clamd's `INSTREAM` protocol has none to offer, so that one hop stays
plaintext behind the network boundary (see [SECURITY.md](docs/SECURITY.md) §4).

A one-shot `migrate` service runs the database migrations before `web` starts, and `web` stays down if
one is refused. An optional egress-only `lookup` helper (off unless `COMPOSE_PROFILES=lookup`) is the only
thing that may reach a barcode provider, so `web` keeps no edge network of its own. Opt-in error reports and
feature counts ride an internal-only network ([docs/TELEMETRY.md](docs/TELEMETRY.md)).

TLS is a functional requirement rather than polish: Web NFC only runs in a
secure context, and a phone reaching this host by LAN IP is not one.

**Stack:** Python 3.15, Flask, SQLAlchemy, PostgreSQL 19, Redis 8, Caddy 2,
Docker Compose. Exact pins live in `app/Dockerfile` and `docker-compose.yml`;
`app/requirements.txt` is a hash-pinned `pip-compile` lockfile.

---

## Security

This was built as a secure-coding coursework project, so the reasoning is
documented as carefully as the code.

| Document | What it answers |
|---|---|
| [docs/README.md](docs/README.md) | Which document to read for what you are doing: operator, contributor or assessor |
| [THREAT-MODEL.md](docs/THREAT-MODEL.md) | What is being defended, from whom, and what is explicitly *not* defended |
| [SECURITY.md](docs/SECURITY.md) | Which control answers which threat, and where it lives |
| [DECISIONS.md](docs/DECISIONS.md) | Why each limit, algorithm and tradeoff is what it is |
| [PIPELINE-NOTES.md](docs/PIPELINE-NOTES.md) | DevSecOps tooling roadmap |
| [PRIVATE-ACCESS.md](docs/PRIVATE-ACCESS.md) | Reaching DOOM by a Tailscale or LAN name without making anything public |
| [RESTORE.md](docs/RESTORE.md) | Restoring from a backup, verifying it, and what CI proves |
| [TELEMETRY.md](docs/TELEMETRY.md) | The opt-in error reports and feature counts: what is sent, what never is, how to turn it on |
| [security/KEYS.md](docs/security/KEYS.md) | Every key and secret, what losing it costs, and where it lives |
| [DEMO.md](docs/DEMO.md) | Run-of-show for presenting it |
| [security/](docs/security/) | The ASVS 5.0 ledger, the documented policies it requires, the open findings, and how to verify any of it yourself |
| [INSPIRATION.md](docs/INSPIRATION.md) | What Sortly, Grocy, Homebox, Snipe-IT and real warehouse systems do differently, and what to borrow |

The threat model was written **before** the code, and every control traces
back to a threat named in it.

### The idea the design rests on

Most web applications treat the database as valuable because it holds account
data. Here it is **a map to physical property** - what someone owns, how much
of it, and which building it is in. A breach doesn't merely embarrass the
operator; it hands a burglar a shopping list with addresses. Every tradeoff
resolves in favour of protecting that.

Five consequences worth knowing before reading the code:

**Every field bound lives in one file.** `app/doom/validation.py` is the single
source of truth for the limits on user data — text lengths, quantities, password
length, tree depth. Forms, ORM columns, database CHECK constraints and HTML
attributes all read from it, so a bound cannot be tightened in one place and left
loose in another.

Two kinds of limit necessarily sit outside it, and it is worth knowing which:
the request body cap exists twice by design (Flask refuses anything over 10 MB
on its `Content-Length` before reading a byte; Caddy's 12 MB cap is the backstop
for bodies that declare no length), and pagination and batch caps are
hardcoded per view. Those are performance ceilings rather than security bounds —
but "every limit in one file" was too strong a claim, and `docs/DECISIONS.md`
D-01 now says which limits D-01 actually covers.

**Ownership is a `WHERE` clause, not an `if` statement.** Fetch-then-check
loads the row before deciding; filtering inside the query means it is never
loaded. A miss returns 404, never 403 - a 403 confirms the object exists.

**History can be added to but not rewritten.** The audit trail is hash-chained,
and `UPDATE` and `DELETE` are revoked on `audit_log` for the application's
database role — so even a complete SQL injection cannot rewrite history, only
append to it. `make audit-verify` proves it.

The scope of that is exactly one table. The application role holds full DML on
everything else, so an injection could still alter or delete items and locations;
what it cannot do is cover its tracks.

**A scanned barcode is hostile input.** Anyone can print a barcode, and it
arrives wearing the authority of a physical object. Everything hangs off one
choke point: four to forty letters, digits, dots, hyphens or underscores, or it is rejected outright.

**Shared pages omit rather than hide.** A public view is built from a reduced
dictionary that has no owner and no ancestor chain in it. A forgotten template
guard fails silently; a field that was never passed cannot leak.

### Verifying the claims

```bash
make test           # the suite that pins every control claimed above
make audit-verify   # walk the audit hash chain, print the head hash
make lint           # autoescape bypasses, and the docs against the ledger
make db-shell-app   # connect as the app's restricted role and try DROP TABLE
make scorecard      # OpenSSF Scorecard of the repository on GitHub
make scorecard-local  # its offline-capable checks on your last commit
```

Run `make test` for the count; it is deliberately not written down anywhere,
because a number in prose has to be kept in sync by hand and the ledger
already names the test behind each control.

---

## Self-hosting notes

**Platforms.** Linux hosts with Docker, on **amd64** and **arm64** (a Raspberry Pi
runs it). That claim is the CI result, not an intention: the whole test job (the
suite, `verify-db-roles`, `verify-secrets`, `verify-internal-tls`, the audit chain
check) and the backup restore drill pass on each platform on every change (D-65).
Other platforms and operating systems are not claimed. The published images
(`doom-organizer`, `doom-db`, `doom-clamav`) are multi-arch indexes for both.

**Ports.** Defaults are 8080/8443 so the stack starts under rootless Docker,
which refuses to bind below 1024. On a rootful daemon, set `HTTP_PORT=80`
and `HTTPS_PORT=443` and drop the port from `PUBLIC_BASE_URL` - before
printing labels. The plaintext port only redirects, and it redirects to
whatever `HTTPS_PORT` is.

**Upgrading from a version where Caddy ran as root.** Caddy now runs as
uid 10002 and cannot read the CA that a root Caddy wrote into `caddy_data`.
Once: `docker compose rm -sf caddy && docker volume rm doom_caddy_data
doom_caddy_config`, then `make up`. A new internal CA is generated, so
re-run `make trust-cert` on any phone that trusted the old one.

**Upgrading from a version without internal TLS.** `make up` now bind-mounts an internal CA and per-service certificates that an
existing deployment's `secrets/` does not have yet. Run `make init` again
first - it leaves your existing `.env` and passwords alone and only adds the
CA and certs that are missing - then `make up` as usual: it applies the database migrations itself.

**A real domain.** Point `DOOM_DOMAIN` at it and set `PUBLIC_BASE_URL` to
match; Caddy switches from its internal CA to Let's Encrypt on its own - there
is no setting here to turn that on. `caddy/conf.d/README.md` covers the ACME
contact address, the staging CA (use it for the first issuance), and the two
other ways to get a publicly trusted certificate without exposing this host to
the internet at all.

**Upgrading.** `git pull`, then `make backup`, then `make up`. It rebuilds, runs the migrations itself and
only then starts `web`; if a migration is refused (a breaking conflict, or a database ahead of this build) Compose stops
there without starting the new `web`, and `make up` prints the migrate service's message. `make backup` first, always: a deleted account or a restored
database is only recoverable from one.

**Operator commands.** There is no administrator account in the application (a role above the users would be
a privilege-escalation target over HTTP), so the few things that need more than a user run on the host:
`docker compose exec web flask <command>`. `set-password` and `issue-reset-code` recover a forgotten password (DOOM sends
no email; the code is handed over in person and used at `/reset`); `unlock-user` clears a sign-in lockout (also
`make unlock-user USER_NAME=name`); `revoke-sessions` ends one account's sessions, or everyone's with `--all-users`;
`reset-totp` clears a lost second factor; `delete-account` erases an account's identity and keeps its history (refused,
with nothing changed, while the account is the only owner of a workspace that has other members);
`purge-trash` removes trashed items past retention; `audit-verify` walks the audit hash chain. `flask --help` lists the rest.

**Backups.** `make backup` covers the database *and* the uploads volume. A
database dump alone is not a backup - every photo and document lives in the
volume. It writes a matching pair into `backups/`, checks both archives, and if
either step fails (database down, volume unreadable) exits non-zero and keeps
neither file. The archives hold password hashes, TOTP secrets and every upload,
so they are created `0600` in a `0700` directory (an existing `backups/` is
tightened to `0700`; archives from earlier versions are not changed - `chmod`
them yourself). Run `make backup-key` once and every later backup is **encrypted**
to a key made there: this host keeps only the public half, so it can make backups
but not read them. The private half is shown once; print it with your recovery codes
and keep the paper somewhere that is not this host. Lose it and every encrypted
backup is unrecoverable. Until you run it, `make backup` says `NOT ENCRYPTED`, and
backups from before that stay as they were.

**Restoring.** `make restore DB=backups/doom-db-<stamp>.sql.gz
UPLOADS=backups/doom-uploads-<stamp>.tar.gz` takes both (add
`KEY=path/to/backup-private-key.asc` for encrypted ones, which end in `.gpg`). It checks both
archives first, then restores the database in a single transaction, so a
failure changes nothing, and prints `restore complete` only when everything
succeeded. It **refuses to run if the database already holds tables**: restore
into an empty one, or add `FORCE=1` to drop what is there inside that same
transaction and replace it with the backup. The uploads are unpacked by the web
container's own user, so they come back owned by the app (uid 10001); do not
unpack them with a host `tar` as root. The stack must be running (`make up`) for the uploads half.
`tools/test_backup_restore.sh` exercises all of this against throwaway
containers. Step by step, and what CI proves about it: [docs/RESTORE.md](docs/RESTORE.md).

**Rebuilding on a host that runs a live stack.** `make clean` deletes the
`doom` Compose project's data volumes, `.env` and `secrets/`, and the project
name is fixed, so a clean rebuild on a host with a live stack replaces the
live deployment. Do a clean rebuild in a fresh clone or on a throwaway machine,
never on a host with a live stack. If you must touch a live host, run
`make backup` first. `make clean` prints the project, the running containers
and the volumes it will remove before it asks you to type `yes`.

**Reclaiming disk without `make clean`.** `make clean` only removes the images
`docker-compose.yml` builds. The images left by the security-review tooling and
one-off test builds (`doom-review-*`, `doomreview-<hash>-*`, `doom-clamav:test`,
`doom-db-tls-test`) and Docker's build cache survive it, and on a small disk
they add up. `make prune-dev-artifacts` removes those and lists what it
removed. It is safe beside a live stack: it never stops a container or removes
a volume or any image the stack uses, and it asks for no confirmation. Build
cache belongs to the Docker daemon, so it also clears cache that other
projects on the host left behind; they only build more slowly next time.

**Changing anything in `db/init/` needs `make clean`.** Those scripts run only
when the postgres data directory is empty; on an existing volume the entrypoint
skips them silently, so an edit there has no effect until the volume is destroyed.
If `make seed` fails with *"password authentication failed for user doom_app"*,
this is almost certainly why - run `make verify-db-roles`, which reports it as a
skipped bootstrap rather than a wrong password.

**NFC.** Web NFC needs two things, and the page tells you which one is missing:

- **A supported browser: Chrome on Android (89 or later).** Other Chromium-based
  Android browsers may expose it, but Chrome is the one tested, and some privacy
  browsers block it (DuckDuckGo did on the first device test). Firefox, every
  browser on iOS (they all use WebKit), and desktop browsers do not support it
  at all.
- **A secure context: HTTPS.** Chrome hides the API on a plain-HTTP page, and a
  phone reaching this host by LAN IP over HTTP is not secure. Use the HTTPS
  address, with a certificate the phone trusts (`make trust-cert`, or one of the
  topologies in `caddy/conf.d/README.md`).

In an unsupported browser, or over HTTP, the NFC controls are disabled and say
why. QR codes work everywhere and carry the same URL.

---

## Licence

Personal coursework project. Use it however you like.

See [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a change.

Current review: [release security assessment](docs/security/RELEASE-ASSESSMENT.md),
[ASVS status](docs/security/SUMMARY.md), and [hosted readiness](docs/security/HOSTED-READINESS.md).
No ASVS level or release readiness is implied by scanner success.
