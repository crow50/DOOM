# D.O.O.M. - Security Decisions

*For: assessors, and anyone changing a limit, an algorithm or a control. Read first: THREAT-MODEL, then SECURITY. Covers: why each limit and tradeoff is what it is, including the risks that were accepted.*

Why each limit, algorithm and tradeoff is what it is. [SECURITY.md](SECURITY.md)
says *what* is enforced and where; this says *why*, including the places where
the answer was to accept a risk rather than remove it.

---

## D-01 - Every field bound lives in one file

`app/doom/validation.py` holds every bound on user data — text lengths,
quantities, password length, tree depth, upload size and type. Forms, ORM
columns, database CHECK constraints and HTML attributes all read from it.

The alternative - a `maxlength` in a template, a `Length()` in a form, a
`String(120)` in a model - puts the same number in four places with no
mechanism keeping them equal. They drift. Someone raises the column and forgets
the validator, or tightens the validator while the database still accepts the
old width, and the disagreement surfaces as a 500 or, worse, as data the
application did not expect to be able to store.

One constant, referenced everywhere, cannot disagree with itself.

**What this decision does not cover.** An audit pointed out that "every limit
lives in one file" was being read as a claim about the whole stack, and it is
not one. Two categories sit outside `validation.py` deliberately:

- **The request body cap exists twice.** Caddy rejects above 12 MB
  (`caddy/Caddyfile`) so the application never buffers what it would refuse at
  10 MB (`MAX_UPLOAD_BYTES`). Two numbers with a deliberate gap between them, in
  two languages, with no shared constant available — the edge proxy cannot read
  a Python module. The gap is the point; a single value would mean Caddy either
  refusing what the app allows or passing through what it rejects.
- **Pagination and batch caps are per-view.** `.limit(200)` on the item list,
  `files[:10]` on upload, `.limit(500)` on the public share page. These are
  response-size ceilings, not security bounds: exceeding one costs a slow page,
  not a violated invariant, and the right number differs per view. Hoisting them
  into `validation.py` would give the file the appearance of authority over
  limits it does not meaningfully govern.

The distinction worth holding on to: `validation.py` is the single source of
truth for **what the application will accept as data**. It is not, and does not
claim to be, a registry of every numeric constant in the deployment.

The layering is deliberate, not redundant. The HTML attribute is a
**usability hint** and is never treated as a control - a client that ignores
it still meets the server-side bound. The form validator produces a good error
message. The column bounds what the ORM will send. The `CHECK` constraint
binds anything that reaches the database by another route, including a future
script or a psql session.

---

## D-02 - Argon2id, and those parameters

`time_cost=3, memory_cost=65536 (64 MiB), parallelism=4, hash_len=32, salt_len=16`

**Why Argon2id over bcrypt or PBKDF2:** it is memory-hard. bcrypt and PBKDF2
are CPU-hard only, and CPU work parallelises onto GPUs and ASICs far more
cheaply than 64 MiB of RAM per guess does. Argon2id also won the Password
Hashing Competition and is the OWASP first recommendation.

**Why 64 MiB:** the OWASP floor is 19 MiB. At 64 MiB an attacker needs 64 GiB
of RAM to run a thousand guesses in parallel, which is what makes large-scale
offline cracking expensive rather than merely slow.

**The cost of that choice, stated plainly:** memory-hardness cuts both ways.
64 MiB is reserved *per hash in flight on our own server too*, so
`workers × threads × 64 MiB` has to fit the container limit. That is why
gunicorn concurrency is pinned in compose, the web container has a 1 GB limit,
login is rate limited, and passwords are capped at 128 characters. A parameter
chosen without accounting for that is a self-inflicted denial of service.

`check_needs_rehash()` runs on every successful login, so raising these values
later upgrades each account silently as its owner next signs in.

---

## D-03 - 12-character minimum, no composition rules

NIST SP 800-63B withdrew composition rules ("one uppercase, one digit, one
symbol") because they measurably fail. The citation is **SP 800-63B-4**, final
31 July 2025, which supersedes the Rev. 3 that ASVS 4.0.3 was itself written
against; both revisions agree on this point, and Rev. 4 keeps the blocklist
requirement that D-03 also implements. Faced with them, people produce
`Password1!` - which satisfies every rule and is in every cracking dictionary -
while genuinely strong passphrases get rejected for lacking a symbol. The rules
narrow the search space instead of widening it.

Length is what actually resists guessing, so the policy is: 12 characters
minimum, screened against a breach list, and rejected if it contains the
username. `correct horse battery staple` passes; `Passw0rd!` does not.

**The maximum is also a control.** 128 characters is not a storage limit - it
bounds the Argon2 work a single unauthenticated request can demand. Without a
cap, a one-megabyte password is a memory amplifier aimed at the login route.

---

## D-04 - Lockout is capped at 15 minutes, and expires unaided

Five consecutive failures lock an account; the backoff escalates 1 → 5 → 15
minutes and stops there.

The cap is the security decision, not the escalation. **Lockout keyed on a
username is itself a denial-of-service primitive.** Anyone who knows a
username can lock that account on demand by failing five logins - no
credentials required. An uncapped backoff, or an unlock that needs an
administrator, converts a trivial nuisance into an indefinite outage the
victim cannot clear.

Fifteen minutes keeps online guessing hopeless (five attempts per quarter hour
is not a viable attack against a 12-character minimum) while bounding what a
griefer achieves. The lock lifts itself. `make unlock-user` exists for the
operator who does not want to wait, not as the required path back in.

**Observed during testing, and worth knowing:** the per-IP limit (10 attempts
per 15 minutes) fires *before* an account reaches five failures from a single
address. That is the intended layering - the cheap check first - and it means
account lockout mainly defends distributed attacks from many IPs. It is also
why lockout is verified by unit test rather than through HTTP.

---

## D-05 - Registration reveals whether a username is taken

Accepted, not solved.

A registration form has to tell the user their chosen name is unavailable.
Every alternative is worse: silently creating nothing looks like a bug,
emailing instead requires SMTP this deployment does not have, and a delayed
"check your messages" flow trades a small disclosure for a much larger amount
of machinery.

Mitigated by a 5-per-hour rate limit on registration. Recorded here rather
than left as an unexamined gap, because the difference between an accepted
risk and a vulnerability is whether anyone thought about it.

---

## D-06 - 404, never 403

An unauthorised object and a nonexistent one return the same response.

`403 Forbidden` is an admission: *this exists, and it is not yours.* For an
inventory system that is precisely the fact worth protecting - confirming that
item `d067a821…` exists tells an attacker their guess landed on something real.
`404` says only "nothing here for you", which is also true.

The same reasoning covers malformed identifiers. `/items/not-a-uuid` returns
404 rather than 400, because a 400 would confirm that a well-formed id which
returned 404 was at least *shaped* like a real one.

---

## D-07 - Ownership is a WHERE clause

```python
# fetch, then check - rejected
obj = db.session.get(Item, item_id)
if obj.owner_id != current_user.id:
    abort(403)

# filter in the query - used
obj = get_owned_or_404(Item, item_id)
```

Fetch-then-check loads the row before deciding. Every line after that is one
missing `if` away from disclosure, and the two outcomes differ in timing and
in behaviour. Filtering inside the query means the row is never loaded at all:
an unauthorised id and a nonexistent one produce the identical event, zero
rows.

It also cannot be forgotten in the way an `if` can, because there is no
version of the call that returns someone else's object.

---

## D-08 - Two database roles

The application connects as `doom_app`, which holds `SELECT/INSERT/UPDATE/DELETE`
and nothing else. It is not superuser and does not own the schema.

This is the layer that assumes the ORM failed. If an injection ever succeeds,
it is confined to reading and writing rows the application could already
reach - no `DROP TABLE`, no `CREATE FUNCTION`, no `pg_shadow`.

**The consequence had to be designed for.** A DML-only role cannot `ALTER
TABLE` or `CREATE EXTENSION` either, so Alembic runs under a separate
privileged DSN passed only by `make upgrade`. Two connection strings is
slightly more machinery than one; the alternative is an application that
carries schema-modification rights every second of its life for the few
seconds a year it needs them.

---

## D-09 - SVG and archives rejected; images re-encoded

**SVG is refused** because it is not really an image. It is an XML document
that can carry `<script>`, and serving one same-origin executes it - stored
XSS wearing a picture's clothes. Sanitising SVG is possible and difficult;
refusing it costs nothing here.

**Archives are refused** because unpacking user-controlled paths is zip-slip,
and nothing in an inventory system needs a zip file.

**Images are decoded and re-encoded rather than stored as received.** This is
the step doing the most work. Output is written from decoded pixels into a new
container, so nothing from the original survives: a polyglot's trailing
payload, a comment segment full of HTML, a second format's header appended
after the JPEG data. Verified - a JPEG with `<script>` appended stores at
exactly the size of the clean re-encode, with no match for `script`.

It also strips EXIF, which matters more than it first appears. **EXIF is where
photographs keep GPS coordinates.** In an application whose entire dataset is
"what I own and where it is", a photo of a shelf that publishes the building's
coordinates undoes the point of the system.

**An allowlist, not a denylist.** SVG and zip are named above because they are
worth explaining, not because they are enumerated in code. Anything not on the
list is refused, so the next dangerous format did not have to be predicted.

---

## D-10 - Stored filenames are generated

`stored_name` is a UUID we produced. `original_name` is kept in the database
for display and never joined to a path.

Path traversal is therefore impossible **by construction** rather than by
filtering. There is no `../` to strip, no encoding trick to normalise, no
Unicode variant to catch, because no user-controlled string reaches the
filesystem at any point. `resolve_stored_path()` still checks the resolved
path stays inside the upload directory - a two-line defence should not depend
on a future maintainer preserving an invariant enforced elsewhere.

---

## D-11 - The token identifies; the session authorizes

A share token is a capability limited to a reduced read-only view. It never
authorises an edit, and possessing one grants exactly the page the owner chose
to publish.

**The threat is a leaked URL, not a stolen tag.** Someone holding the tag is
already standing at the bin - the tag tells them nothing they could not see by
opening it. What is dangerous is the URL escaping the physical world: a photo
of a label posted online, a link forwarded once too often, a page a crawler
indexed. That is what turns an inventory into a shopping list with addresses.

Hence:

- **Private by default.** A token exists once a label is printed; the node is
  not published until the owner says so.
- **No upward links.** A shared tote lists its contents. It never renders the
  chain to its warehouse, because that chain *is* the physical address.
- **Nothing to enumerate.** There is no public index, no public search, no
  listing route. One leaked token yields one node.
- **A child is a link only if separately shared.** A parent's token never
  confers access downward.
- **`noindex` everywhere** so a leaked link cannot become a search result.
- **Hard rate limits**, because scraping is the realistic attack, not guessing
  256 bits.
- **An optional PIN** for anything a leaked link alone should not open.
- **Text only.** A shared page shows no photos or documents, and no public
  route serves files: every file route needs a signed-in owner. Serving them to
  token holders would put an unauthenticated file surface behind a URL this
  decision assumes will leak. The accepted cost is that an item captured as a
  photo alone shows a visitor very little (#130).

---

## D-12 - No password reset by email

There is none. Recovery is `flask set-password` from the operator's shell.

Self-hosted deployments cannot assume SMTP, and adding it would mean either a
mandatory external dependency or a relay to configure. More to the point, a
self-service reset flow is **the most attacked path in web authentication**:
an unauthenticated endpoint whose designed purpose is to hand out account
access, with a token lifecycle, a delivery channel and an enumeration surface
of its own.

For a single-operator system the shell already exists and is already trusted.
Declining to build the flow is a deliberate reduction in attack surface, not
an omission.

---

## D-13 - No server-side fetching of user URLs

`doc_links` stores URLs and renders them. It never requests them. No favicon
fetch, no title preview, no link checker, no "is this still alive" job.

Any of those would make the field a server-side request forgery primitive
pointed at the internal network, where `db` and `cache` resolve by hostname
and cloud metadata endpoints are one request away. Link previews are a nice
feature; they are not worth an SSRF pivot into the database host.

Validation is an allowlist of `{http, https}` with credentials rejected, and
the database restates the scheme rule as a `CHECK` so a direct write cannot
introduce `javascript:`.

---

## D-14 - Rate limiting fails closed

`swallow_errors=False`. If Redis is unreachable, requests to limited routes
return 503 rather than proceeding unlimited.

The alternative - swallow the error and serve anyway - turns a cache outage
into the silent removal of every brute-force protection in the application, at
exactly the moment nobody is watching. A visible 503 is recoverable; an
invisible bypass is not.

---

## D-15 - ProxyFix and the Caddyfile are one control in two halves

Caddy sets `header_up X-Forwarded-For {remote_host}`, **overwriting** rather
than appending. Flask runs `ProxyFix(x_for=1)`, trusting exactly one hop.

Both halves are required and the failure mode is silent either way:

- Without ProxyFix, `request.remote_addr` is Caddy's container address for
  every request. Every client on earth shares one rate-limit bucket, and per-IP
  limiting quietly means nothing.
- Without the overwrite, a client seeds `X-Forwarded-For` with a value of their
  choosing and mints a fresh bucket per request.

Nothing errors in either case. The application looks fine and the limiter is
decorative. That is why a test asserts the observed client address rather than
trusting the configuration to be right.

---

## D-16 - Label URLs come from configuration, never the request

`PUBLIC_BASE_URL` is required at startup. Share links are built from it and
never from `request.host_url`.

The security reason is Host header poisoning: an attacker who controls the
Host on a request that generates a link can point that link wherever they
like. The practical reason bites sooner - a QR code generated from a dev
session bakes in `localhost` and is printed onto physical labels that then
have to be thrown away. Configuration is the only source that is correct
regardless of who is asking.

Related: labels are bound to a node's **identity**, never its contents or
position. A tote's label survives being refilled, emptied or carried to
another building. The only thing that invalidates printed labels is a change
of base URL, which is why every label also carries a short human-readable code.

---

## D-17 - Errors say almost nothing

The user gets a sentence and a twelve-character correlation ID. The server
log gets the exception, the stack, the request and the same ID.

A default traceback page discloses the file layout, fragments of source, local
variables and often configuration. A database error discloses table and column
names - a free schema map for anyone probing for injection. Neither reaches
the browser.

The fallback page is rendered **without Jinja**. An error handler that can
itself raise is a real failure mode: if template rendering is what broke,
calling `render_template` again escapes to the framework's default handler and
replaces the carefully generic page with whatever that emits. This was not
theoretical - it happened during development, when a misconfigured extension
made every template render fail.

`DEBUG` is not a toggle. The Werkzeug debugger is a remote code execution
console, and configuration raises at startup if anything tries to enable it.

---

## D-18 - Quantity changes are computed by the database

```sql
UPDATE items SET quantity = quantity + :delta WHERE ...
```

Not read-modify-write. Two people with phones scanning the same bin is the
normal case in an inventory system, not an exotic one, and the read-then-write
version silently loses one of the two updates.

The bounds live in the `WHERE` clause as well, so an adjustment that would
take the count out of range matches no row and changes nothing - rather than
writing an invalid value and relying on the CHECK constraint to raise an
exception the user then has to see.

*Amended by D-45:* the arithmetic stays in SQL, but every count change now
takes the Item's row lock first, because the floor ("not below what is checked
out") spans two tables.

---

## D-19 - Redis runs as an unprivileged user rather than dropping capabilities

The stock Redis entrypoint starts as root and drops privileges with `setpriv`,
which needs `CAP_SETUID` and `CAP_SETGID`. Under `cap_drop: ALL` that fails
and the container crash-loops.

The tempting fix is to grant those two capabilities back. The better one is
`user: redis`, which starts unprivileged in the first place so the drop is
never needed. The result keeps **both** properties - zero capabilities and a
non-root process - instead of trading one for the other.

---

## D-20 - Unprivileged host ports by default

`8080` / `8443` rather than `80` / `443`, with `PUBLIC_BASE_URL` carrying the
port.

Rootless Docker refuses to bind below 1024, and a stack that fails to start on
the maintainer's own machine is worse than one on an unusual port. A rootful
daemon can set 80/443 in `.env` and drop the port from the URL - but do that
*before* printing labels, since the URL is what gets encoded.

---

## D-21 - `{hostport}`, not `{host}`, in the reverse proxy

Caddy forwards `X-Forwarded-Host {http.request.hostport}`. The obvious-looking
`{host}` is wrong, and wrong in a way that only appears off the default port.

`{host}` yields the hostname **without** the port. On `https://localhost:8443`
the application therefore believed it was serving `localhost` while the browser
was on `localhost:8443`. Flask-WTF's strict Referer check compared the two,
correctly concluded the request looked cross-origin, and rejected **every
POST** with `400 Bad Request` - login included.

Two things are worth taking from it.

The first is that the CSRF control behaved exactly as designed. It failed
closed on a host mismatch, which is what it is for. The bug was the proxy
lying about the host, not the check being wrong to care.

The second is why it was hard to see: the user-facing 400 says only "that
request could not be understood", by design (D-17). That is right for a
stranger and useless for an operator. So client errors are now logged with
their reason - `"reason": "The referrer does not match the host."` - while the
response stays generic. Detail belongs in the log, not the page; withholding it
from *both* is not security, just an outage nobody can diagnose.

---

## D-22 - `Referrer-Policy: same-origin`, not `no-referrer`

Two controls, each correct in isolation, that cancelled each other out.

`Referrer-Policy: no-referrer` was chosen to stop a share token in the URL
reaching any third-party site a user clicks through to (T-20). Separately,
`WTF_CSRF_SSL_STRICT` was left on, which makes Flask-WTF verify the `Referer`
header on every HTTPS POST to confirm the request originated here.

The browser obeyed the header. It sent no `Referer` - on outbound links *and*
on our own form submissions. The CSRF check saw a missing referrer, concluded
the request could not be shown to be same-origin, and returned **400 for every
POST in the application**, login and registration included.

`same-origin` satisfies both requirements: the browser sends a full referrer on
same-origin requests, so the CSRF check works, and sends nothing whatsoever
cross-origin, so the token still cannot leak. The share blueprint sets its own
policy and had the identical bug - a `no-referrer` there would have broken the
share PIN form the same way.

Three things worth taking from it.

**Stricter is not automatically safer.** The strictest available value disabled
a stronger control than the one it strengthened. A security header is a
tradeoff, not a score to maximise, and "pick the most locked-down option" is
not a substitute for knowing what depends on it.

**The failure was invisible to the test tooling.** Every curl-based check
passed, because passing `-e` sets the `Referer` explicitly and papers over
precisely the behaviour that was broken. The bug only appeared in a real
browser. Anything that simulates a client by supplying headers by hand can
mask a policy that tells clients not to supply them.

**It was diagnosable only because of D-17.** The user-facing page says "that
request could not be understood" and nothing more, which is correct. The
server log carries `"reason": "The referrer header is missing."`, which is
what actually located the bug. Withholding detail from the user is security;
withholding it from the operator as well is just an outage nobody can explain.

`app/tests/test_headers.py` now asserts the policy permits same-origin
referrers, still withholds them cross-origin, and holds on share routes too.

---

## D-23 - Four location tiers, and no hidden rule about which can hold items

The first vocabulary was warehouse / zone / rack / shelf / bin / tote. Six
terms, and two pairs of them described the same thing: a warehouse *is* a
zone with a roof, a tote *is* a bin you can carry. Choosing between them was a
coin flip rather than a decision, which is a sign the taxonomy was wrong
rather than merely undocumented - a distinction that needs a tooltip to
survive usually should not exist.

The replacement is four tiers, each answering a different question:

| Kind | Question it answers | Examples |
|---|---|---|
| **Site** | Is it a place with an address? | North Yard, Workshop |
| **Zone** | Is it a building or an outdoor area within that place? | Bay 1, Back Room, the yard |
| **Shelf** | Is it fixed storage furniture? | Rack A, Shelving 2, a cabinet |
| **Bin** | Can you pick it up and carry it? | Tote A1, Crate 12 |

The tiers do not have to nest in order. A shelf can sit directly in a zone,
which is exactly how flammables end up racked in an open yard rather than
inside a building invented to satisfy a hierarchy.

**The rule that had to go.** `ITEM_BEARING_KINDS` restricted items to shelves,
bins and totes. It was never stated anywhere in the interface, it does not
match the physical world - a pallet stands in a bay, a vehicle sits in a yard -
and its only visible effect was that anyone who had created a site and a zone
but no bin saw an **empty Location dropdown** with nothing on screen to explain
why. The same rule silently emptied the "Move to" dropdown. Any location can
hold items.

The lesson is not really about warehouses. It is that a constraint invented
for tidiness, enforced silently, and never surfaced in the UI reads to a user
as a broken feature - and there is no way to tell the two apart from outside.

---

## D-24 - Sites carry an address, and it is the most sensitive field in the system

A site is a geographic place, so it takes a postal address. Nothing below a
site does: a bin has a position, not an address, and the form rejects one.

This single column changes the threat model (T-37). Every other field records
*what* someone owns. This records *where to drive to take it*. An inventory
leak without an address is embarrassing; with one it is a shopping list with
directions.

Three consequences:

- It is **absent from the public serializers**, not hidden by a template
  guard. The share view is built from a dictionary that has no `address` key,
  so a template mistake cannot expose it.
- It is **rejected on non-site kinds**, because storing sensitive data
  somewhere it serves no purpose is the cheapest mistake to avoid.
- The owner-facing page **says so on screen**, so the person typing it knows
  the rule rather than having to trust it.

Two tests assert it: absent from the serializer, and absent from a rendered
shared page even when the shared node's ancestor has one.

---

## D-25 - The activity feed reads what was already being recorded

`audit_log` was written from the first commit; there was simply no window onto
it. The account page and `/account/activity` add the window, not the
collection. Nothing new is gathered to make the feature work.

Failed sign-ins and blocked access attempts appear alongside ordinary events,
deliberately. A single 404 is noise; forty in a minute against well-formed
UUIDs is enumeration, and the pattern is only visible if the misses are shown
next to the hits.

**Attribution.** Movements record `actor_id` and the history renders "by you".
In a single-account inventory the actor is always the owner, so this looks
redundant today - but the ledger records who acted rather than assuming it, so
the history stays truthful if the model ever grows past one user. On the
anonymised-identity idea: it applies where an audit trail is read by people who
should not learn who did what. Here the only reader is the account owner, and
pseudonymising your own actions from yourself adds nothing. It becomes worth
revisiting the moment a second person can read the same trail.

**Profile data is optional in full.** Display name, email and timezone are all
nullable and none is needed to run an inventory. Email is never used for
delivery - there is no SMTP and no reset flow (D-12) - and exists only so a
trail can name a person. Data that is not collected cannot leak. The timezone
is what timestamps are displayed in, and what a due date's "end of day" means
(D-48).

---

## D-26 - CSV export escapes formula prefixes

A spreadsheet treats a cell beginning `=`, `+`, `-` or `@` as a formula and
runs it on open. Audit rows contain user-supplied text: location names, upload
filenames, movement reasons.

That makes an export a path from *"an attacker types a location name"* to
*"code executes on the machine of whoever opens the file"* - without the
application itself ever being exploited. The vulnerability is in the file, and
it detonates somewhere the application cannot see.

Affected cells are prefixed with a single quote so the spreadsheet reads them
as text. The quote is visible in the cell, which is the right trade: a slightly
ugly export beats a live formula. The response is always
`Content-Disposition: attachment` with `nosniff`, so it is never rendered
in-browser either.

---

## D-27 - `counts.items` is a Jinja trap

The account page rendered `<built-in method items of dict object at 0x…>`
where the item count should have been.

In Jinja, `counts.items` tries attribute access before subscript, and every
dict has an `.items` method. The template got the bound method rather than the
value - and **raised nothing**. Autoescaping rendered it harmlessly as text, so
the page looked fine at a glance and simply had a figure missing.

Fixed by naming the keys `item_count`, `location_count` and so on. Writing
`counts['items']` would also work, but a name that cannot collide is better
than a call site that has to remember not to. A test now asserts all four stat
tiles render as digits, because the failure mode is silence.

---

## D-28 - One history, not three ledgers

An item's history showed `movements` and nothing else, so the page reported
quantity changes and stayed silent about everything else that had happened to
it. All of it was already being recorded - creation, edits, uploads, link
changes, share settings, and every time a shared link was opened - it simply
had no window onto it.

`timeline.py` merges the three ledgers into one chronological view:
`movements` (where it went), `checkouts` (who had it), and `audit_log`
(everything else). Locations get the same treatment, including what moved in
and out, because "what came through this bin" is what an owner actually asks
of a place.

Two details worth defending.

**Anonymous events are shown, and highlighted.** `share_viewed` has no
signed-in actor, so a timeline that only rendered events with one would hide
the single most useful line an owner can read: *someone opened your shared
link, from this address, at this time.* Those entries are drawn differently
precisely because they are the ones to look at. The address is meaningful only
because ProxyFix reads it from the one hop Caddy controls (D-15) - without
that it would be Caddy's own container address on every row, which would look
like data and be worthless.

**Audit rows are matched on `object_id` alone.** That is safe rather than lax
because the caller has already resolved the object through
`get_owned_or_404`. Once ownership of a UUID is established, every row
referencing it is by definition about that object. Adding an
`actor_user_id == current_user.id` filter would have looked more careful and
would have hidden exactly the anonymous events that matter most.

*Amended by D-45:* Movement summaries are read from a typed `kind`, not
inferred from the two Locations.

None of this reaches a shared page. The public serializer has no history in
it at all (D-11) - visit timestamps describe when a place is occupied and
therefore when it is not.

---

## D-29 - Checkout is custody, not relocation

Signing an item out records **who has it**. It deliberately does not change
`location_id`.

The tempting implementation is to move the item to a "checked out" location,
or blank its location. Both lose the answer to *where does this live* - which
is the question the entire application exists to answer - and neither survives
the item being returned. Instead the item keeps its home, an open `Checkout`
row says who is holding it, and returning puts it back where it came from.

**Two quantities, both true.** `quantity` stays the number owned; checking
something out does not destroy it. `quantity_available` is what is on the
shelf right now. They answer different questions, and collapsing them into one
number would make at least one answer a lie.

**The holder is free text.** Whoever has the drill is usually not an account
on this instance - a contractor, a crew, a job number. Forcing them to be a
user would mean creating accounts for people who will never sign in, which is
worse for both usability and security than a bounded, escaped string.

**Closed checkouts are never deleted.** A returned row is evidence that the
loan happened, which is the whole point of an audit trail (T-16).

### The concurrency case this one needed

Quantity adjustment avoids lost updates with arithmetic in SQL
(`SET quantity = quantity + :delta`, D-18). That trick does not work here,
because the check spans two tables: *"is `items.quantity` minus the sum of
open `checkouts` at least what you asked for?"*

Without a lock, two people checking out the last drill simultaneously both
read "1 available" and both succeed, leaving the ledger claiming two are out
when one exists. So the item row is taken with `SELECT ... FOR UPDATE` before
availability is computed, which serialises concurrent checkouts of the same
item and nothing else.

Worth stating plainly in the write-up: the right concurrency control depends
on the shape of the invariant. A single-row counter wants atomic arithmetic; a
cross-table invariant wants a lock.

---

## D-30 - A test helper that made "another user cannot…" tests meaningless

`login(client, "bob")` on a client already signed in as alice did **nothing**.
`/login` redirects an authenticated visitor away rather than swapping
accounts, so the client stayed alice, and the test carried on believing it was
bob.

Every assertion of the form *"another user cannot return your checkout"* was
therefore exercising *"you can return your own checkout"* and passing for
entirely the wrong reason. It surfaced only because one such test asserted a
**404** and got a 302 - had it merely asserted "the row did not change", it
would have passed silently forever.

`login()` now drops the session cookie first, which is also what actually
happens in the world it is modelling: a different person, on a different
browser, with no cookie.

The general lesson, which belongs in the demo: **a security test that passes
is not evidence until you have seen it fail.** A negative test that cannot
distinguish "the control worked" from "the scenario never happened" is
decoration. This one had to be caught by an unrelated status-code assertion,
which is luck rather than method.

---

## D-31 — Capture requires nothing; filing is nudged, not forced

`Item.name` was `DataRequired()`. Nothing could be recorded until it had been
named, and naming is a decision — which is precisely the bottleneck the
product's name describes. Three decisions stood between a person and a recorded
object: name, quantity, location. That is how a doom pile forms.

Now: **a name or a photo, at least one.** Nothing else.

That invariant cannot live in the database. The photo is a row in
`attachments`, the name is a column on `items`, and no single `CHECK` sees
both, so it is enforced in the view. It is the **one deliberately
application-level rule** in a codebase whose organising principle is that
limits hold at every layer (D-01) — worth naming rather than leaving as a
silent exception.

**What did not change:** unfiled items are still counted and still surfaced.
The nudge stays; the friction goes. The wording is factual — `3 unfiled` with a
control next to it — because an app that performs concern about your mess is
worse than one that simply counts it.

The real fix for filing friction is not encouragement but **fewer decisions**,
so location dropdowns now lead with a `Recent` group drawn from the movement
ledger. Most filing goes somewhere used minutes ago, and that should be one
click rather than a scroll through a tree.

**Amendment (December 2026): the rule holds for the life of the Item.** `quick`
was the only path that checked it. `/items/new` accepted a blank name, `edit`
could blank one, and removing an Item's last photo left an Item with neither.
One module, `doom/item_identity.py`, now guards every path that creates an Item,
saves its name, or removes a photo, and refuses a change that would leave an
Item with neither. Items that already have neither are left alone until they
gain one; nothing is backfilled. It stays application-level: no `CHECK` sees
both tables, and a deferred trigger was rejected because nothing else in the
schema uses one. Revisit that if code outside these views starts writing Items.
Removing a nameless Item's last photo takes the Item's row lock, as count
changes do (D-45), so two deletes cannot both pass the check. "A photo" means an
attachment of kind `photo`; a document does not identify an Item at a glance.

---

## D-32 — A barcode is attacker-controlled input arriving through a camera

The sharpest question asked of this project so far was: *what if I print and
scan a barcode containing an attack?*

The answer is that a barcode **is not a number**. Code128 and QR encode
arbitrary bytes. Anyone can print one. And it arrives wearing the authority of
a physical object, which is exactly why it gets trusted when it should not be —
a value that came off a real box *feels* more legitimate than the same string
typed into a form, and is not.

`BarcodeDetector.rawValue` is a hostile string. A printed label could carry
`'; DROP TABLE items;--`, `../../../etc/passwd`,
`http://169.254.169.254/latest/meta-data/`, `<script>alert(1)</script>`, or a
megabyte of padding.

**One choke point, before the value is used for anything:**

```
^[0-9]{8,14}$      # GS1 GTIN-8/12/13/14
```

Everything else follows from it. Digits cannot escape a URL path segment,
cannot reach SQL as anything but a bound parameter, cannot become markup, and
cannot be a URL. The same rule is applied in the browser, in the form, and as a
database `CHECK`, so no path reaches storage without passing it.

**A failing code is rejected, never stored.** There is deliberately no
"keep it anyway, we just won't use it" path — a stored hostile value is only a
delayed one, waiting for some future code path to be less careful than this
one.

**And a scanned value is never navigated to.** This one is easy to miss and
would be the most damaging: DOOM's own QR labels resolve to share URLs, so a
scanner that followed what it read would happily open an attacker's page from a
sticker on a box. Scanning looks up locally and does nothing else.

### The lookup, and why it does not contradict D-13

D-13 says user URLs are never fetched server-side. The barcode lookup is the
one deliberate exception, and the distinction is the entire justification:

> D-13 forbids fetching **a URL the user supplied**. This calls **a fixed URL
> template belonging to a provider chosen from a dict in code**, with a
> validated numeric barcode substituted in.

The user supplies a *parameter*. They never supply a *destination*. That is the
difference between an API client and an SSRF hole.

Layered on top: `allow_redirects=False` — a redirect is precisely how a pinned
host becomes an arbitrary one, and following them would make the allowlist
decorative. Hostnames are resolved first and refused if they land on private,
loopback or link-local addresses, because DNS is not ours even when the
hostname is. Timeouts and a 256 KB cap bound a hostile or merely broken
upstream. The response is parsed as untrusted input: expected keys only, our own
length limits, control characters stripped.

It is **off by default**, opt-in, and every call is audited so the user can see
what left the machine. Prefill is a *suggestion* — the name lands in an editable
field, and nothing from a third party is written unreviewed.

**Known limitation:** resolve-then-connect leaves a DNS rebinding window. The
complete fix is a transport adapter pinned to the validated IP. Recorded rather
than hidden.

---

## D-33 — Provable history: hash-chained and append-only

Asked what real warehouses do that a hobby inventory does not, the honest
answer is not a feature. It is that shrinkage investigations depend on history
nobody could have edited.

Two mechanisms, at different layers:

**Append-only at the database.** `UPDATE` and `DELETE` are revoked from the
application's role on `audit_log`. After this, a *complete* SQL injection
through the application can add to history but never rewrite it. This is the
load-bearing half, because it does not depend on the application behaving.

**Hash-chained rows.** Each row stores `seq`, `prev_hash` and
`row_hash = sha256(prev_hash ‖ canonical(row))`. Editing or removing any row
invalidates every hash after it. `make audit-verify` walks the chain and names
the first divergence. Appends are serialised with `pg_advisory_xact_lock`, so
two concurrent writers cannot fork the chain and make honest data look
tampered with.

**One schema change fell out, and it was correct anyway.** `actor_user_id` lost
its `ON DELETE SET NULL` foreign key — a cascade is an `UPDATE`, which the
revoke forbids — and gained a denormalised `actor_username`. Audit rows are now
self-contained and **outlive the accounts they describe**, which is what an
audit trail is supposed to do. Deleting a user must not rewrite what they did.

### What it actually proves

Tamper-**evident**, not tamper-**proof**. Someone holding both database access
and the source can recompute the entire chain, and there is a test that asserts
exactly that so the claim cannot quietly inflate.

What it defeats is *silent selective editing* — quietly deleting the row that
recorded an inconvenient action — which is the realistic insider threat and the
one warehouse operations actually design against. Closing the remaining gap
needs an external anchor; the account page shows the head hash so it can be
noted somewhere outside the system, which is the cheap version.

Maps to NIST SP 800-53 AU-9 and OWASP ASVS V7.3.

---

## D-34 — Storage: deduplicated, capped, and visible

Photographs were re-encoded and then simply accumulated. No dedup, no ceiling,
no usage display — so **disk exhaustion was an availability hole** (T-46), and
availability failures are security failures however well-formed each individual
file is.

**Deduplicated** on the `sha256` that was already being computed and then
ignored. Deleting an attachment now unlinks the blob only when nothing else
references it.

**Scoped per owner, never globally.** This is the part worth defending. A
global dedup table saves more disk and leaks information: sharing a blob
between accounts reveals that two people hold an identical file, and makes
deletion behaviour an oracle for it — whether the bytes survive *your* delete
tells you whether someone else has the same picture (T-47). Per-owner costs a
little disk and closes that entirely.

**Capped** by a per-account quota summed from `byte_size` and checked *before*
the write, so a refused upload costs no disk at all.

**Visible** on the account page, because a quota nobody can see is a surprise
outage.

One constraint had to go: `attachments.stored_name` was `unique=True`, which
was right when one row meant one file and wrong the moment two rows could share
a blob. Uniqueness of the *content* is what `sha256` provides; the column is a
pointer, and pointers repeat.

---

## D-35 — Search is the primary interface

You cannot navigate a hierarchy you could not face building. Recall is the weak
channel; recognition is the strong one. So search lives in the masthead on
every screen rather than on one page, and covers items and locations together
along with barcodes, notes, addresses and attachment filenames.

Postgres full-text search with `websearch_to_tsquery` and a **bound
parameter** — which is also better security than what it replaced. The old
version escaped `%` and `_` by hand to build an `ILIKE` pattern; now the
database parses the user's search syntax itself, and there is one less place to
get quoting wrong (CWE-89). Full-text search alone would return nothing for
`dri`, because it matches whole lexemes, so a term also matches as a substring
(`ILIKE`) of any searched field. The escaping of `%`, `_` and `\` for that
`ILIKE` is SQLAlchemy's own (`icontains(..., autoescape=True)`, #101): the
items list and the global search both use it, so there is no hand-written
escaping left to get wrong.

**Ownership scoping is the load-bearing part** (T-44). Locations carry site
addresses (D-24) — the single most sensitive field in the schema — so a search
that widened scope would be worse than having no search at all. Both halves
start from `owned_query()`, ranking never relaxes the filter, and tests assert
that a second account's items *and* locations, including addresses, never
appear.

**The indexes (#128).** For a long time this section, and a comment in
`search.py`, described `ix_items_fts` and `ix_locations_fts`, and neither
existed: no model or migration created them. Every search computed
`to_tsvector` for every row the owner has. Measured on a Raspberry Pi 5 with
22,400 items (20,400 for the searching account, 2,000 for another; about
5,000 attachments and 1,000 document links), `EXPLAIN ANALYZE` of the items
statement:

| term | matches | before | after |
|---|---|---|---|
| `zqxjv` (no match) | 0 | 355 ms | 1.3 ms |
| `IMG_0001` (a filename) | 100 | 365 ms | 4.9 ms |
| `manual` | 1,020 | 376 ms | 28 ms |
| `red` | 2,548 | 389 ms | 58 ms |
| `drill` | 3,316 | 408 ms | 84 ms |
| `dri` | 5,994 | 457 ms | 134 ms |

When a page shows 100 results it runs the statement a second time to count
them, so a request pays that twice. Locations are a few hundred rows, take 4-7
ms, and stay on a sequential scan, which is what the planner should choose for
a table that small; with 20,000 locations it uses all four indexes.

Two things were needed, and the first alone changes nothing:

1. **The `OR` was unindexable.** Two of its arms (attachment filename, document
   label) look in other tables, and PostgreSQL answers those with a subplan it
   cannot use an index for. That one arm made the planner evaluate the whole
   `WHERE` against every row. Items are now `id IN (union of one query per way
   to match)`: each arm is a plain predicate with its own index, and ownership
   is still applied outside, by `owned_query()`. Locations have no cross-table
   arm, so their `OR` stays and is a `BitmapOr` over four indexes.
2. **The indexes did not exist.** A GIN index on the `to_tsvector` expression
   for each of items and locations, and a `pg_trgm` GIN index on each column
   searched with `ILIKE` (a leading `%` is otherwise a sequential scan). The
   `pg_trgm` extension is created by the migration, by `db/init/01-roles.sh`
   and by `flask db-grants`, beside `citext`.

The index expression uses `||` rather than `concat_ws`, because `concat_ws` is
not `IMMUTABLE` and cannot appear in an index. The expression is written once,
in `doom/searchindex.py`, and both the model and the query take it from there:
an expression index is only used when the query contains the same expression,
and a comment saying so is what failed to protect it before. The config name is
a SQL constant in that text on purpose; as a bound parameter it would stop
matching in a generic plan.

**What keeps it true.** `test_search.py` runs `EXPLAIN` on the statements the
page itself builds (`items_query`, `locations_query`) with only bitmap scans
allowed, and asserts every arm is read from its index. That pins applicability,
not preference: whether the planner chooses an index at a given table size is
its call, but a query that stops matching an index expression, or an `OR` arm
that cannot be indexed, fails the test instead of quietly going back to a
sequential scan.

**What this costs.** Ten indexes: more disk, and every write to those columns
also writes to them. The items trigram indexes are about the size of the table
each (name 5 MB, description 7 MB, full-text 6 MB against a 4 MB table at
22,400 items). The planner chooses per query: for a term that matches a tenth
of the table it may still prefer a sequential scan, and does so correctly.

**What this does not do.** Ranking is unchanged. Results are ordered by
`ts_rank` and then name, which needs the rank of every match, so a term that
matches thousands of items still sorts thousands of rows; only the finding of
matches is indexed. The count shown past the cap is a second run of the whole
query.

---

## D-36 — Reaching ASVS Level 2

Four controls, and one correction to this document's own claims.

**The correction first.** An earlier revision called missing MFA "the largest
gap against L2". That was wrong. ASVS 4.0.3 has no blanket Level 2 requirement
for multi-factor authentication — V2.2.4 (phishing resistance) is **Level 3**,
and V2.7/V2.8 apply only *if* OTP authenticators are used. Left uncorrected it
would have been a false claim in a document whose entire value is that its
claims can be checked.

**And a correction to the correction — see D-37.** That paragraph overshot.
**V2.3.2 is Level 2** and asks that "enrollment and use of user-provided
authentication devices are supported, such as a U2F or FIDO token". It does not
require a second factor to be mandatory, but it does require the capability, and
there is no enrollment path here at all. So single-factor is an L2 gap *and* an
L3 one, and it is recorded as **Not met** at 2.3.2 in the ledger. Two corrections
in a row on the same paragraph is a good argument for enumerating requirements
from the standard rather than reasoning about them from memory, which is what
D-37 changes.

### Anti-caching on authenticated responses (8.1.1, 8.2.1)

Nothing was set. Inventory pages could sit in a browser cache, and in any
intermediary cache, after the user walked away from a shared machine. For a
dataset that is a map to physical property, "someone pressed Back on a library
computer" is a disclosure path rather than a hypothetical.

Now `Cache-Control: no-store` plus `Vary: Cookie` on every authenticated
response — deliberately including image thumbnails, which costs a re-fetch per
page view. That is the right trade here; a deployment that needs the caching
can relax it to `private, max-age=…` and justify the deviation. Anonymous
pages are left alone, because forcing `no-store` on a login form is cargo cult
rather than control.

### Anti-automation beyond the login form (11.1.4)

Rate limits existed on login, registration, share views and barcode lookup —
and nowhere else. Capture, upload, item creation, quantity adjustment,
checkout and search were unbounded. Protecting the front door and none of the
windows.

Limits are now generous enough never to obstruct honest use (120 writes a
minute) and tight enough to bound automation, with uploads held harder than
ordinary writes because uploads consume disk.

### View and terminate sessions (3.3.4)

`session_version` already gave a blunt "sign out everywhere", but you cannot
revoke what you cannot enumerate, and *"is anything else signed in as me right
now?"* is a question a person should be able to answer. A `user_sessions` row
per device is now the authority, checked on every request — so revoking one
takes effect immediately rather than at its next sign-in, which would not be
revocation at all.

**Revocation requires the password**, and the reason is worth stating: ending
sessions is exactly what someone holding a *stolen* cookie would want to do —
lock the real owner out while keeping their own foothold. A stolen cookie
alone must not be enough.

Only a truncated user-agent and the source address are kept: enough to
recognise your own devices, not a browsing history.

### Secrets as files, not environment variables (6.4.1)

Environment variables are the weakest common way to hold a secret. They are
inherited by every child process, appear in `docker inspect`, and can be read
straight out of `/proc/<pid>/environ`. The application reads
`SECRET_KEY_FILE` and friends from mounted files and assembles the two DSNs
in-process (`config.py`), so no password reaches any process environment.
Verified by `make verify-secrets`, which greps every process environment and
`docker inspect` of every running container for the secret *values*, and by
`make check-secret-env` (`tools/check_secret_env.py`), the static half: it
searches the rendered Compose `environment`, `command` and `entrypoint` of
every service, and the Makefile's `docker` command lines, for the same values.
That second check is what makes "no password reaches any process environment"
a claim about the stack and not only about `web`. It runs in CI before the
stack starts. Leaks that are known and not yet fixed are listed in
`tools/secret-env-allowlist.txt`, each against the issue that removes it; the
check fails on a leak that is not listed and on a listed entry that no longer
leaks, so the list only shrinks (#48, #49).

**A second claim I had to walk back.** The first version of this used a shell
entrypoint to build `DATABASE_URL` and `REDIS_URL` and `export` them before
`exec`ing gunicorn. That is an environment variable with a password in it, in
PID 1 and inherited by every worker — exactly what the paragraph above says
must not happen — and the published check missed it because it grepped for
`APP_DB_PASSWORD=` rather than for the password. An external audit read the
environ directly. The entrypoint is gone, the DSNs are built in Python from the
`*_FILE` values, and the check now looks for values, not names.

Postgres uses the official image's `_FILE` support. Redis has none, so its
password moved from `--requirepass` on the command line — visible in the
process table — into a mounted config file.

**A claim I had to walk back mid-implementation.** I wrote that the files
would be mode 0400. They cannot be: Compose bind-mounts file-based secrets
with their host permissions, and the containers run as unprivileged users that
do not own them, so 0400 makes the stack fail to start. They are 0444, and
what actually protects them is the `secrets/` directory at 0700 plus one
process per container. The gain over environment variables is unchanged and is
the entire point — but the comment claiming 0400 would have been decoration.

`<NAME>_FILE` beating `<NAME>` is also the convention Docker secrets,
Kubernetes and Vault agent all use, so moving to a real vault later is a mount
change rather than a code change. A file configured but unreadable raises
rather than falling back to the environment: a secret that silently comes from
somewhere other than where you configured it is worse than no secret, because
the operator believes the file is in use.

### Source control (1.10.1)

The project was not a git repository at all, which is an explicit L2
requirement and, more practically, meant none of this history existed. It is
one now, with `.env`, `secrets/`, `certs/`, `uploads/` and `backups/`
excluded — verified against the staged file list, not assumed.

### The two gaps left, argued rather than hidden

**Internal traffic is unencrypted** (1.9.1, 9.2.2). `db` and `cache` are on a
network declared `internal: true` with no route off the host and no published
ports, and both require passwords. TLS between them would defend against an
attacker already executing inside that network — who can read the
application's own credentials regardless.

**Closed - see D-42.** caddy->web, web->db and web->cache all run TLS now,
verified against an internal CA. The argument above was this decision's
position at the time; it is not the current one.

**Logs are not shipped off-host** (1.7.2). They go to stdout as structured
JSON, which is what a collector consumes. The security-relevant half — the
audit trail — is in Postgres, hash-chained and append-only, which is a
stronger property than remote shipping alone.

Both are recorded in `COMPLIANCE.md` §3 as compensating-control arguments, not
as met requirements. A verifier is free to disagree; pretending they were
implemented would be worse than either.

---

## D-37 — COMPLIANCE.md becomes an exhaustive ledger

An external audit found the ASVS claims in this project overstated. Not
fabricated — every control it named exists — but the *claims* outran the
implementation, and the shape of the document was why.

### What was wrong

`COMPLIANCE.md` §1 was a curated table of about 76 controls that were working,
out of the 253 L1/L2 requirements ASVS 4.0.3 contains. Four failure modes follow
from that shape, and all four had occurred:

1. **A curated list cannot support a level claim.** Nothing in it enumerated what
   "L1 in full" required, so nothing could show the claim was met — and V2.1.8
   (password strength meter, Level 1) was absent entirely: not claimed, not marked
   inapplicable, not listed as a gap.
2. **The same requirement could appear twice with opposite verdicts.** 14.2.1 was
   "Pinned; scanning on the roadmap" in §1 and a gap in §4.
3. **Rows could credit controls that did not exist.** 5.2.1 cited an `nh3`
   allowlist "for Markdown". `nh3` was a pinned dependency no module imported, and
   there is no Markdown rendering.
4. **Paraphrasing weakened requirements.** 14.2.1 became "no known-vulnerable
   components" (it says "up to date, preferably using a dependency checker", and
   its CWE is 1026, not the 1104 the row carried). 12.4.2 — which says *antivirus
   scanners*, and is Level 1 — became "content scanned **or** neutralised", with a
   re-encode offered against it. The malware gap in §4 was then filed under
   12.4.1, which is a different requirement about storage location.

Two more findings were about drift rather than shape: four files published four
different test counts, and `PIPELINE-NOTES.md` described as future work a pipeline
that had already shipped.

### What changed

The ledger is **generated from the requirement list**, not assembled from the
implementation. All 253 L1/L2 requirements get a row whether or not anything was
built for them, so absence is now visible by construction. The gap table is
*derived* from those rows rather than maintained beside them, which makes finding
(2) structurally impossible rather than merely unlikely.

**Compensating is counted separately from Met.** This is the load-bearing change.
An argument that the risk is handled is not the same as meeting the requirement,
and the scoreboard now refuses to add the two together. It is also the reason the
honest numbers are publishable: L1 is 100 of 127 with six exceptions, L2 is 65 of
126 with thirty.

**`tools/check_docs.py` runs in `make lint`.** Three checks: one file publishes the
test count, the exception table matches the ledger's non-Met rows, and every ASVS
id cited in any document is a real 4.0.3 requirement with a row. The audit's
findings were all reachable by grep; the absence of a grep is why they survived
ten commits.

### Why some findings were closed in code instead

Where a claim was cheap to make true, making it true beat downgrading it — and two
of those turned out to be controls that were written but did not work:

- **2.1.7 — the breach corpus could not fire.** `COMMON_PASSWORDS` held 124
  entries, of which **123 were shorter than `PASSWORD_MIN`**. `check_policy`
  rejects on length before consulting the corpus, so the screen could only ever
  match one string: `administrator`. This is worth dwelling on, because ASVS 2.1.7
  anticipates it exactly — it asks for the top 1,000 or 10,000 passwords "**which
  match the system's password policy**", and a conventional top-10,000 list does
  not match a 12-character policy at all. The corpus is now 10,000 entries drawn
  from a 1,000,000-entry release and filtered to 12 characters *first*.
- **7.2.2 — denied access was not being recorded.** `record_audit` defaults to
  riding along with the caller's transaction, and every denial path ends in
  `abort(404)`. Nothing else in that request commits, so the row was added to the
  session and rolled back at teardown. The trail recorded no denials while
  `authz.py` carried a comment about enumeration being invisible without them.
  `commit=True`, as the failed-login path already did.
- **7.1.1 / 13.1.3 — share tokens were being logged.** `security/logging.py`
  dropped the query string with a comment saying it "can carry a share token",
  while the token actually travels as a path segment. `request.path` was logged
  verbatim, so every visit to a shared page wrote a live capability credential
  into the log. Now scrubbed to `/t/[redacted]`.
- **2.1.8 and 2.1.12** — a dependency-free strength meter and reveal toggle, both
  Level 1, both previously absent. Served from `static/`, so `script-src 'self'`
  needed no weakening.
- **3.4.4** — the session cookie now carries the `__Host-` prefix, which is a
  browser-enforced version of the guarantees the cookie attributes were already
  asking for.
- **4.2.1** — "No IDOR" was a universal negative resting on a helper. It is now
  two checks that can fail: every endpoint in `url_map` must be classified with
  its scoping mechanism recorded, and bob is asked for alice's objects through
  every route that takes an id. The classification found that 16 of 43 routes
  reached objects without the helper. None was exploitable, but one of them —
  checkout, which re-implemented the query inline to get `SELECT ... FOR UPDATE` —
  was the route skipping the denial audit above. It now uses
  `get_owned_for_update()`, so the vetted mechanism covers the locking case too.

`assert_owned()` was deleted rather than fixed. It was dead code that documentation
could have credited, which is worse than no control at all.

### What was deliberately left as a gap

TLS between containers (1.9.1, 1.9.2, 9.2.2), off-host log shipping (1.7.2) and
antivirus scanning (12.4.2) are recorded as unmet. Each is real work with runtime
consequences, and the argument for the current position is in `COMPLIANCE.md` §3
where a verifier can disagree with it. The point of this decision is that an
argument is now labelled as an argument. The SBOM (14.2.5) was in this list too,
until `sbom-scanning.yml` (syft + grype) closed it - and TLS between containers
and antivirus scanning have since closed the same way: see D-42 and clamd's own
entry in `docs/security/POLICIES.md` §9. Off-host log shipping is the one still
open.

### A second round, from CI

Four checks went red on the first push, and the split is worth recording because
three of the four were not regressions:

- **The IDOR sweep failed on my own test, not on the application.** `labels.sheet`
  takes repeatable `?location=` / `?item=` parameters; the test sent
  `?location_id=`, so the selection was empty and the view redirected instead of
  refusing. With the right parameter bob gets his 404. A test that asserts a
  security property has to address the thing it thinks it is addressing — the
  wrong query-string key made it assert nothing at all, and it would have kept
  passing once the redirect was accounted for.
- **Trivy's two HIGH findings were pip's vendored tree** — `pip/_vendor/vendor.txt`
  lists `setuptools==70.3.0`, exactly the flagged version. Neither package is a
  dependency of this application. The runtime image never installs anything, so
  pip is now stripped from it entirely: the vulnerable code is gone rather than
  excepted, which is also what 14.2.2 asks for.
- **The lockfile check was a clock, not a check.** It recompiled into an empty
  `/tmp` file, so pip-compile had no pins to honour and always resolved to latest;
  `wrapt` 2.4.1 shipped between two CI runs and turned the build red with nothing
  changed in the repository. Seeding the output file from the committed lockfile
  makes it ask the question it was written to ask — does the lockfile still
  satisfy `requirements.in` — and leaves upgrades to Renovate.
- **Gunicorn's access log** was the one real finding, disclosed in the first round
  and closed in this one. See 7.1.1 and 13.1.3.

The first three share a shape: a check that is not testing what its name says.
That is the same defect as the documentation this ADR is about, one layer down.

### A third round: the control that was never created

`make seed` failed with `password authentication failed for user "doom_app"`. It
was not a password mismatch. The role did not exist, and neither did the `citext`
extension — and both had been missing on every clean install since the first
commit.

`db/init/01-roles.sh` interpolated `${APP_DB_PASSWORD}`, but the `db` service is
handed only `APP_DB_PASSWORD_FILE`. The official postgres image calls its
`file_env()` helper for four names — `POSTGRES_PASSWORD`, `POSTGRES_USER`,
`POSTGRES_DB`, `POSTGRES_INITDB_ARGS` — and there is no generic `*_FILE` handling,
so nothing ever opened that path. Under `set -u` the reference was fatal *while
the heredoc was being expanded*, which means `psql` was never invoked at all: the
`CREATE EXTENSION` on the line above went with it.

Three things then conspired to hide it, and each is worth naming because each is a
pattern rather than an accident:

- **A failure that repaired itself into a lie.** The container exited, and
  `restart: unless-stopped` brought it back onto a data directory that now had a
  `PG_VERSION` in it. The entrypoint skips `/docker-entrypoint-initdb.d` entirely
  in that case, so the second start was clean. The evidence of the failure was in
  the first start's logs and nowhere else.
- **A healthcheck that answered the wrong question.** `pg_isready` with no host
  checks the unix socket, and the *temporary* server postgres runs during
  initialisation answers there too (it starts with `listen_addresses=''`). So the
  database reported healthy while its bootstrap was still running, or had already
  failed. It now checks TCP, which is the only thing `web` can use.
- **An error message that is deliberately unhelpful.** Postgres reports a missing
  role and a wrong password identically, so as not to confirm which accounts
  exist. Correct of postgres, and it sent the first hour of this investigation
  after a password mismatch that did not exist.

The reason it survived is the important part. `make test` connects to a separate
`doom_test` database as the **admin** role and creates `citext` itself, and CI
never ran `make upgrade` or `make seed`. So the entire suite passed, on every
commit, whether or not the application role existed. The two-role split is the
control T-08, T-35 and D-08 all rest on, and `COMPLIANCE.md` cited it as evidence
for 4.1.3 and 1.2.1 — while nothing anywhere authenticated as `doom_app`.

`make verify-db-roles` now does, in CI, on every push: the role exists, it can read
and write rows, it cannot execute DDL, and it cannot touch `audit_log`. `make
upgrade` runs in CI too, which on its own would have caught the missing extension,
since the initial migration declares a `CITEXT` column.

The "write" half of that arrived a round later than the sentence did. The first
version of the check proved `SELECT` and stopped, so `INSERT` — the only verb
`make seed` needs — was still unchecked, and `make seed` itself still did not run
anywhere. Both are closed: the check sweeps `has_table_privilege()` for all four
DML verbs across every table, and CI runs `make seed` immediately after
`make upgrade`.

**The operational consequence, which is the part that bites twice.** Fixing
`01-roles.sh` fixes nothing on a machine that already has a database. The postgres
entrypoint skips `/docker-entrypoint-initdb.d` whenever the data directory is
non-empty, so the corrected script never executes there, `doom_app` still does not
exist, and postgres still reports that as "password authentication failed" — the
original symptom, unchanged, with the fix sitting in the repository unused. The
only cure is `make clean` and a rebuild, and `make verify-db-roles` is the one
command that says so out loud rather than leaving you to infer it from a password
error.

Which makes three rounds with the same shape. The documentation described controls
nobody had checked; the lockfile check measured PyPI rather than the lockfile; the
failure handler followed logs forever so the failure it existed to explain was
never printed; and here a bootstrap script's exit status was discarded by a restart
policy and a healthcheck that agreed with it. In every case the control was
written, documented, and cited, and in every case the thing that would have proved
it worked did not exist. Writing the check is the control; the rest is intent.

---

## D-38 — One regenerated baseline instead of a migration history

Seven migrations accumulated in six days: an enum widening, a four-tier location
rework, checkouts, the audit chain, barcode columns, attachment dedup, per-device
sessions. Every schema change added a file to review in a diff, describing a
transformation of data that existed on exactly one laptop.

**They are squashed to a single baseline, regenerated from the models whenever the
schema moves, until the schema stops moving.** `make baseline` does it;
`make migrate` is still there for when incremental history starts mattering.

### Why the usual argument doesn't apply yet

The case for keeping every migration is that a migration describes a *change*, not
a state, and some changes carry knowledge the models cannot express. The
four-tier rework is the perfect example: it did not merely narrow the
`location_kind` enum, it translated the existing rows — a `rack` became a
`shelf`, a `warehouse` became a `site`. `models.py` states the destination and has
no way to state that mapping. Lose the migration and a database from before that
day can never move forward.

That argument is airtight *when a database exists that you cannot drop*. None
does. Nobody else runs DOOM, the test suite builds its schema with
`db.create_all()` and never touches a migration, and `make clean` is part of the
ordinary loop. The history was protecting rows nobody has.

The cost of squashing is "everyone with a database must recreate it", which today
means one person who recreates it anyway — and that cost rises permanently the
moment this ships or anyone self-hosts. So the decision has a deadline: **start
keeping real history at the first deployment that holds data somebody would miss.**
Practically, that is the first tagged release, or the first time a person other
than the author runs `make up` and intends to keep what they put in it.

### What this forces, and why it is an improvement

A file that gets regenerated cannot hold anything durable. The audit-log
`REVOKE UPDATE, DELETE` was living inside migration `a1c4e7b90d21`, and that was
already wrong for two reasons that had nothing to do with squashing:

- it made a **security control conditional on a schema revision having run**, so a
  database initialised but never migrated had a fully writable audit log
- that revision's `downgrade()` **handed the verbs back**, so rolling back one
  schema change silently removed the control

It now lives in `flask db-grants`, an idempotent command `make upgrade` runs after
`flask db upgrade`. The baseline is pure schema and can be thrown away freely; the
privilege rules are independent of it and re-runnable. `make verify-db-roles`
asserts the outcome in CI, which is what makes the move safe to have made at all —
if the REVOKE had been lost in the squash, the next push would have failed.

The extension creation moved with it. `CREATE EXTENSION IF NOT EXISTS citext` is
in `db/init/01-roles.sh` and now also in `db-grants`, which removes a hidden
ordering dependency between database initialisation and the migration that
declares a `CITEXT` column.

### The rule while this holds

Schema change during development means: edit `models.py`, run `make baseline`,
recreate your database. There is no per-change migration to write, and no
migration to review. In exchange, there is no upgrade path between development
databases — which is the correct trade only for as long as nobody needs one.

---

## D-39 — The runtime image applies OS security updates at build time

`app/Dockerfile` runs `apt-get upgrade -y` in the runtime stage. hadolint's
DL3005 says not to, and the rule is ignored deliberately rather than by
oversight.

### What prompted it

Trivy went red on a commit that changed migrations, a CLI command, the Makefile
and documentation — no dependency moved, no Dockerfile line changed. Twelve
findings, nine HIGH and three CRITICAL, every one of them a Debian package in
the base image and every one already fixed upstream:

| Package | In the image | Fixed in | Findings |
|---|---|---|---|
| `perl-base` | 5.40.1-6 | 5.40.1-6+deb13u1 | 3 CRITICAL, 4 HIGH |
| `libsqlite3-0` | 3.46.1-7+deb13u1 | 3.46.1-7+deb13u2 | 2 HIGH |
| `libpcre2-8-0` | 10.46-1~deb13u1 | 10.46-1~deb13u2 | 2 HIGH |
| `gzip` | 1.13-1 | 1.13-1+deb13u1 | 1 HIGH |

Nothing here did anything wrong. `python:3.14.7-slim` is pinned, and a pinned
tag freezes the OS packages at whatever shipped the day that tag was last
rebuilt. Debian publishes security updates continuously in between. Without an
upgrade step, the image is *reproducibly vulnerable* — the build is
deterministic and the determinism is the problem.

### Why not pin the fixed versions instead

The reproducible-looking alternative is
`apt-get install gzip=1.13-1+deb13u1 libpcre2-8-0=10.46-1~deb13u2 …`. It fails
for a structural reason: **Debian's archive carries only the current version of
each package.** The moment `+deb13u2` supersedes `+deb13u1`, the pin stops
resolving and the build breaks — so the pin does not hold a version, it schedules
an outage for the day of the next security fix. Holding it would require a
snapshot mirror, which is a lot of infrastructure to buy the ability to ship
known-vulnerable packages on purpose.

### What is actually being pinned

Not a set of versions — a policy: **this image ships the current security state
of the Debian release its base image names.** The base tag is still pinned, so
the release, the Python version and the package set are all fixed; what floats is
the patch level within that release, in the one direction Debian guarantees is
ABI-compatible. Renovate moves the base tag itself.

The reproducibility that is lost was already partial. `PIPELINE-NOTES.md` records
that base images are pinned to tags and not digests, so a re-pushed tag would
already change the image underneath a rebuild.

*Since #81 the base images are pinned by digest, so that last argument is
historical. The `apk upgrade` step still moves packages underneath a rebuild.*

### The scope of the exception

Runtime stage only. The builder stage is not upgraded and does not need to be —
it is not shipped and not scanned, and compiling against the older headers and
running against the newer libraries is the safe direction of that skew, not the
dangerous one.

This does not make the image CVE-free. It closes the window between Debian
publishing a fix and the base image being rebuilt, which is where all twelve of
these lived. A CVE Debian has not yet fixed is still a CVE in this image, and
`ignore-unfixed: true` in the Trivy workflow means the scan will not fail the
build for it — that is the deliberate position (D-36), not an oversight.

---

## D-40 — The evidence directory is deleted; the tests are the evidence

This supersedes the part of D-37 that made `COMPLIANCE.md` an exhaustive ledger,
and it removes `docs/security/evidence/` entirely — seven megabytes across
seventy-five files, against an application whose own source is under one.

### The question that ended it

"Evidence for whom?" Every audience was checked and none of them wanted it:

- **The maintainer** already knows what they built. A Trivy report from last
  Tuesday tells them nothing they would act on.
- **A self-hoster** wants to know how to run this safely. Seventeen thousand
  lines of JSON describing an image that no longer exists is not that.
- **An auditor** does not trust self-reported evidence, which is the whole point
  of being an auditor. Handed a committed `candidate-trivy.json`, they run Trivy
  themselves. A stored scan is at best a claim about what somebody once saw.

So the directory answered a question nobody had asked, and it cost every reader
of the repository attention that the ledger and the tests deserved.

### What was actually in there

| Class | Size | Why it went |
|---|---|---|
| Scanner output — Trivy, Grype, SBOMs, CodeQL SARIF, Bandit, Semgrep, Gitleaks | ~6 MB | Re-runnable, and CI already uploads SARIF to the Security tab and SBOMs as build artifacts. Committed copies were duplication that went stale on the next commit. |
| Snapshots of GitHub's own alert API | ~1 MB | GitHub is the authority on GitHub's alerts. Query it. |
| Run logs — "453 passed", `make lint` output, gate transcripts | ~80 KB | A green check on a commit is verifiable by anyone. A text file claiming one is not. |
| Probe transcripts — proxy headers, reproduced before-states | ~10 KB | The conclusions are what matter, and they live in the Caddyfile comments and in tests that fail if the behaviour changes. |
| `verification.json`'s `source_hashes` | 44 KB, 71% of the file | A SHA-256 of every source file, written as 140 arrays of integers. That is a commit SHA, reimplemented badly. |
| `alerts.json`'s scanner mirror | ~1 MB, 576 of 601 rows | 312 rows shared the same three sentences verbatim. It was a scanner report transcribed into JSON, frozen against one advisory database. One row now records the published image's dependency posture and tells you to scan it yourself. |
| `asvs-4.0.3.json` + `COMPLIANCE.md` | ~344 KB | A second ledger against a superseded standard, 81% of it never assessed. |

### The rule that made it worse

A previous pass added a validator check requiring every file in that directory
to be cited by something. Faced with thirty-seven orphans, the response was to
invent citations for twenty-five of them so they would pass — optimising for
"no orphans" instead of asking whether the files should exist. A rule that can
be satisfied by writing more bookkeeping is a rule that will be.

### What is kept, and why each survives

- **`asvs-5.0.0.json`** — the analysis. One row per requirement, with a status,
  the reasoning, how to verify it, and the code or test that demonstrates it.
- **`findings.json`** — twenty-two rows that carry an argument, sixteen of them
  open. Each names a residual risk somebody has to accept or close.
- **`POLICIES.md`** — the policies several requirements ask for by name. Read by
  people, and pointed at by the rows that depend on them.
- **`README.md`** — how to re-run every check yourself. The method outlives the
  output, and is the only thing a sceptical reader can use.
- **`REMEDIATION.md`** — a work queue with acceptance criteria. Forward-looking.
- **The test suite.** This is the real answer to "evidence for whom": a test
  fails when the control is removed, it runs on anyone's machine, and it needs
  no trust in whoever wrote it. Archived output has none of those properties.

### The published test count went with it

`COMPLIANCE.md` §6 published the suite's size, a check enforced that exactly one
file did so, and a pytest collection hook failed the run when it drifted. The
control was added because four files once claimed four different numbers — a
real problem with the wrong fix. Guarding a number in prose means every commit
that adds a test also edits a document; closing out ASVS Level 1 and 2 paid that
tax eight times in one sitting. `make test` prints the count, and the ledger
names the test behind each control, which is the link that was ever worth
checking.

---

## D-41 — Seven ASVS 4.0.3 issues, closed against the official migration mapping

Filed against the retired `COMPLIANCE.md` (D-40), seven open issues cited
ASVS 4.0.3 clauses by number: 2.2.3, 2.5.5, 2.4.5, 6.4.2, 11.1.8, 14.2.6, 8.3.6.
None has a row in `asvs-5.0.0.json`, and a first pass concluded all seven were
simply dropped in 5.0.0 — the `migration` field this ledger already records for
every carried-forward requirement (`MOVED FROM`, `SPLIT FROM`, `MERGED FROM`,
`COVERS`) has no entry for any of the seven. That conclusion was reached from
absence of evidence in our *own* file, which is the same mistake D-36 already
made once: reasoning about the standard from memory — or here, from an
internally-built index of it — instead of the standard itself.

OWASP publishes the actual mapping, machine-readable, at
`github.com/OWASP/ASVS` → `5.0/mappings/mapping_v4.0.3_to_v5.0.0.yml`. Fetched
and checked directly (`gh api repos/OWASP/ASVS/contents/...` against `master`),
it gives a different, more precise answer for four of the seven: they were not
deleted, they moved, and this ledger's own migration tags were just never
backfilled for the ones whose destination fell outside L1/L2 and so never
needed a row here.

**Deleted outright — no ASVS 5.0.0 successor at any level:**

| 4.0.3 | Issue | Official disposition |
|---|---|---|
| 11.1.8 (configurable alerting on automated attacks) | #14 | `DELETED, NOT IN SCOPE` |
| 2.4.5 (pepper / secret-salt iteration) | #16 | `DELETED, INCORRECT` |
| 8.3.6 (overwrite sensitive data in memory) | #19 | `DELETED, NOT PRACTICAL` |

8.3.6 was deleted for the same reason the issue itself gave: "CPython strings
cannot be reliably zeroed." OWASP's working group evidently agreed that asking
for this at L1/L2, in general, was the wrong requirement.

**Moved to Level 3 — out of this ledger's scope, not out of the standard:**

| 4.0.3 | Issue | Official disposition | New ID(s) | Level |
|---|---|---|---|---|
| 2.2.3 (notify on auth-detail change) | #9 | `MODIFIED, MOVED TO 6.3.7, SPLIT TO 6.3.5` | 6.3.5, 6.3.7 | 3 |
| 2.5.5 (notify on factor change) | #10 | `DELETED, COVERED BY 6.3.7` | 6.3.7 | 3 |
| 6.4.2 (key material in an isolated module) | #17 | `MOVED TO 13.3.3` | 13.3.3 | 3 |
| 14.2.6 (sandbox third-party libraries) | #18 | `SPLIT TO 15.1.4, 15.2.5` | 15.1.4, 15.2.5 | 3 |

`tools/asvs/5.0.0.csv`, the vendored official 5.0.0 requirement list, confirms
all four target IDs are `L` = 3. `SUMMARY.md`'s table is exhaustive for L1
(70/70) and L2 (183/183) and deliberately not for L3 — see "selected L3", five
rows kept because each was directly relevant to a merged L1/L2 predecessor
(6.3.3 among them, which is how 2.3.2 closed — see D-36). These four don't meet
that bar: nothing about the underlying ask changed when the level did, and the
project has never claimed L3. No new rows go into `asvs-5.0.0.json`; the
ledger's L1/L2 completeness is unaffected, because these clauses no longer have
an L1/L2 form for it to be incomplete about.

6.4.2's move is worth stating precisely, because it is easy to misread: it did
not merge into the already-open `v5.0.0-13.3.1` (secrets management solution,
L2, Compensating, tracked as `CONTROL-13.3.1`). 13.3.1 stays open on its own
merits and is a different, adjacent requirement — an operator-run secrets vault
would help satisfy both, but closing one does not close the other, and 13.3.1
is not touched by this entry.

**Verification:** `gh api repos/OWASP/ASVS/contents/5.0/mappings/mapping_v4.0.3_to_v5.0.0.yml`
against `master`, decoded, and checked for the seven IDs above; `tools/asvs/5.0.0.csv`
for the four L3 levels. Re-run both if OWASP revises the mapping.

---

## D-42 — Internal TLS: caddy->web, web->db, web->cache

Three hops were plaintext behind a network-isolation argument (`CONTROL-12.3.1`,
`12.3.3`, `12.3.4` — issues #11, #12, #13): Caddy to the application, the
application to Postgres, the application to Redis. All three now run TLS,
verified against one internal CA `make init` generates alongside the existing
password secrets.

**A second CA, not Caddy's own.** Caddy already runs an internal CA for the
edge (`make trust-cert`), but that CA exists to issue a certificate for
`DOOM_DOMAIN` to browsers - a different audience with a different lifecycle.
Reusing it for db/cache/web would mean every internal client trusts whatever
Caddy's ACME-adjacent machinery decides to issue, for a purpose that machinery
was never written for. A CA scoped to exactly three server certificates,
generated by the same `openssl` idiom the rest of `make init` already uses, is
smaller and easier to reason about than making the edge CA do double duty.

**Postgres refused the key file every other secret's mount pattern uses.**
Every secret in this stack is a host-owned, world-readable (0444) file - see
`make init`'s own comment on why. Postgres refuses that outright for
`ssl_key_file`: *"private key file ... must be owned by the database user or
root"*, checked and confirmed by testing rather than assumed. Redis and
gunicorn's TLS stacks do not perform this check; only Postgres does. The fix
is `db/entrypoint.sh`, which runs before the official entrypoint (as root,
this image's unchanged default) and copies the mounted key into a path it
creates itself - which makes the copy postgres-owned - before anything
postgres-related starts. The alternative, loosening the file's permissions
further, does not exist: 0444 is already as loose as a file gets, and
postgres's check is about the *owner*, not the mode. Redis and web needed no
equivalent workaround.

**No client certificates.** These three hops authenticate the client the way
they already did - a database role's password, Redis's `requirepass`, Caddy's
network position as the only thing on `proxy` - and TLS adds encryption and
*server* authentication on top. Full mutual TLS would additionally prove the
client's identity by certificate, which none of 12.3.1/12.3.3/12.3.4 asks for
and which `CONTROL-13.2.1` (backend authentication on static passwords,
still open) is the honest place to track as future work now that a TLS
channel exists to present a client certificate on.

**`hostssl`, not `host`.** Postgres's default `pg_hba.conf` permits the
catch-all network rule to authenticate over either plaintext or TLS - a
client that does not ask for TLS gets plaintext, silently. `db/init/00-hba.sh`
rewrites that one rule to `hostssl`, which refuses a connection outright
rather than merely accepting an encrypted one; every other rule initdb wrote
(local and loopback trust, used only by tooling running inside the same
container) is left untouched. Redis's equivalent is `port 0` in the generated
`redis.conf` - the plaintext listener does not exist to fall back to at all,
which is a stronger statement than "refuses" for a listener with no
authentication step to refuse at.

**`make verify-internal-tls`** (`tools/verify_internal_tls.py`) is the
reproducible half: it proves both directions from a running stack - web
reaches db and cache over verify-full TLS, and each refuses a plaintext
connection; a plaintext request to web:8000 also gets no reply, and an
HTTPS one verifying against the internal CA succeeds. Verified against a
real stack during development, not asserted: a wrong CA was confirmed refused
by hand for all three hops before this was written down as Met.

---

## D-43 — clamav's own image: never scanned until now, and two findings VEXed rather than chased

Neither `sbom-scanning.yml` nor `trivy-image-scanning.yaml` had `clamav/**` in
their trigger paths, and independent of that, neither workflow ever built
`clamav/Dockerfile` at all - both only ever built `./app`. clamav's Alpine
base and its own package set had zero CI vulnerability-scanning coverage
since the container was added in 211f28d, on any trigger, including the
weekly cron. Both workflows now build and scan both images, in the same job
(not a matrix - a matrix renames the job to `sbom-scan (app)` / `sbom-scan
(clamav)`, which stops matching the literal `sbom-scan` required-check
context in the `main` branch ruleset). Each image's gate step uses
`continue-on-error` so a finding in one doesn't skip building or scanning the
other; a final step combines both outcomes and is what actually fails the
job.

### What turning the scanner on found

Twelve HIGH-severity CVEs against the pinned `clamav=1.4.4-r0` /
`clamav-daemon=1.4.4-r0` (Alpine 3.23's only available version - `apk policy`
confirmed nothing newer existed in that release): CVE-2026-20213, -20214,
-20215, -20216, -20217, -20243, -20244, -20339, -20345, -20346, -20347 and
-20348. Cross-checked against ClamAV's own published changelogs, not assumed
from the CVE numbers: 1.4.5 fixes the first seven, 1.4.6 the remaining five.
Alpine's `v3.24` and `edge` branches both package `clamav-daemon 1.4.6-r0`
already, and `alpine:3.24` publishes a multi-arch manifest including
`arm64` - the reason this Dockerfile avoids the official `clamav/clamav`
image in the first place, so the bump doesn't reopen that problem. The base
image and the two package pins moved together; a rebuild and rescan (grype
0.118.0, matching CI's pin, against both an `arm64` and a cross-built
`amd64` image - the SBOM's package PURLs, and therefore what a VEX statement
has to name, differ by architecture) confirmed all twelve gone.

### The two that are left, and why neither got a rebuild

**CVE-2016-1405 is a false positive with no version to fix.** grype's own
match data reads `"versionConstraint": "none (unknown)"` - NVD's CPE record
for this 2016 advisory carries no version bound at all, so it matches every
ClamAV version that has ever existed, including current upstream 1.5.4. No
package bump clears it. The advisory itself describes a denial of service in
Cisco's AMP integration on ESA/WSA appliances circa 2016 ("crafted document"
causing "AMP process restart"), an integration this image does not contain.

**CVE-2026-85091 (zlib) is the same CVE `app/Dockerfile` already patches -
but the call graph doesn't reach it here.** The published NVD description
names the exact trigger: `gz_vacate()`, reached only through
`gzwrite()`/`gzprintf()`/`gzvprintf()` while using a non-blocking,
caller-managed output buffer after a write stall. Rather than assume that
away, ClamAV 1.4.6's source was cloned and grepped for every call to that
function family across the whole tree. There is exactly one caller anywhere:
`tar_addfile()` in `common/tar.c`, a "minimalistic tar archiver for sigtool
and freshclam." Its own two callers are `sigtool/sigtool.c` (a standalone
CLI tool, not installed in this image - the Dockerfile only `apk add`s
`clamav` and `clamav-daemon`) and `libfreshclam/libfreshclam_internal.c`,
where freshclam tars up its **own** local database files (`COPYING`, its own
config, its own signature files) when acting as a mirror - never
attacker-supplied bytes, and never through clamd's scan path. That one
caller also uses plain blocking `gzwrite()`, not the non-blocking pattern the
CVE requires. Separately, the application's own upload allowlist
(`app/doom/security/uploads.py`) rejects archives before the AV scan step
ever runs, on magic-byte-sniffed content type - so even the narrower question
of "can a user hand clamd a file that makes it write a gzip archive" doesn't
arise. Between the two, this is a source-traced dead end, not a probabilistic
argument: the vulnerable function is not reachable from anything this
container does with data it did not generate itself.

**Why this isn't the zlib-VEX pattern app/Dockerfile already has.** That
pattern exists because the vulnerable code path *is* reachable there, and the
fix is a verified upstream-patched build swapped in at the same version
string - the VEX documents a patch, regenerated per build from that build's
own SBOM. Here there is no patch, because there is nothing to patch around: the
call graph itself never reaches the vulnerable function. `clamav/clamav-vex.json`
is committed as a static file rather than generated by a script for exactly
that reason - the judgment doesn't depend on any per-build artifact, and
regenerating it on every build would only add ceremony around a fact that
doesn't change between builds of the same ClamAV version.

### Honest limits

The call-graph trace is against ClamAV 1.4.6's source as published; a future
release could add a caller of the `gzwrite` family that this analysis did not
see, which is why the VEX's own `action_statement` says to re-run it before
renewing the statement on a version bump. `clamav-vex.json` is scoped to
exact package PURLs including the Alpine release and architecture
qualifiers, so a future Alpine or ClamAV bump will surface as a fresh,
unignored finding rather than silently keep matching - the same fail-closed
property `generate_runtime_vex.py` has for the app image, achieved here by
hand instead of by a script because nothing here needs recomputing per build.

Verified: `docker build --no-cache` against both the `arm64` (native) and a
QEMU-emulated `amd64` platform, `syft`/`grype` regenerated against each, and
`grype --vex clamav/clamav-vex.json` confirmed to drop both findings and
exit 0 - and, separately, confirmed to fail loudly rather than silently pass
when pointed at a nonexistent VEX file, so a passing run here means the file
was actually read.

## D-44 — Accepting twelve open findings to publish v0.2.0, including three previously refused

`tools/security_assessment.py --release --publish` does not read prose - it
requires every open finding whose residual risk is not critical/high/unknown
to carry a matching entry in `exceptions.json`, all twelve or none. Three of
the twelve already carried a refusal in their own `rationale`:
`CONTROL-12.2.2` ("not accepted: no exception is approved"), `CONTROL-13.3.1`
("no exception is approved"), and `CONTROL-16.4.3` ("no exception is
approved"). Publishing v0.2.0 means reversing those three, not just
paperwork for the other nine, so each is recorded here rather than folded
into the same sentence as the rest.

### The three reversed

**CONTROL-12.2.2 — no public CA on the reviewed (localhost) deployment.**
The refusal was written against a reading of "no exception is approved" as
"this gap has no mitigation." It has one, and it already ships: Caddy
supports two other routes to a real, publicly trusted certificate without
any image change - front it with an existing TLS-terminating reverse proxy
(route A), or mount a certificate this deployment did not issue (route B) -
both documented in `caddy/conf.d/README.md`. `localhost` is the *reviewed
deployment's own choice*, not a ceiling this image imposes. Accepted for
this release on that basis: the capability the requirement asks for exists
and is exercised by an operator who needs it; the reviewed deployment simply
isn't one. Reassessment trigger: at the first non-local deployment, confirm
route A or B is actually configured, not merely documented as available -
`docs/security/HOSTED-READINESS.md` is where that confirmation belongs.

**CONTROL-13.3.1 — no secrets vault.** Storage and access control are
already covered (`make verify-secrets`); what a vault adds - managed
rotation, destruction and an audit trail - has no code in this repository
yet, and the original refusal stands on that absence alone. Accepted for
this release because that work is planned for a future release rather than
indefinitely deferred; the exception is a bridge to that release, not a
verdict that the gap is fine. Reassessment trigger: closes when the
secrets-manager integration ships; otherwise revisit no later than expiry.

**CONTROL-16.4.3 — no off-host log shipping or alerting.** Same shape as
13.3.1: the gap is real, the mitigation is a planned future release (a log
driver or sidecar shipping to a separate system, with alerting), and the
exception exists to cover the distance between this release and that one.
Reassessment trigger: closes when log shipping ships; otherwise revisit no
later than expiry.

### The other nine

`CONTROL-1.3.6`, `CONTROL-6.4.3`, `CONTROL-7.5.3`, `CONTROL-8.3.2`,
`CONTROL-13.2.1`, `CONTROL-14.2.8`, `CONTROL-16.2.2`, `CONTROL-16.4.2`, and
`DEP-release-0.1.0` never carried a refusal - each finding's own
`rationale`/`exploitability`/`remediation` already states the gap, why it's
bounded, and what would close it, and nothing here repeats that. Accepted as
written, at the severity/deadline table in `docs/security/POLICIES.md` §7:
medium residual risk gets 30 days, low gets 90. `DEP-release-0.1.0` is the
one with a deadline that is almost certainly moot before it arrives - its
own remediation is "the candidate that supersedes this image ... [is] Publish
it," which is this exact release. Reassessment trigger for it: as soon as
this v0.2.0 image is confirmed published, re-run the ledger, mark it closed
against the new image's own SBOM/scan rather than renewing the exception.

### Owner and approval

Single-maintainer project: owner and approver are both `crow50` on every
exception this decision creates. `docs/security/RELEASE-ASSESSMENT.md`
already says what this is - "the maintainer's own assessment" - and a
self-issued exception is that same posture applied to the release gate
rather than a separate authority appearing from nowhere.

### The reviewed candidate

`docs/security/release-candidate.json` records the image this release
promotes, rather than rebuilding one: `ghcr.io/crow50/doom-organizer` at
manifest digest `sha256:ed1063ad8c8193a824c7e88e6fa70a6eeab042fbea038dc90ed435d4541ed775`,
image id `sha256:734d968c462934dc211cf64dfa1d6e13ee5927197360174aeed7a1d23e858104`.
Built by the `main`-branch run of `build-and-push-container.yml` at commit
`e779c2b33cb7851e8d4e4c66cd30215c6c052936` (the version-bump merge), which
already passed every scan gate (Trivy, Grype, SBOM, Bandit, Semgrep,
gitleaks, CodeQL) before that commit reached `main`. Identity checked two
ways after pulling by digest: the image's own
`org.opencontainers.image.revision` label reads that same commit SHA, and
`doom/__init__.py` inside the image reads `__version__ = "0.2.0"`. The
`Promote reviewed release image` step in `build-and-push-container.yml`
re-checks the image id itself before adding the release tags, so a wrong
digest recorded here fails loudly rather than silently promoting the wrong
image.

### Addendum — `v0.2.0` turned out to be undeletable, so `v0.2.1` publishes instead

The plan above assumed the `v0.2.0` tag could move to a new commit to carry
this decision and the JSON it produces - the tagged tree is what
`tools/security_assessment.py` reads, and none of this existed at `e779c2b`.
It can't: the repo's own `tags` ruleset refuses tag deletion (`GH013: Cannot
delete this tag`), discovered when the delete-and-recreate was actually
attempted. That rule is doing exactly what a tag-immutability rule is for,
and working around it was never on the table.

`v0.2.0` stays at `e779c2b` permanently, as a source-only marker that never
published an image - the distinction `RELEASE-ASSESSMENT.md` already draws
between "candidate" and "published release" turned out to apply to the tag
itself, not just the underlying image. `v0.2.1` (commit
`07987e7e62df27e86f22aa48bf0041fd2a46f589`, a `__version__`-only bump) is the
tag that carries this decision and actually publishes: manifest digest
`sha256:b15543cede998c170d12aec365d0538fecf5ea001f88e4893062d7dc17d0a017`,
image id `sha256:ec549457015749e65bd299c35e924ea0115fdc52ee7883aac90aa354f43896ce`,
identity-checked the same two ways (revision label, `__version__` inside the
image) and recorded in `release-candidate.json`. Every finding, exception and
reassessment trigger above is unchanged; only the publishing tag is not the
one first assumed.

---

## D-45 — One module changes an Item's place or count

Six handlers in `blueprints/items.py` each open-coded the same sequence: set
`location_id` or `quantity`, add a `Movement`, call `record_audit`, commit.
Three paths that relocate an Item wrote no Movement at all (a return, a
Location delete, `seed`), `edit` changed a count with a read-modify-write
that D-18 says not to do, and nothing stopped `adjust` or `edit` from taking
`quantity` below what D-29's open Checkouts had signed out. A Movement's
`reason` was a free string that the timeline could not read, so a first
Filing rendered as "Movement recorded".

`doom/movements.py` is now the only code that changes where an Item is or how
many there are, including its first appearance. Entry points are named verbs
(`capture`, `relocate`, `adjust`, `set_count`, `unfile_all`) plus the read
`recent_destinations`. Callers pass ids and an actor id, never `current_user`.

**A typed `kind`, derived where it can be.** `movements.kind` is a closed set
(captured, created, filed, moved, unfiled, returned, adjusted, corrected);
`reason` stays as the free-text note. `relocate` derives filed, moved or
unfiled from the two Locations, so a wrong kind is unrepresentable. Callers
state intent only for what cannot be derived. A change of both Location and
count is two Movements, because a Movement is one change of Location *or*
count (`CONTEXT.md`). Put-away is not in the vocabulary until it exists.

**Every count change takes the row lock — D-18 is amended.** D-18's
`SET quantity = quantity + :delta` still does the arithmetic, but it no longer
stands alone. The floor ("not below the open-Checkout sum") spans two tables,
which is the shape D-29 says needs `SELECT ... FOR UPDATE`. An atomic `UPDATE`
with the sum in a subquery was rejected: after waiting on the row lock it can
evaluate the subquery against a snapshot that predates the Checkout that was
just committed. One mechanism for every count change is simpler than two that
have to agree.

**An audit failure aborts the change.** `record_audit` used to catch every
exception and roll back the caller's session, which discarded the Item and
Movement rows and left the view flashing success. The module calls it in
strict mode: the failure propagates, nothing is committed, the request fails.
The paired Movement and audit row exist together or not at all, which is what
D-33's "provable history" has to mean. Other callers keep today's behaviour
until that is decided for them.

**Deleting a Location leaves a trace.** The FKs make the subtree vanish and
every Item in it an Unfiled Item. `unfile_all` runs first and writes one
`unfiled` Movement per Item, with the deleted path in the note, because
`from_location_id` is `ON DELETE SET NULL` and will not remember it. The caller
supplies the affected ids (it already computes them); the module has no
dependency on the Location tree.

**The denial audit survives.** Ownership of the Item and the destination is
checked inside the module, and a miss raises one `MovementRefused` with the
same answer as "not found" (D-06). The `access_denied` row that
`get_owned_or_404` writes (ASVS 1.4.4) is kept, written through its own
short-lived session so it persists without committing whatever the caller has
pending. One edge is accepted: if the caller already wrote an audit row in the
same transaction it holds the chain's advisory lock, and the denial's own
session would wait on a caller that is waiting on it. The wait is capped at
1.5 s, after which the denial row is dropped with a log line and the refusal
still happens. Every view calls the module before writing its own audit row, so
this is a guard, not a path.

**Rejected:**
- *One `apply(actor, change)` entry point.* Fewer entry points, but the
  interface moves into a wide record with a "leave the Location alone vs
  unfile" sentinel and field combinations that are illegal at runtime.
- *A `Ledger` object with a per-kind behaviour table and batch recording.*
  Pays now for Put-away, which does not exist. Plain tables beside the enum
  (which kinds put an Item into a Location, timeline labels, audit actions)
  give the timeline, the audit trail and the Recent destinations one
  vocabulary. Batching waits for the first multi-Item caller.
- *Backfilling `kind` on existing rows.* D-38 applies: the baseline is
  regenerated and the development and demo database is recreated.

**What the timeline reads.** D-28's merge of three ledgers is unchanged;
`timeline.py` now takes its Movement summaries and Location "moved in / moved
out / count adjusted" wording from `kind` instead of inferring them from the
two Locations. Recent destinations count only Movements that put an Item into
a Location, so adjusting a count no longer promotes a bin to "Recent".

---

**Amended by D-74 (27 Dec 2026).** Audit labels moved from a table beside the action names into the `AuditAction` enum, which holds each stored value and its label together. This does not reopen the decision above: it is a name registry with wording, not a per-kind behaviour table (which Item kinds put an Item into a Location is still plain code beside `movements.Kind`), and it serves the same reason, one vocabulary for the timeline, the audit trail and the filters. See D-74.

## D-46 — One CI workflow, one image build, and a dependency flow that moves together

`main` was red for about two weeks before #172, for three unrelated reasons (an
exact `clamav=` pin, exact `curl=`/`ca-certificates=` pins, an expired ledger
exception), and the pipeline around that had grown wasteful: every commit on a
pull-request branch ran the image jobs twice (once for `push`, once for
`pull_request`; the concurrency group is keyed on `github.ref`, which differs
between the two events, so they never cancelled each other), the same two
images were built three times per commit (`test`, `sbom-scan`, `trivy-scan`),
and two dependency bots were opening overlapping pull requests. Priorities, in
order: stop `main` going red from rot, stop duplicated work, then time to green.

**One `ci.yml`.** `lint-and-compile`, `test`, `build-images`, `sbom-scan` and
`trivy-scan` are one workflow, on `pull_request`, `main`, one weekly cron
(Mondays 06:00 UTC, where the two scans had 06:00 and 06:30) and manual runs.
It has to be one file: an artifact cannot be handed between workflow files.

**The cheap scans stay in their own files.** Semgrep, gitleaks, bandit,
hadolint and pip-audit keep their `push` triggers, so a branch with no pull
request is still scanned (the reason `semgrep.yml` runs on every push). Folding
them into `ci.yml` would have meant skipping the image jobs on branch pushes,
and a skipped job leaves a second check run under the same name beside the real
`pull_request` one. A required check must not have two outcomes to choose from.

**Build once, scan the same bytes.** `build-images` builds the app and clamav
images once, with no layer cache (a cached `apk upgrade` layer would hide the
fresh OS patches the scan exists to find, the point of D-39), and uploads them
as a one-day artifact with their image IDs. `sbom-scan` and `trivy-scan` download
it with `gh run download` rather than `actions/download-artifact`, because every
action here is pinned to a commit SHA and that one has no pin to copy; they
load it and refuse to scan if a loaded image's ID differs from the recorded one.

**`sbom-scan` stays the one required check, and still always reports.** When
the diff touches no image input it passes saying so. When it does, `sbom-scan`
fails unless `build-images` succeeded: a job whose `needs` failed would be
skipped, and a skipped required check is not a failed one. `trivy-scan` stays
advisory. The scan policy is untouched: both gates run without ignoring unfixed
findings (`POLICIES.md` section 7), and the ruleset was not changed.

**Exact `apk` pins stay, and Renovate owns them.** They are ARGs with a
`# renovate:` comment, matched by a regex custom manager against the repology
datasource (`versioning=loose`, which orders Alpine revisions correctly; Renovate
has no `apk` scheme). They get one PR, opened at any time and without the
release-age wait, because a stale pin breaks the build on any day, and Renovate
merges it itself when every check is green. Native auto-merge is off on purpose:
it waits only for the required checks, and `test` and `trivy-scan` are not
required. Dropping the pins was rejected because it trades a loud failure for a
quiet drift that the weekly scan would only report afterwards.

**One weekly train, one majors PR, Renovate only.** Every non-major update
(docker tags and digests, GitHub Actions) arrives in one weekly PR and every
major in one more, so a red check on the majors PR points at the major. The
Python lockfile keeps its own lock-file-maintenance PR (Renovate cannot group
those), and the anchore pair keeps its own group so syft and grype still move
together. Dependabot version updates are turned off in repository settings;
its security alerts stay on.

**CI follows the image's Python.** `.python-version` (3.15) drives the tooling
Python, so there is one place to move. The lockfile drift filter now ignores
indented comments (`^[[:space:]]*#`): `pip-compile` under 3.15 adds an indented
`#   psycopg` annotation, which is what failed Renovate's #149.

**The Redis health check dials `cache`.** The cache certificate is issued for
`DNS:cache` only, and the health check ran `redis-cli` with no `-h`, so it
connected to `127.0.0.1`. Redis 8.12.0 fails that with "bad certificate"; 8.10.1
did not. The fix passes in CI. The cause (8.12's `redis-cli` verifying the
hostname) is inferred, not read from the release notes.

**What this does not do.** `test` still builds its own images through
`make build`; sharing the build with it needs Makefile and compose changes. The
`db` image (postgres plus `entrypoint.sh`) is built by neither scan. Adding
`test` and `lint-and-compile` to the required checks is the maintainer's
decision and should wait until the job names here have settled. Unproven until
Renovate's first run: the repology lookup for Alpine package names, and how it
treats GitHub's queued or neutral code-scanning checks when judging a PR green.

## D-47 — Thumbnails get their own rate limit

`files.thumbnail` is limited to 5000 requests an hour per address, not the
600-an-hour default (#124). A list page asks for up to 200 thumbnails, and
authenticated responses are `no-store`, so every view fetched them all again:
photos stopped loading on the fourth view.

**Rejected: exempting the route.** It is authenticated and cheap, but a route
with no limit at all is a bigger departure than the problem needs.

**Rejected: short private caching for thumbnails.** It would be the first
exception to `no-store` on anything a signed-in user sees, on a dataset that
maps physical property.

**What this does not do.** The count is still per address, so a household or an
office shares it: 5000 is 25 views of a full list page in an hour between them.

## D-48 — The timezone preference is applied, to display and to due dates only

The profile form offered a timezone "used to show timestamps in your local time"
and saved it, and nothing read it (#129). It is now used in two places and
nowhere else.

**Display.** The `local_time` Jinja filter (`doom/localtime.py`) formats a stored
UTC instant in the signed-in user's zone: the item and location history, open
checkouts, the NFC tag list, the profile page and the activity feed. A user with
no timezone, a zone name this machine's tz database does not know, or no
signed-in user gets UTC. The activity feed's column header and the profile's
"last sign-in" name the zone they are showing.

**Due dates.** A checkout's due date is the end of that day in the checking-out
user's zone. It was 23:59:59 UTC, so for anyone west of Greenwich the item was
"overdue" on the evening of the day it was due.

**Stays UTC.** Every stored value, the hash-chained audit trail and the CSV
export (`timestamp_utc`). Display moves; evidence does not.

**What this does not do.**
- A due date is stored as an instant. Changing the preference later does not move
  existing ones, so the "due" day shown for an old one can change by a day when
  the zone does. Checkouts created before this change carry 23:59:59 UTC and show
  the day after the one typed for anyone east of UTC, and become overdue at that
  UTC time rather than at the end of the local day.
- The "Unnamed · added 3 Jan" label an unnamed item gets (`Item.display_name`)
  still uses the UTC day, deliberately. Deleting an item writes that label into
  the audit trail as the event's detail, and the audit trail stays in UTC; a
  label that changed with the reader's zone would put a zone-dependent date into
  a hash-chained row. It is also built inside the model, where there is no
  request.
- The upper bound on a due date (`CHECKOUT_MAX_DAYS`, in `forms.py`) is still
  measured from the server's own `date.today()`. It guards against a typo of
  years, not days, so a few hours either way does not matter.
- The overdue badge compares instants, so it is right in any zone. There is no
  scheduled job that acts on overdue items, so nothing else needed the zone.

## D-49 — Some Scorecard rows stay low

OpenSSF Scorecard (#98) scores how the repository is run. Several of its rows
assume more than one maintainer. They are left low rather than satisfied in form
only: the score is a supply-chain hygiene signal, not a certification, and a row
moved by a gesture would say something untrue.

| Row | Why it stays |
|---|---|
| Code-Review | Nobody else can approve a change |
| Contributors | There is one maintainer |
| Branch-Protection: required approvers, stale-review dismissal, last-push approval, code-owner review | Requiring an approval nobody can give blocks every merge |

A bot or a second account that approves to move the number is rejected for the
same reason.

**Not chased, but not refused either.** Fuzzing and CII-Best-Practices are
separate, optional work. Signed-Releases reads signatures or provenance attached
to GitHub release assets, so it starts scoring only if signing (#85) attaches
them there. It does not drive that design.

**What this does not cover.** The row for whether branch protection applies to
administrators is open. The `main` ruleset lets one account bypass it at any
time; limiting that to bypass through a pull request is a repository setting
only its admin can change.

**The workflow is advisory.** It is not a required check. It has no
`pull_request` trigger, so as a required check it would never report on a pull
request.

## D-50 — Private names are a setting, not a Caddyfile edit

An operator who reaches DOOM by a Tailscale or LAN name, with nothing public,
hit a wall: Caddy served only `DOOM_DOMAIN`, refused every other name at the TLS
handshake, and the one fix was to fork the Caddyfile. Two optional settings
replace that, both empty by default (`docs/PRIVATE-ACCESS.md`).

**`DOOM_EXTRA_HOSTS`.** Names Caddy also serves, each from its internal CA. They
sit in a site block of their own because `tls internal` is per block, and on the
main block it would take a public `DOOM_DOMAIN` off Let's Encrypt. Everything
else about a site (body limits, security headers, the proxy to the application)
is one snippet both blocks import, so the two cannot drift. The default is a
name under `.invalid`, because an empty site address does not parse and a
Caddyfile has no conditionals.

**`DOOM_TRUSTED_PROXIES`.** Names a proxy whose `X-Forwarded-For` Caddy believes.
Empty trusts nobody, which is what Caddy did before. It replaces advice in
`caddy/conf.d/README.md` that did not work: a `servers { trusted_proxies }` block
in `conf.d` collides with the Caddyfile's own `servers` block, and Caddy refuses
to start.

**Why a list of names and not "serve any Host".** The list is the allowlist for
T-14. A catch-all site would answer a Host header an attacker chose, with a
certificate minted for it on demand.

**What changed for current deployments.** Nothing they can see on HTTPS. On the
plain HTTP port a `Host` that is not served now gets an empty answer; Caddy's
automatic redirect, which sent any name somewhere (without the port, and with
`Server: Caddy`), is off, because every served name has an explicit redirect.

**What this does not do.**
- It does not make the application aware of the extra names. `PUBLIC_BASE_URL` is
  still one value, and label "back" links fall back to their default on any other
  name.
- A listed trusted proxy can write any client address. Too wide a range, or one
  clients can reach directly, makes the rate limit and the audit trail say what
  the client chose. The docs say so; nothing checks it.
- Caddy's HTTPS port stays published as before. Tailscale Serve is the way in for
  the tailnet, not the only one.
- A Tailscale container in the Compose file is not provided. It would tie the
  stack to one network product; the same two settings work with one.

---

## D-51 — Share links can expire; switching sharing off still keeps the link

A leaked share link worked until someone remembered to revoke it. Sharing now takes
an optional expiry (#74).

**What it is.** A choice on the label page, counted from the save: never, or 1, 7, 30,
90 or 365 days. The default is never, and saving the form without touching the choice
leaves whatever is set. It is stored as `share_expires_at` on locations and items;
`NULL` means no expiry, which is what every existing link keeps. Switching sharing off
clears it.

**Where it is enforced.** In `nodes.find_shared`, the one lookup that turns a token
into a page. A link at or past its time is a miss, so it answers the same 404 as an
unknown token, and a page a visitor already has open stops at its next request, because
the node is looked up again every time. The audit row says "unknown, revoked or expired",
and the response does not say which. The signed-in owner's own pages are unaffected.

**Why a list, not a date picker.** Nobody types a date on a phone, and a list has no
time zone to get wrong.

**NFC.** A tag holds the same URL as the label, so it expires with it. No separate
setting.

**Revoking: keep the link, or retire it.** The issue proposed rotating the token
whenever sharing is revoked, so an old URL could never come back. Doing that to every
switch-off would silently kill every printed label the first time someone paused
sharing, and the label page promises a printed label is permanent. So it is a choice on
the same form, off by default: switch sharing off and, if wanted, tick *Also retire this
link*. Ticked, the token and short code are replaced, so the old URL, and every label or
NFC tag carrying it, opens nothing even if sharing is switched on again; the audit row is
a token rotation with the detail "retired when sharing was switched off". It is refused
if sharing is left on in the same save, so a retire is never inferred. Unticked, a link
switched off and on again, or renewed after it expired, is the same URL, as before. The
separate rotate action, behind a confirmation, still retires a link while leaving sharing
on. Retire has no confirmation page of its own: ticking it is the confirmation, and the
form says what it does.

---

## D-52 — What is claimed about operator access, and how a lost key is recovered

**Status: Accepted, 2026-12-23** (#66). Nothing described here is built.

A deployment run for other people raises two questions the project had not answered: what
the documents may claim about who can read stored data, and what happens when a key is
lost. Until now the answer was "nothing is claimed", and that stands.

**What is claimed: no operator-access protection.** The documents claim none until a
protection above policy-only (no standing access, break-glass only, a customer-visible
access log) is built and verified, in the same way no ASVS level is claimed. "Operator-blind"
is a policy, not a guarantee. Until then a hosting operator is trusted with the data. The
four protections, weakest to strongest, are listed in the threat model.

**Key loss: keyslots plus a printed recovery kit, no escrow.** Once keys exist, a customer
can add several keyslots and print a recovery kit. The operator holds no recovery copy,
because a copy puts the operator back in the trust path, which defeats the point of having
keys. The cost is stated when a key is made: a customer who loses both the key and the kit
loses the data.

**Left open on purpose, each with what makes it work:**
- **Envelope encryption** (a per-tenant data key wrapped by a vault or KMS key) is accepted
  as a later option. It becomes work when the first deployment for another customer is
  committed. It would address the open ledger controls CONTROL-13.2.1 and 13.3.1; that
  mapping is not confirmed.
- **Customer-held keys** are a possible feature, not a promise, until a customer needs them.
- **The two backup-key statements that contradict each other** (#61) are reconciled when the
  key inventory is written. The recommended wording is that restoring needs the backup key.

**What this changes in the documents.** The threat model's asset A10, the hosting-operator
actor, boundary 10, threats T-49 and T-50, two rows of section 6 and residual risks 8 and 9
now say this. T-50 moves from Open to Planned. #72 (encrypted backups) no longer waits on
this decision; where the private backup key lives and who holds it is its own open question.

---

## D-53 - Migrations run automatically before the app starts, and a conflict keeps it down

**Status: Accepted, 2026-12-23, built 2026-12-24** (#41, #50). EJ's answers on #41: apply migrations
automatically, and on a breaking conflict "stay down, all three".

`make up` used to leave a schema-less database behind a web container that reported healthy, and the
operator had to know to run `make upgrade` next. Now a one-shot `migrate` service runs `flask db-deploy` on
every `up` and `web` has `depends_on: migrate: condition: service_completed_successfully`. If the
migration refuses, Compose does not start `web`, and `make up` prints what the service said.

**The admin credential boundary is unchanged (T-35, 6.4.1).** `migrate` is the only service on web's
image that holds the schema owner's password, as the mounted file `doom_postgres_password`, never in an
environment variable or a docker argv. `web` does not get that secret, and a test reads the rendered
Compose config to keep it that way. `migrate` signs in through `DB_CONNECT_USER` and
`DB_CONNECT_PASSWORD_FILE`, while `APP_DB_USER` still names the application role, because `flask
db-grants` revokes UPDATE and DELETE on `audit_log` from *that* role; reusing `APP_DB_*` for the admin
login, as #50 first suggested, would have revoked them from the schema owner.

**Three cases count as a breaking conflict; each exits non-zero and says which one it was:**
1. *A migration that fails part-way.* The migrations run in one transaction (Postgres DDL is
   transactional), so the database is rolled back and still at its old revision. The message says so.
2. *A database ahead of this build*, for example an older version started after a newer one ran. Detected
   by a revision in `alembic_version` that this build's migration files do not contain. Nothing is changed.
3. *A migration that would drop or rewrite data.* Judged before anything runs: the pending migrations are
   rendered to SQL with Alembic's offline mode and scanned for DROP TABLE, DROP COLUMN, DROP SCHEMA,
   TRUNCATE, DELETE, UPDATE and a column type change. The scan is deliberately over-cautious (a string
   literal containing one of those words also trips it). It does not apply to an empty database, which has
   nothing to lose. The operator accepts a case-3 migration on purpose: take `make backup`, then
   `make upgrade DOOM_ALLOW_DESTRUCTIVE_MIGRATION=1`.

**What "stays down" means.** Compose does not start `web` while `migrate` has failed. When the new build
changes `web`'s image or configuration, Compose has already stopped the old container to replace it, so
`web` is down; a refusal does not leave a half-migrated app serving. `make upgrade` stays as the explicit
re-run.

**Developer targets (#51).** `make migrate` and `make baseline` write a new migration file, which needs a
writable filesystem, so they run a developer-only `migrate-dev` service (profile `dev`, root, writable layer,
every capability still dropped) with the same mounted secret files. They no longer pass the admin DSN,
`SECRET_KEY` or the Redis password with `docker run -e`, and the known-leak list in
`tools/secret-env-allowlist.txt` is empty. Autogenerate reports the two full-text search indexes as changed
even on a database that was just migrated (Postgres prints the expression differently from the model), so
"`make migrate` finds no changes" is not yet a usable CI check.

**Consequence for restore.** `make up` now creates the (empty) schema, so a restore into a fresh install
needs `FORCE=1`, and the restore drill's "prove the database is empty" check reads the `users` and
`audit_log` tables instead of counting tables.
---

## D-54 - Registering signs you in

**Status: Accepted, 2026-12-23, built 2026-12-24** (#90). EJ's answer: "Yes, sign in".

After a successful registration the new user is signed in and lands in the app, instead of being sent
to the sign-in page to type the password they just chose. The old redirect had no recorded reason (it is
in the first commit, with no comment or decision), so this is a behaviour change, not a missing comment.

**The session is rotated, not extended.** Registration calls the same step sign-in uses, which discards
everything in the pre-registration session before writing the new identity. A session value planted
before the form was submitted does not survive (T-04), and a test pins it. The new session is recorded
server-side like any other, so it can be revoked and counts against the session cap.

**What does not change.** A taken username is still reported and signs nobody in (D-05). A new account
has no second factor, so there is no enrolment to skip today. If enrolment becomes mandatory at first
sign-in (#71), registration must land on it; if registration ever needs approval, an invite or email
verification, the automatic sign-in becomes conditional on it. The line that signs in carries a comment
saying so.

---

## D-55 - Workspaces: roles, who owns the data, and the inactivity lockout

**Status: Accepted, 2026-12-23** (#67). Foundation built 2026-12-24; the rest is not built. EJ's answers,
confirmed on #67 as "confirm 67".

1. **Roles: owner, manager, member, read-only.** What each may do is fixed by the route-by-role test matrix,
   deny by default, which is the next change and is not built. Children are ordinary members; there is no
   age-tiered model.
2. **The workspace owns the data.** A member leaving does not take the inventory with them: items and
   locations belong to the workspace, not to whoever created them. This moves ownership from `owner_id` on
   four tables to a workspace, in a later change. The migration puts every existing user in a personal
   workspace as its owner and moves no data.
3. **Inactivity lockout: a workspace setting, off by default, 90 days when switched on.** Offboarding stays
   an explicit admin action that revokes sessions immediately. A workspace owner can switch the lockout on;
   household accounts are not special-cased.

This sits inside the "a stack each" decision (D-60, #68): a workspace is the household or organisation one stack
serves, and no cross-customer row-level security is involved.

**What is built.** The `workspaces` and `workspace_members` tables, the role names as a database enum, the
two lockout settings with their defaults, and **the workspace owns the data**: `workspace_id` on locations,
items, attachments and NFC tags, every read scoped by it (the single `authz` helpers, movements, uploads,
the location tree and the NFC and account pages), and `owner_id` kept as "created by". Every user gets a
personal workspace from the model layer the moment the user exists, and a row made without a workspace is
filed under its creator's, so no creation path can forget either. The migration puts every existing row in
its creator's workspace. Each user is the only member of their own workspace, so **who can see what is
exactly as before**. The threat model's controls for roles stay **Planned** until the route-by-role matrix
passes.

Two things to know. A bulk `insert()` skips the model hook, so it must name the workspace (one test did).
And `owner_id` still has `ON DELETE CASCADE` to the user: deleting a user would delete what they created. No
route deletes users today; when one is built, `owner_id` must become nullable first so a leaving member does
not take the inventory with them.

The migration guard (D-53) learned one thing for this: an `UPDATE` whose every assigned column is guarded by
its own top-level `IS NULL` only fills empty cells, so it is additive and needs no confirmation.

**Still to build, in order:** the role checks and route-by-role matrix; inviting, offboarding and switching
between workspaces; the inactivity lockout itself; audit events carrying the workspace.

**Roles are enforced (2026-12-24, part 3).** `app/doom/security/roles.py` holds one table of every endpoint and the
permission it needs, and a request hook refuses before any view runs. Deny by default: a route that is not in the
table, or a method it does not list, is a 403, so a new route is unusable until someone classifies it, and a test
fails until they do. A role below the minimum gets 403 (not 404: the object is already visible to them, so there is
nothing to hide) and leaves a `permission_denied` audit row. What each role may do:

| Role | May |
|---|---|
| read-only | look at everything in the workspace |
| member | also create, edit, move, check out, upload, link, tag and capture |
| manager | also delete, and turn sharing on or rotate a share link (what leaves the workspace) |
| owner | also manage the workspace itself: members and settings (nothing to manage yet) |

The session may carry a workspace to act in, but it is only a request: it is checked against the memberships the
database holds, so a forged id falls back to the person's own workspace. `tests/test_roles.py` writes the expected
minimum role for every route and method by hand, apart from the table, so loosening one has to be done in both.
Still no way to give anyone a role other than owner of their own workspace: inviting, offboarding and switching are
next, then the inactivity lockout and audit events carrying the workspace.

**Members, invitations and offboarding (2026-12-24, part 4).** There is no email in DOOM, so a person is added by
**a single-use invitation code**: an owner picks a role (manager, member or read-only; never owner), confirms with
their password, and is shown a code **once**. Only its SHA-256 is stored (144 bits from the CSPRNG, so a fast hash is
enough), it expires after 7 days, and an owner can revoke it. The invitee signs in, pastes it under *Join a
workspace*, and gets exactly that role. Unknown, used, revoked and expired codes all give one answer, joining is rate
limited, and redeeming takes a row lock so two people cannot spend one code. Owners are made by promoting a member,
which asks for the password again.

**Removing a member ends their sessions straight away**, not when a cookie runs out, and keeps what they added: the
workspace owns the inventory. A workspace always keeps at least one owner: the last owner cannot be demoted, removed
or leave. Anyone can leave a workspace they are in, and a person who belongs to several chooses which one they are
acting in; the choice is only a request and is checked against the memberships in the database. Members and
invitations are looked up inside the workspace being acted in, so an id from another workspace is a 404.

Still to build: the inactivity lockout itself (a setting, off by default, 90 days when on) and audit events that carry
the workspace. Not done on purpose: the page does not hide buttons by role beyond the member-management ones, because
every refusal is enforced on the server; a read-only member may still see a button that answers 403.

**The inactivity lockout (2026-12-24, part 5).** A workspace setting, **off by default, 90 days when an owner switches it
on** (1 to 3,650). It is checked **at sign-in, against the previous sign-in**: a member who comes back after the period
is locked out of that workspace on arrival, and **the lock is sticky**. Signing in again does not lift it, only an owner's
*Reactivate* does, because a lock that the locked person's next sign-in undid would catch nobody. The period runs from the
later of their last sign-in and the day they joined, so someone who never signed in is measured from joining. A locked
member keeps their row, is treated as not being in the workspace (their session falls back to their own workspace), and
the lock and the reactivation are audited. Household accounts are not special-cased.

**One exception, chosen on purpose: owners are never locked.** The only owner of a workspace who is away for the period
would otherwise lock themselves out of their own data with nobody left to reactivate them, and an owner is the person who
offboards, so the backstop is for everyone else. The consequence is that an owner who has left and was never removed is
not caught by it; removing owners stays a manual step (demote, then remove).

Still to build: audit events that carry the workspace.

**Audit events carry the workspace (2026-12-24, part 6, the last).** `audit_log` has a nullable `workspace_id`, set to
the workspace the signed-in person is acting in (or named explicitly when the event is about a different one:
switching, joining, leaving, a lockout). An event with nobody signed in, such as a failed sign-in, has none. Like
`actor_user_id` it has no foreign key, so the trail outlives the workspace. **It is inside the hash chain**, so
rewriting which workspace an event belongs to is detected. **Rows written before it existed still verify**: a row without
a workspace serialises exactly as it always did, and one with a workspace appends a `ws:<id>` part, so no earlier hash
changed and `make audit-verify` passes across both shapes. Working out the workspace cannot stop an event being
recorded: a failed lookup records the event without one. There is no page that reads a workspace's trail yet; the
column and its index are there for it.

With this, #67 is built as D-55 decided it: roles, the workspace owning the data, invitations, offboarding and
switching, the inactivity lockout, and audit events with the workspace. What it does not do, so it is not claimed:
the admin and user mode split (#69) and SSO (#73), which build on this. (Row-level security across tenants, #68, is parked: D-60.)

---

## D-56 - Backups are encrypted to a public key; the private key is printed, not kept

**Status: Accepted, 2026-12-23, built 2026-12-24** (#72). EJ's answer on where the private key lives: "Print
with codes".

`make backup` wrote password hashes, TOTP secrets and every upload as plain archives. `make backup-key` now
makes an OpenPGP keypair (ed25519 for certifying, cv25519 for encryption). **This host keeps only the public
key**, in `secrets/backup_public.asc`, so `make backup`, a scheduled job and the operator can make a backup but
not read one. The **private key is shown once** and the public half is only kept after the person types
`SAVED`, so cancelling leaves nothing behind. The private key is meant to be **printed with the recovery
codes** and held apart from the host and the backups, the same pattern as the recovery kit in D-52: never held
by the operator, no escrow. `KEY_OUT=path` writes it to a 0600 file instead, for a vault or CI.

**Losing the private key makes every encrypted backup unrecoverable.** That is stated when the key is made and
in the restore guide. Replacing the key needs `FORCE=1` and does not make old backups readable with the new one.

**Restore needs the key.** `make restore ... KEY=<private key file>` decrypts into memory and a throwaway keyring
deleted on exit. Both archives are decrypted and checked in full before the database is touched, so a wrong or
missing key is refused with nothing changed. This is the wording #61 resolves: restoring needs the backup key.

**Why GnuPG.** It is on every host and CI runner, streams, and a restore needs nothing but the private key. An
age or rage binary would be tidier but is not installed anywhere here, and a Python library would add a locked
dependency to the application image for a host-side job. Revisit if age becomes ubiquitous.

**Not done, on purpose.** Backups made before a key exists are not re-encrypted, and a host without a key still
backs up in the clear, with a loud message, so a person who has not saved a key is never locked out of their own
backups. The key is not made by `make init`, because `init` is non-interactive and a key nobody saw is worse than
none. Splitting the key between two people, and the key inventory (#61), are not built. The private key is not
passphrase-protected: it is meant to live on paper.

---

## D-57 — Optional error reports and feature counts, over an internal-only network

DOOM can report errors to a Sentry-compatible receiver (GlitchTip) and count which
features are used (Umami). Both are **off** until the operator sets
`SENTRY_DSN`, or `UMAMI_URL` and `UMAMI_WEBSITE_ID`, and neither carries
identity, request data or content (`app/doom/telemetry.py`, `docs/TELEMETRY.md`).

**The question** was how an application with no route off the host may reach two
services on that same host without losing the deny-all of ASVS 5.0.0-13.2.4 and
13.2.5.

**Decided: a shared, internal-only Docker network.** The operator creates
`doom-telemetry` with `--internal` and attaches `web`, GlitchTip and Umami to it
(`docker-compose.override.example.yml`). Nothing on it has a route to the
internet or the LAN, so `web` still reaches no address off the host.

**Why not the alternatives.**

- *A forwarding container* would show `web` only the two paths it needs, which is
  tighter. It is also one more component to write, update and scan. The
  receivers are the operator's own and sit behind logins, so the saving was not
  worth the part.
- *Adding `edge` to `web`* gives the application full outbound access, including
  the LAN, which is what this stack avoids and what an SSRF would use.

**What it costs.** `web` can now reach GlitchTip's and Umami's full interfaces
and APIs, behind their own logins, and the traffic is plain HTTP, since both are
off-the-shelf images without the stack's internal CA. That is an exception to
the internal-TLS rule (ASVS 5.0.0-12.3.1), accepted because the network has no
other member, the payload carries nothing sensitive, and the ingest key is a
public one. If either receiver ever holds something the application should not
be able to reach, use the forwarding container instead.

**The base file is unchanged.** `docker-compose.yml` still puts `web` on `proxy`
and `internal` only. The telemetry network lives in the operator's own
`docker-compose.override.yml`, so a reviewer sees it and a default install never
has it.

---

## D-58 - Deleting an item moves it to the trash; purging is the only real deletion

**Status: Accepted, 2026-12-24, built 2026-12-25** (#75). EJ accepted: retention **30 days**, and **purge is an audit
event**.

Deleting an item used to erase it, its history and its photos at once, with nothing to undo. The audit trail is
hash-chained and never rewritten (T-45), so "forgiving delete" and "never erase history" had to be reconciled.
Now **delete flags the item** (`items.deleted_at`) and moves it to a trash; **undo** clears the flag; **purge** is a
real deletion. All three are audit events (`item_trashed`, `item_restored`, `item_purged`) and `make audit-verify`
passes across them. The audit trail is the one place a purged item's name survives.

**One rule hides it everywhere.** A listener adds `deleted_at IS NULL` to every SELECT that touches Item, so lists,
search, locations and their counts, labels, share links, movements and checkouts all skip a trashed item without each
having to remember. A share link to a trashed item stops working. Only the trash page, restore and purge ask for
trashed rows (`include_trashed=True`). Relationship loads are deliberately not filtered, so deleting a location still
sees every item under it. A trashed item's photos stay on disk but are not served.

**The quota still counts them.** Storage is counted from attachments, which a trashed item keeps, so trashing frees
nothing and is not a way round the quota (T-46). Purging releases it.

**Retention is a setting, 30 days by default** (`TRASH_RETENTION_DAYS`, 1 to 3,650). After that an item is *eligible*;
nothing purges it by itself. **There is no scheduler in DOOM**, so purging is manual: an owner or manager uses
*Empty trash* (which purges only eligible items, never the newer ones) or the operator runs `flask purge-trash` (every
workspace). An automatic purge would need something to run that command on a schedule: a cron entry on the host, or a
small container beside the stack. That is left out on purpose.

**Roles.** Anyone who can view the workspace can see its trash; putting an item back is an edit (member and up); emptying
the trash is a delete (manager and up), as deleting already was.

**What it does to a location.** Deleting a location sets the location of the items in it to none (the database does this),
and that includes trashed items: they survive, unfiled, and come back unfiled if restored. They are not deleted with the
location.

**Not done, on purpose:** trash for locations, bulk undo, a per-user retention, and a way to purge something *before*
it is eligible (a person who needs an item gone now has no button for it; the shortest wait is one day, by setting
`TRASH_RETENTION_DAYS=1`).

---

## D-59 - The second factor's seed is sealed with a key that is not in the database

**Status: Accepted, built 2026-12-25** (#65, part of #55).

`users.totp_secret` held the TOTP seed in plain text. Anyone who could read the table, or a dump (`make backup`
writes one), could generate valid codes for every enrolled account, and the password hash next to it is the
harder half to steal. Recovery codes were already hashed; the seed was the outlier.

**What changed.** The seed is sealed with AES-256-GCM before it is stored, in `users.totp_secret_enc`. The key is
`secrets/totp_key`, a file secret read like `SECRET_KEY` (`TOTP_KEY_FILE`), generated once by `make init` and never
rewritten. The user's id is the associated data, so a sealed seed copied onto another account's row does not open.
`User.totp_secret` is still the way to read and write it (a property), so no route changed. A new dependency,
`cryptography`, is the only way: there is no authenticated encryption in the standard library, and hand-rolling it
is the one thing this repository's "no library for thirty lines" rule does not cover.

**A separate key, not one derived from `SECRET_KEY`.** Rotating `SECRET_KEY` ends sessions; it must not also lock
everyone out of their second factor.

**Upgrade.** The migration only adds the column (it has no key). `flask db-deploy`, which the one-shot `migrate`
service runs, then seals every seed still in plain text and empties the old column; until that has run the app
reads the plain column. The plain column stays, empty, so a rollback finds the schema it expects, and a later
migration drops it. Rolling back the code does not bring the seeds back (they exist only sealed): restore the
`make backup` taken before the upgrade, or have people enrol again.

**Losing the key.** Every seed becomes unreadable. This is deliberately *not* read as "no second factor": an account
with an unreadable seed is still asked for one, accepts only a recovery code, and the operator clears it with
`flask reset-totp USERNAME` (audited as `totp_reset_by_operator`, ends sessions). The key is not inside `make backup`
archives, so a rebuilt host needs a copy of it kept apart from them (RESTORE.md).

**Rotating the key.** Keep the old key as `TOTP_KEY_PREVIOUS`, put the new one in `secrets/totp_key`, run
`flask totp-reencrypt`; it prints how many it moved and how many it could not open, and exits non-zero if any. Each
sealed value carries the first eight hex digits of SHA-256 of its key, which says which key it needs.

**What this does not do.** It does not defend against a compromised `web` process, which holds the key. It narrows a
dump, a backup, a read-only SQL account and SQL injection that reads but does not run code. Column-level `REVOKE` for
a future admin database role is not built (#69 does it, and is why #65 had to come first). Recovery codes and
password hashes were already hashed and are unchanged.

## D-60 - A stack each: no shared hosted tenancy, and row-level security is parked

**Status: Accepted, 2026-12-23 (EJ), recorded 2026-12-25** (#68, #284). **Revisit when:** a shared hosted mode with
unrelated customers in one database is ever chosen. Not before.

Every customer gets **one set of containers and one database of their own**. Individual users do not share a hosted
database, so DOOM does not plan the shared hosted mode the threat model used to list as a possibility.

- **Between customers, the boundary is the stack.** Separate containers, database, secrets, volumes and backups.
  Nothing about isolation between customers depends on a query filter.
- **Inside a stack, the ownership filter, workspaces and roles isolate accounts** (T-18, T-44, #67, D-55). A household
  or an organisation is one workspace on one stack. This is the only isolation inside DOOM, and it is the filter
  alone: there is no second layer.
- **Postgres row-level security is parked, not rejected on its merits.** It was proposed as a second layer under the
  `WHERE` filter for a shared mode, and without a shared mode its main use goes. It is also a weaker guarantee than it
  looks: the tenant setting is set by the application, so row-level security would catch a **forgotten filter**, not a
  **compromised `web` process**, which can set any tenant. The record is `.out-of-scope/shared-tenancy-rls.md`, with the
  design to start from (a role without `BYPASSRLS`, the tenant set per transaction with `SET LOCAL`, a fail-closed test
  of a missing setting in `verify-db-roles`, and a route-by-tenant matrix through the real proxy).

**What changed in the documents:** the threat model no longer lists the cross-tenant threat (T-48), the
tenant boundary (11) or residual risk 10 as Planned for a shared mode; they now say what is true inside one stack. The
hosted-readiness table describes tenant isolation as the stack boundary. Nothing here claims a control that is not built.

---

## D-61 - Bulk import starts as a CSV file that never fetches anything, all or nothing

**Status: Accepted, 2026-12-26** (#76, the owner's answers: CSV first, and import never fetches URLs).

People replacing another inventory tool had no way in but retyping. **Import takes a CSV file** (name required; quantity,
description, barcode and location optional). **Every row is checked as one item typed into the form is**: by `ItemForm`
(so `validation.py` stays the one source of limits), the name-or-photo rule (D-31), and created by `movements.capture`, so
the movement ledger and audit trail treat it like any other item (D-45). The file's size is counted with the same
`check_quota` an upload goes through. One audit event records the import.

- **Nothing is fetched.** A cell is never read as a URL to request; image and document columns are ignored and people
  re-upload files. If fetching is ever wanted it needs the shape of barcode lookup (off by default, allowlist, timeouts,
  size caps, no redirects, private ranges blocked) and its own threat entry.
- **All or nothing, and preview first.** The preview checks every row and writes nothing; a file with any problem imports
  nothing. The commit re-reads and re-checks the whole file (it travels back as text) and trusts nothing the preview showed.
- **Hostile files.** At most 256 KB and 1,000 rows (the size also fits a Werkzeug form field), UTF-8 only, no NUL bytes,
  bounded fields, the filename never used. A cell starting with = + - or @ is stored as typed (names like "-5 mm bit" are
  real); the one place cells leave as CSV is the activity export, which neutralises them (`_csv_safe`).
- **Locations are never created.** A row names an existing location by the path the picker shows, or leaves it blank.

**Not done, on purpose:** Markdown, importers for specific tools, creating locations, per-row partial import.

## D-62 - Clearing the expired security exceptions (2026-12-26)

**Status: Accepted, 2026-12-26** (the owner, on the eleven exceptions in `docs/security/exceptions.json` that all expired that day).

Four were closed by evidence or code that already existed or was written for this: **12.2.2** (the public name serves a Let's
Encrypt certificate), **1.3.6** (the barcode lookup connects to the address it validated), **14.2.8** (PDF metadata is stripped)
and **8.3.2** (tests prove authorization changes apply on the next request). Two were closed by operator evidence and a config
change: **16.2.2** (the live host's clock is NTP-synchronized) and **16.4.2** (every service rotates its Docker log, 5 files of
10 MB, and the host's log directory is root-only; root on the host stays the operator's trust boundary).

Two were closed by building what they asked for:

- **6.4.3, a password reset that does not bypass the second factor.** No email (D-12 stands). The operator runs
  `flask issue-reset-code USERNAME`, which prints a code once (only its Argon2 hash is stored); the person enters it at `/reset`
  with a new password. It works once, for an hour, and five wrong tries burn it; every failure gives one answer at one cost. A
  reset ends every session and clears the lockout but **never touches the second factor**, which is still asked for at the next
  sign-in.
- **7.5.3, the password again before what cannot be undone.** Emptying the trash, turning a share link on, issuing a new share
  link, and deleting a location that still holds items ask for the signed-in person's password; a missing or wrong one is refused
  and recorded. Editing a link that is already on, switching sharing off, and deleting an empty location do not ask. Password
  change, second-factor changes, promoting an owner and ending sessions already did.

Three were **renewed for 90 days, to 2027-03-26**, by the owner, each keeping its reassessment trigger: **13.2.1** (the database
login is a password; certificate login with the next planned deploy), **13.3.1** (no secrets manager) and **16.4.3** (no log
shipping or alerting; GlitchTip is on the host and is the likely target).

---

## D-63 - Barcode lookup runs in a helper container; web keeps no route off the host

**Status: Accepted, 2026-12-26** (#92; the owner's pick on the issue: a helper container that is the only part with internet access).

`web` has no `edge` network, so a request-forgery bug in it reaches nothing. Lookup needs outbound HTTPS, and the old way to turn it on was to give
`web` `edge` back, which gave up exactly that property. Now a small **`lookup` helper** has the route and `web` asks it.

- **Same image, another command** (`python -m egress.helper`), so it is built, scanned and published once. The lookup code moved to a standalone
  `egress` package that imports nothing from `doom`, so the helper runs without web's configuration, secrets or database.
- **One question.** The helper answers `GET /lookup?barcode=<8 to 14 digits>`. The provider is the operator's `BARCODE_LOOKUP_PROVIDER` in the helper's
  own environment, never the request's. Its outbound request keeps every control of T-40 and T-41 and the pinned address of CONTROL-1.3.6. It logs a status,
  not the barcode.
- **Opt-in.** The helper is in a Compose profile and starts only with `COMPOSE_PROFILES=lookup`; `web` uses it only when `BARCODE_LOOKUP_HELPER_URL` is
  set (for example `http://lookup:8081`). With neither, nothing is ever sent anywhere, as before. The older in-process path remains for a deployment that
  insists on giving `web` `edge`, and is discouraged.
- **Plain HTTP on `internal`**, the second exception to internal TLS after the telemetry receivers (D-57): the network has no route off the host and holds only DOOM's containers.
- **Tested in the rendered Compose model**: `web` is not on `edge`; the only services on `edge` are `caddy` and `lookup`; the helper publishes no port,
  holds no secrets and is read-only with every capability dropped.

**Not done:** TLS or a shared secret between `web` and the helper; the same helper as the egress for OIDC sign-in (#73), which the issue names as the natural next user.

## D-64 - CI scans every image the stack runs, with both scanners; stock images are reported, not gating (#79)

**Status: Accepted, 2026-12-26** (#79; the owner's picks of 2026-12-24: keep both Trivy and grype, scan `app`, `clamav`, `db`, `caddy` and `redis`). **The reporting-only
part for `caddy` and `redis` was decided by the agent that built this, not by the owner: it is the one thing here to confirm or reverse (see Open).**

- **Five images, built or pulled once.** `build-images` builds `app`, `clamav` and `db`, and pulls `caddy` and `redis` by the digest-pinned reference in
  `docker-compose.yml` (found by pattern, so Renovate's digest bumps need no edit here). All five go into the one-day artifact with their image IDs, and
  `sbom-scan` and `trivy-scan` load that artifact and refuse to scan if an ID differs, as for the first two (D-46). A test fails if the lists of images in the
  three jobs drift apart.
- **A compose change counts as an image change.** The caddy and redis pins live in `docker-compose.yml`, so the `changes` job now treats that file like
  `caddy/` or `db/`. It is still not a documentation path (the docs-only skip is unchanged).
- **Both scanners stay.** Trivy and grype read different vulnerability databases (Trivy: its own aggregate; grype: Anchore's, from a syft SBOM), so a finding
  one misses the other often catches; both upload SARIF under their own category, one per image. The gate is unchanged: HIGH and CRITICAL fail, unfixed
  included (POLICIES.md section 7). `sbom-scan` stays the required check; `trivy-scan` stays advisory.
- **`db` was dirty and is fixed, not excepted.** The first scan of it found OS packages behind Alpine (busybox, krb5) and 30 findings in the gosu binary the
  upstream image bundles, which carries an old Go standard library. `db/Dockerfile` now runs `apk upgrade` (as the app image does, D-39) and replaces gosu with
  su-exec, the same job in C (drop to a user, then exec), under the name the official entrypoint calls; the bundled binary is deleted. Both scanners come back clean. The exact su-exec
  version is an `ARG` with a Renovate comment, like the other apk pins.
- **`caddy` and `redis` are scanned and reported, and do not gate.** They are the upstream images at their newest digests, and the first scan found HIGH findings the
  project cannot fix from here: stale busybox in both, and in caddy also openssl, curl, zlib and Go dependencies, some with no fixed release. Nothing was added to a
  VEX or exceptions file. The findings are in the job log and the Security tab, one category per image; the gate step prints their outcome and does not read it.
  Wrapping either in a Dockerfile of ours would carry the fixable ones, and would also make the project responsible for a Caddy build.

**Open (owner):** keep caddy and redis report-only, or have them gate (which turns the required check red until upstream ships clean images or they are wrapped
with `apk upgrade`; the no-fix findings would still need an exception).

**Not done:** scanning the helper (it is the app image, D-63, so it is covered); multi-arch scanning (#84).

## D-65 - The certified platforms are Linux amd64 and arm64, and a platform is certified by its CI row (#84)

**Status: Accepted, 2026-12-26** (#84; the owner's pick of 2026-12-24: a free hosted arm64 runner is acceptable, a self-hosted one is not).

- **Certification is the test passing on the platform.** The `test` job (the suite, `verify-db-roles`, `verify-secrets`, `verify-internal-tls`, `audit-verify`) and the
  `restore-drill` job run as a matrix over `ubuntu-latest` (amd64) and GitHub's hosted `ubuntu-24.04-arm` (arm64), which is free for a public repository. `fail-fast`
  is off so each row reports on its own. The first run on arm64 was green on both jobs (test 298 s, restore drill 200 s, against 281 s and 224 s on amd64).
- **The README claims exactly the rows that are green** (amd64, arm64) and says published images are amd64 only until they are published multi-arch (the next slice of #84).
- **Not required checks.** The branch ruleset requires `sbom-scan`, `trivy-scan` and the secret and code scans; `test` and `restore-drill` never were, and the renamed rows
  are not added. A red arm64 row therefore does not block a merge by itself, and a platform that stays red should come out of the README, not be explained away.
- **Not covered:** the browser smoke test stays on amd64 (it needs Playwright's Chromium, and it tests the app, not the platform), and the image scans run on the amd64 build.

## D-66 - Images are published as multi-arch indexes built natively, one runner per architecture (#84)

**Status: Accepted, 2026-12-26** (#84; follows D-65).

- **Native, not emulated.** The app, `db` and `clamav` images are each built once per platform on a runner of that architecture (`ubuntu-latest`, and the hosted `ubuntu-24.04-arm`), pushed by
  digest with no tag, and then joined by a merge job into one image index carrying the branch and sha tags. Emulation would have run the app's compiled wheels and `apk` steps under QEMU for
  many minutes; the arm64 runner builds in about the time amd64 does (app 102 s against 101 s).
- **The merge fails unless it finds exactly two digests**, so a missing platform cannot publish a single-platform image under a name that claims both.
- **`build-and-push` keeps its name**, because the tag ruleset requires that check. On a branch it makes the app index; on a tag it promotes the reviewed image exactly as before.
  Nothing else runs on a tag, so the release gate is unchanged.
- **Proved before merging** by pushing this branch with a temporary trigger: the run was green and `docker buildx imagetools inspect` showed `linux/amd64` and `linux/arm64` on all three
  indexes (the `unknown/unknown` entries are BuildKit's provenance attestations).
- **What this does not do:** the release candidate (`docs/security/release-candidate.json`) still names a single-platform image id for the app, and `db` and `clamav` are not in it; that is
  slice B of #80, which has to decide what the reviewed identity of an index is (its digest, plus an image id per platform). The scans still run on the amd64 build. New GHCR packages
  start private, so check each one's visibility if the bundle is to be pulled without a login.

## D-67 - A release promotes the app, db and clamav images, each by a reviewed identity (#80, slice B)

**Status: Accepted, 2026-12-26** (#80; the owner's pick of 2026-12-26: publish db and clamav beside the app image with the same version tags).

- **The identity of a multi-arch image is its index digest plus the image ID of each platform build.** The index digest is content-addressed, so pulling by it cannot return other bytes; the
  per-platform image IDs (config digests) are recorded as well so a reviewer sees what each architecture is and the release checks it. `release-candidate.json` keeps the app's `registry_ref` and `image_id`
  as they were and gains `support_images` with `db` and `clamav`, each `{registry_ref, platforms}`.
- **The check reads the registry, not the workflow's say-so.** `tools/release_candidate.py verify` fetches the index as bytes and requires that it hashes to the digest in the reference, that it lists
  exactly the two platforms (BuildKit's attestation manifests are ignored), that each platform manifest hashes to its own digest, and that its config is the recorded image ID. A tag is never an identity.
- **Promotion is a re-tag.** On a release tag, after the app's own promotion, the workflow verifies and then gives the index the release's version tags (`imagetools create`, the same names with `doom-db` or
  `doom-clamav`), with no rebuild and no push of new bytes. The branch publish jobs never run on a tag.
- **The field starts null, so a release is refused until a pull request fills it.** `--publish` fails on a null or malformed `support_images`. `propose --tag main-<sha>` prints the stanza for what CI published at a
  commit; putting it in the file is the review, as for the app. Nothing in this change names an identity, so no release can happen between this merge and that review.
- **Not done here:** the bundle that renders a compose file from these identities (slice C) and its clean-host test (slice D); the app's own entry is still a single-platform image id until it is next reviewed.

## D-68 - Pages show a role only what it may do, and owners can read the workspace's audit trail (#67)

**Status: Accepted, 2026-12-26** (#67, the two leftovers of D-55's build list).

- **Hide what the server would refuse.** The role table (D-55) already answers 403 to an action a role may not take; the pages now do not offer it. Controls that need `edit` (capture, create, edit, move, adjust, check out,
  return, upload, link, import) are shown to a member and above; `delete` (delete an item or location, remove a file or link) to a manager and above. A read-only member sees the pages without them, and a new account
  with nothing in it is told to ask an owner rather than sent to a button that would be refused. The page-level checks use `can()`, which reads the same table and the same role as the server.
- **A test crawls instead of listing.** `tests/test_role_ui.py` opens the main pages as each role, resolves every link and form to its route, and fails when the route needs more than the role holds. A control added
  tomorrow is held to the rule without anyone remembering to list it. The server-side matrix (`tests/test_roles.py`) stays the authority: hiding is a courtesy, never the protection.
- **The workspace audit page** (`/workspaces/audit`, owners only, `settings` in the role table): every audit row records the workspace it was acting in, inside the hash chain (D-55), so the page is one indexed read of that
  column, newest first, paged, filterable by event type. It shows who and what and when, and no network address. Another workspace's rows never appear; a role below owner gets 403. It is linked from the workspace page.
- **Not done:** a cue in the page header for which workspace you are acting in once you belong to several; making `owner_id` nullable before any route deletes users (D-55); the proxy-level negative cases for the role matrix.

## D-69 - The release bundle is rendered from the repository's compose file, from reviewed images only (#80, slice C)

**Status: Accepted, 2026-12-26** (#80).

- **One compose file, not two.** `tools/release_bundle.py build` takes `docker-compose.yml` and swaps the three `build:` services (web, db, clamav) and the two that reuse the web image (migrate, lookup) for
  an `image:` pinned by digest; `migrate-dev` and `test` are left out. Everything else, comments included, is carried over as it is, so the hardening CI tested is the hardening an operator runs. It fails when the
  file stops having the expected shape instead of guessing.
- **The images are the reviewed ones.** References come from `docs/security/release-candidate.json` (D-67); while `support_images` is null the build refuses, as a release does. `--app`, `--db` and `--clamav` exist to
  try a bundle on a commit CI published and are not what a release uses.
- **What is in it.** The compose file, `.env.example`, `init.sh` (the script behind `make init`, now `tools/init-secrets.sh`), the Caddy and `db/init` files the compose file mounts, a README for the operator and
  `MANIFEST.json` (version, source commit, image references, a hash of every file). No secret, certificate or `.env` ever goes in; `init.sh` makes them on the host.
- **Reproducible.** The `.tar.gz` has fixed order, owner and times, and a `.sha256` beside it.
- **Checked as Compose reads it.** `release_bundle.py check` fails on a `build:`, an `extends:`, a `pull_policy:`, an image without a digest, a bind mount the bundle does not hold, and a secret file `init.sh` does not make.
- **Not done here:** attaching the bundle to the GitHub release in the tag workflow, and the clean-host test (slice D); backup, restore and the other contributor targets from a bundle (#89).

## D-70 - The bundle is proved on a clean host on every publish, and a release gets it as a draft (#80, slice D)

**Status: Accepted, 2026-12-26** (#80).

- **A clean-host job after every publish.** `bundle-clean-host` builds a bundle from the images the same run published (resolved to index digests), unpacks it in a directory with no checkout, and does what the
  bundle's README says: `sh init.sh`, `docker compose pull`, `docker compose up -d`. It then requires the `migrate` service to have exited 0, `web` to be healthy, and `/healthz` and the sign-in page to answer through
  Caddy. It runs on amd64 and on the hosted arm64 runner, so clamav is exercised where its custom image matters. It reads packages and the repository and writes nothing.
- **A release gets the bundle as a draft.** On a tag, `release-bundle` builds the bundle from the reviewed identities in `release-candidate.json` and attaches it to the tag's release: added to an existing
  release, or a new **draft** if there is none. The owner publishes it, because the publish gate of automated releases is still open (#44). It is the only job that can write repository contents.
- **What this does not prove.** The job tests the commit's bundle on main, not the reviewed images a release names; those are checked by `release_candidate.py verify` and have not been through a release yet,
  because `support_images` is null until a pull request records them. Backup, restore and upgrade from a bundle are #89.

## D-71 - One Add item button and one form (#342)

**Status: Accepted, 2026-12-26** (EJ chose option 1 of #342).

- **One button, one form.** DOOM had two ways to make an item that looked alike: Capture (a photo or a name) and New item or Add item (the full form). Both are now **Add item**, which opens the form that was Capture: a photo and a
  name, and a "More details" control for quantity, description, location and barcode on the same page. The endpoint stays `items.quick` and the URL `/items/quick`, so roles, telemetry and the authorisation map do not change.
- **The rules stay.** An item needs a name or a photo (D-31); an empty quantity is one; `?into=<location>` still puts away into one place until the person stops (#212); a photo-only add is still one action.
- **The audit label stays accurate.** An item added with a quantity other than one, or a description, is recorded as CREATED, as the full form always did; a bare photo or name is CAPTURED.
- **Old links keep working.** GET `/items/new` redirects to the form and keeps `?location=` as `into=`. The POST on `/items/new` (`items.create`) stays for old forms and tests, and a follow-up removes it.
- **Every entry point says Add item:** the header, the dashboard (button and empty state), the items list and a location page, which had two buttons (Capture here, Add item) and now has one.

## D-72 - Tick boxes only in label mode; sharing can be turned on from the label sheet; a scan only signs you in where you are signed in

**Status: Accepted, 2026-12-27** (EJ's instructions of that day; no issue number).

- **Browsing shows no tick boxes.** On the Locations list, the Items list and a location's Inside panel, a **Print labels** button turns the boxes on and raises a bar at the foot of the screen: **Print N labels** and **Cancel** (Escape also cancels). Leaving the mode clears the ticks. There is no "print everything inside" button: label mode is the only way to pick.
- **Checking out several items kept its place.** It used the same always-on boxes (#277), so it is now a second mode on the Items list and the Inside panel, **Check out several**, with the bar it already had. The ticks and the form are unchanged; only when they show changed.
- **Without script the old page.** The boxes and bars are in the markup; `pick-mode.js` hides them until a mode is chosen. With script off the ticks stay on show and the old buttons work.
- **Sharing from the sheet.** Where the sheet says some labels are not shared, a password box and **Turn sharing on for N labels** turn it on for exactly those, in one step (`POST /labels/sheet/share`, manager role like the single switch). The password is asked again (CONTROL-7.5.3), every id is looked up as the person's own, each node gets a `share_updated` audit row, and nodes already shared are left alone, PIN and expiry included. No PIN and no expiry are set here; those stay on a label's own page.
- **A label opens the app only at the address where you are signed in.** The session cookie is per host (`__Host-`), so a phone signed in at the private name that scans a label pointing at `PUBLIC_BASE_URL` is a stranger there. That is what the scans of the night of 26 to 27 Dec look like in the web log: every one reached the public name, and the phone's app use went to the Tailscale name. A real browser, signed in and scanning at one address, opens the page directly, so the code was right; the page now says what is going on. A code that did not work, and the PIN page, tell a visitor they are not signed in at this address and link to sign in. Nothing about the label is revealed. The remedy that fixes it for good is operational: sign in once at the address the labels point to, or print labels for the address you use.

## D-73 - Deleting an account erases the identity and keeps the history (#304)

**Status: Accepted, 2026-12-27** (EJ took the recommendation in the build queue and asked for the password to be asked again).

- **The identity goes.** Username, password, email, display name, time zone, the second factor, recovery codes, any reset code and every session row (with its address and browser) are removed or blanked. The account is inactive, its password is a random value nobody knows, and its username becomes `deleted-<24 hex>`, so the old name is free to register again.
- **The row stays, as an empty tombstone.** It cannot be deleted: `owner_id` on items, locations, files and tags is the creator with `ON DELETE CASCADE`, and `actor_id` on movements and checkouts points at it. Deleting the row would take with it what a person added to a workspace that has other people in it, which D-55 says the workspace owns. The creator reads as `deleted-...`.
- **The audit trail is untouched.** It has no foreign key to the person, keeps the username each row was written under, is append-only, and its hash chain still verifies. One `account_deleted` row records the deletion and whether the person or the operator did it. Because the old username is free again, a later account may reuse the name; rows tell them apart by `actor_user_id`.
- **Workspaces, by who else is in them.** Where the person is the **only member** (their personal workspace, usually) the workspace goes with them, items, places, files and tags included, and the files are unlinked after the commit; each gets a `workspace_deleted_with_account` row with counts. Where there are **other members and another owner**, or the person is not an owner, they just stop being a member (`workspace_left`). Where they are the **only owner and there are other members**, the deletion is refused and nothing is changed: someone else must be made an owner, or the members removed, first. Invites they issued and nobody used are revoked.
- **Two ways in, one function.** `flask delete-account USERNAME [--yes]` for the operator, and Delete account on the Account page. Both go through `security/account_deletion.py`, so they cannot disagree. The page shows what goes and what stays, asks for the **password again** (CONTROL-7.5.3, `account_delete_denied` on a wrong one), then signs the person out. Only the password is asked, as for the other irreversible steps; a second-factor code is not.
- **Not done.** No grace period or undo: a deleted account is gone, and a backup is the only way back. No export of the person's data first (the Activity CSV on the Account page exists). No scheduled deletion.

## D-74 - Audit actions are one enum whose members carry their labels (#200)

**Status: Accepted, 2026-12-27** (settled in the triage of #200; the agent built it).

- **One `AuditAction` `StrEnum`** in `app/doom/audit_labels.py`. Each member's value is exactly the string stored in `audit_log.action` today, and its `label` is the wording shown in the activity feed, its filter, the workspace audit page, the CSV export and the item and place history. No migration, no stored value changed, the hash chain untouched.
- **A typo fails at import.** Every `record_audit`, `end_sessions` and `reauthenticate` call passes a member, and `record_audit` raises `TypeError` for anything that is not one, before its logging-must-not-break-the-request guard, so a mistake is a loud failure in a test and not a row nobody can label.
- **The old table is gone.** `AUDIT_LABELS` and the regex that policed it are removed; the `# nosec B105` it needed went with it (an enum member written as a value and label pair is not a hard-coded password to Bandit). The activity filters use `AuditAction.known()`; the timeline's redundant-actions set holds members; `audit_label()` takes a member or a stored string and still falls back to a readable name for an old row whose action the code no longer emits.
- **Pinned by a test.** `tests/audit_labels_frozen.json` keeps every action and wording stored before this change; a test fails if one is renamed or reworded, because rows already written carry them. Another reads the syntax tree (not text) and fails on any audit call that passes a string literal.
- **Why D-45 allows it.** D-45 rejected a per-kind behaviour table and kept plain tables for names. An enum with labels is a name registry; see the amendment note under D-45.

## D-75 - Accepting the unreachable Pillow ImageMath advisory for 90 days, and deleting the module (#291)

**Status: Accepted, 2026-12-28** (EJ: "write the vex for pillow with 90 days"; the agent recorded it, it did not decide it).

- **The advisory.** GHSA-rr9w-vmjp-9cg9 (CVE-2026-137940): Pillow's `ImageMath` integer divide and modulo overflow on `INT32_MIN / -1` and raise SIGFPE, which kills the process. It needs an `ImageMath` divide or modulo on pixels of an untrusted mode-`I` image. No fixed release is listed; 13.0.0 is the newest. `pip_audit` has failed on every run since 2026-12-25 and, with no ignore mechanism, would have hidden any later advisory.
- **Not reachable.** DOOM uses Pillow only in `doom/security/uploads.py`: open, verify, `exif_transpose`, convert, thumbnail, re-encode. Nothing imports `ImageMath`.
- **Accepted, narrowly, until 2027-03-28.** The pip-audit step ignores that one id and nothing else (shown by auditing a deliberately vulnerable second package, which still fails). The acceptance is an entry in `docs/security/exceptions.json` (owner and approver `crow50`, expires **2027-03-28**, 90 days). `tools/tests/test_accepted_advisories.py` fails if an ignored advisory has no unexpired exception, so the ignore cannot outlive the acceptance.
- **Reassess** on a fixed Pillow release, or on any change that introduces `ImageMath` or feeds mode-`I` TIFF input into an expression. A test fails if `ImageMath` appears under `app/doom`.
- **The module is deleted, not just excepted.** The builder stage removes `PIL/ImageMath.py`, its stub and the `_imagingmath` extension, and checks the import fails. The test stage copies that venv, so the whole suite, including new tests that re-encode a JPEG, a PNG, an EXIF-rotated TIFF and a mode-`I` TIFF, runs on the same Pillow the runtime image ships.
- **Other scanners.** Grype on the app SBOM does report it (medium, 5.7, no fix), below the `high` gate, so it never failed the build. It is recorded in `app/app-vex.json` as `not_affected`, `vulnerable_code_not_present`, in the style of the ClamAV VEX file, and tied to Pillow 13.0.0 so a bump makes it inert. Trivy does not list it.
- **Temporary.** The Pillow bump that fixes this removes the ignore, the exception, the VEX file and the module deletion in one pull request. #291 stays open until then.

## D-76 - A barcode may carry letters; the scanner is a full-screen view that reads inside brackets

**Status: Accepted, 2026-12-28** (EJ, from the phone: vendors' codes have letters and were refused; the in-page viewfinder was small and unlike the photo camera).

- **The allowlist.** An item's barcode is 4 to 40 of `A-Z a-z 0-9 . _ -`, anchored at both ends (`\Z`, not `$`, which would pass a trailing newline). It was 8 to 14 digits. It is still a hard allowlist, not a sanitiser, and it is still one rule in four places: `validation.BARCODE_RE`, the form field, a database `CHECK` (`ck_items_barcode_format`), and `scan.js`, which a test compares to the server's pattern. No quote, semicolon, angle bracket, space, colon, slash, backslash or control character can pass, so a value still cannot escape a URL segment, reach SQL as anything but a bound parameter, become markup or be a URL. Our own QR labels hold a URL, so they can never be stored as a barcode.
- **What may leave the machine did not widen.** An outside product lookup (T-40 to T-42, T-77) still gets only an 8 to 14 digit GTIN (`validation.GTIN_RE`, which is the helper's own rule). A part number is matched against the person's own items and sent nowhere; the lookup route answers "none" for it before a provider is consulted.
- **Stored data.** Migration `e7a2c9d41b58` widens `items.barcode` from 14 to 40 characters and replaces the `CHECK`. Every value stored today is 8 to 14 digits and stays valid; nothing is rewritten. The deploy guard flags any column type change as one that rewrites data (D-53, case 3), a widening included, so this one is accepted on purpose after a backup: `make backup`, then `DOOM_ALLOW_DESTRUCTIVE_MIGRATION=1 make up`. Downgrading clears barcodes with letters, which the older release would refuse.
- **The scanner.** Pressing Scan opens a full-screen camera view (a modal `<dialog>`), as the photo button opens the camera, instead of a small viewfinder in the form. Four corner brackets show where to aim and **only what is inside them is read**: the frame under the brackets is cropped (undoing the picture's cover-fit) and handed to the detector. Cancel, Escape and the back gesture release the camera. A code outside the allowlist keeps the scanner open and says so.
- **Formats.** Linear codes only: EAN-13, EAN-8, UPC-A, UPC-E, Code 128, Code 39, Code 93, Codabar and ITF. QR and Data Matrix are not read, which is also why a label of ours cannot be scanned in as a barcode.
- **Not done.** No torch or zoom control; the browser's own `BarcodeDetector` is still required (the field stays typeable without it); it was verified in Chromium with a fake camera and a stand-in detector, not on a phone camera.

## D-77 - Accepting unreachable Alpine 3.25 BusyBox (CVE-2026-157324) and OpenSSL (CVE-2026-120664) advisories for 90 days (#392)

**Status: Accepted, 2026-12-31** (EJ approved Option B with exact-version VEX exceptions and tracking issue #392; the agent recorded it, it did not decide it).

- **Base image alignment first.** `app/Dockerfile` is bumped from `python:3.15.2-alpine3.23` (`build-base=0.5-r3`, `file=5.46-r2`) to `python:3.15.3-alpine3.25` (`build-base=0.5-r4`, `file=5.48-r0`), aligning all three gating images (`app`, `clamav`, `db`) on Alpine 3.25 and clearing Python `CVE-2026-124249`. Even on Alpine 3.25 and Alpine `edge`, however, two unpatched HIGH CVEs are reported by Grype (`nvd:cpe`) across all three images with no Alpine fix yet.
- **CVE-2026-157324 (CVSS 8.3 HIGH, BusyBox `1.38.0-r13`).** HTTPoxy (`Proxy` header → `HTTP_PROXY`) in BusyBox `httpd` CGI handling (`busybox`, `busybox-binsh`, `ssl_client`). Verified inside Alpine 3.25 (`busybox --list`): Alpine's BusyBox binary does not compile in the `httpd` applet at all, so the vulnerable code is absent (`not_affected`, `vulnerable_code_not_present`).
- **CVE-2026-120664 (CVSS 7.5 HIGH, OpenSSL `3.5.10-r0`).** X.509 path-validation CPU DoS on malformed RFC 3779 `IPAddrBlocks` extensions (`libcrypto3`, `libssl3`), triggered only when an application installs a custom verify callback that accepts `X509_V_ERR_INVALID_EXTENSION` / verification errors. None of DOOM's services (`app`/Gunicorn/Python, `db`/PostgreSQL, `clamav`/freshclam) install an error-accepting verify callback; OpenSSL rejects the invalid extension immediately (`not_affected`, `vulnerable_code_not_in_execute_path`).
- **Narrow, version-pinned, time-limited.** Exact Alpine 3.25.1 PURLs are placed in `app/app-vex.json`, `clamav/clamav-vex.json` (which also drops the now-inert Alpine 3.24.2 / ClamAV 1.4.6 statements), and `db/db-vex.json` (wired into `.github/workflows/ci.yml` with `fail-build: true` unchanged). Both exceptions (`EXC-CVE-2026-157324` and `EXC-CVE-2026-120664`) live in `docs/security/exceptions.json`, expire **2027-03-31** (90 days), and are enforced by `tools/tests/test_accepted_advisories.py`, which also guards against introducing permissive TLS verification callbacks in DOOM's Python code.
- **Temporary.** Any upstream Alpine bump of `busybox` (`> 1.38.0-r13`) or `openssl` (`> 3.5.10-r0`) renders the pinned statements inert. Issue #392 tracks removing these statements, exceptions, and `db/db-vex.json` once Alpine ships fixes.

---

## D-78 - Opt-in password reset by verified email via a pluggable delivery process (#371)

**Status: Accepted, 2026-12-29** (#371; reopens D-12 when configured, while keeping email optional and delivery off by default).

- **Off by default.** When `PASSWORD_RESET_DELIVERY` is unset, DOOM sends nothing, `/reset/request` and `/reset/email` answer 404, and recovery remains operator-issued codes (`flask issue-reset-code` + `/reset`) and `flask set-password`.
- **No mail server required, and `web` stays off `edge` (D-63).** Two process-friendly delivery backends are supported:
  - `spool`: writes an atomic mode-`0600` JSON file per message into `PASSWORD_RESET_OUTBOX_DIR` for any host process (cron, systemd path unit, `msmtp`, or a custom script) — zero Docker egress.
  - `webhook`: POSTs JSON over `internal` to `PASSWORD_RESET_WEBHOOK_URL` (optionally authenticated with `PASSWORD_RESET_WEBHOOK_TOKEN_FILE`), either to a local sidecar or to the opt-in `mail` egress helper (`COMPOSE_PROFILES=mail`, `python -m egress.mail_helper`), which forwards via an operator's existing SMTP submission relay (STARTTLS/SMTPS).
- **Normalised, unique, verified emails.** Emails are normalised lowercase (`validation.normalize_email`) with a partial unique index `uq_users_email_lower` (`WHERE email IS NOT NULL`). Changing an email still requires current password re-authentication (ASVS 5.0.0-7.5.1) and clears `email_verified_at`. When delivery is enabled, DOOM sends a one-time verification code that the signed-in user enters on `/account/` (no unauthenticated verification callback). Only verified emails are eligible for password reset.
- **Token hygiene & MFA preservation.** Reset tokens are 256-bit URL-safe secrets stored only as SHA-256 hashes in `password_reset_tokens` (single-use, 30-minute TTL, per-account 120-second cooldown, prior unused tokens invalidated on new request or password change). Links are built from `PUBLIC_BASE_URL` (T-14) with the token in the URL fragment (`/reset/email#<token>`, ASVS 5.0.0-14.2.1); `static/js/reset-link.js` copies it into the POST form and scrubs it with `history.replaceState` (manual paste works without JS). Tokens and bodies are never logged (#283). Completing a reset revokes all sessions (T-06), enforces the password policy, and **never disables or bypasses TOTP** (CONTROL-6.4.3).

---

## D-79 - Passkey (WebAuthn / FIDO2) login and management (#372)

**Status: Accepted, 2026-12-30** (#372).

- **Library.** Yubico's `fido2` (`python-fido2`) is added to `app/requirements.in`. It is pure Python and depends solely on `cryptography` (already pinned), adding zero extra C extensions or transitive dependencies on Alpine / Python 3.15.
- **Origin & RP binding.** `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGINS` default to `PUBLIC_BASE_URL` (never the inbound `Host` header, T-14), with optional overrides for deployments serving `DOOM_EXTRA_HOSTS`. Cross-origin framed ceremonies are rejected (`verify_top_origin=reject_cross_origin`).
- **Discoverable, user-verified passkeys.** Registration requires `residentKey="required"`, `userVerification="required"`, and `attestation="none"` (no hardware fingerprinting), storing raw credential IDs and CBOR-encoded COSE public keys in `user_passkeys` with opaque `user.id.bytes` as the WebAuthn user handle. Sign-in uses empty `allowCredentials` (zero username enumeration, T-02), verifies `UP`+`UV` and signature counter progression (rejecting and auditing suspected clones when non-zero counters do not advance), and completes sign-in directly through `_finish_login(user)` without also prompting for TOTP because a UV passkey is already a phishing-resistant multi-factor credential.
- **Re-authentication & recovery.** Enrolling a passkey requires the current password plus a current TOTP code when TOTP is enabled (ASVS 5.0.0-7.5.1), with an optional "sign out other devices" choice (ASVS 7.4.3). Removing a passkey requires the current password. Account deletion erases all `user_passkeys` rows, and `flask reset-passkeys USERNAME` clears passkeys and revokes sessions on host recovery. Sensitive step-up actions (`reauthenticate`) stay password-based for now.
