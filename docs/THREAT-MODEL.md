# D.O.O.M. - Threat Model

*Written before the implementation. Every control in [SECURITY.md](SECURITY.md) traces back to a threat named here, and every deliberate gap is recorded in [DECISIONS.md](DECISIONS.md) rather than left silent.*

---

## 1. What the system is

A self-hosted inventory management system. A user registers an account and builds a tree of physical places - **sites** (a geographic location, usually with an address), **zones** (a building or open yard within a site), **shelves** (fixed storage), and **bins** (anything you can carry) - recording items at any node in that tree. Any location can hold items directly; the tiers describe scale, not permission. Items carry descriptions, quantities, photographs, uploaded documents, and links to external documentation. Physical labels - QR codes and NFC tags - point at a stable URL for a bin or an item so that scanning a tote in a garage opens a page listing its contents.

The system is designed to run on hardware the operator controls: a laptop, a homelab server, a Raspberry Pi in a workshop.

**Current state.** DOOM is in development and runs as a single deployment, self-hosted by its maintainer, who is also its operator and its only trust root (see [HOSTED-READINESS.md](security/HOSTED-READINESS.md)). That deployment may be published on a public name or kept reachable only by a private one ([PRIVATE-ACCESS.md](PRIVATE-ACCESS.md)); the operator is the same person either way. There is no SaaS tenant, no billing, and no email infrastructure.

**Intended future.** The project is meant to grow into deployments run for others: a dedicated stack for an organisation, and possibly a shared hosted mode. None of that is built. This model describes what is true today and marks where the future state differs: a row that is **Planned** has a settled intent and an issue, a row that is **Open** is a question nobody has decided yet, and no control is listed as present unless it exists in the repository. Billing and email infrastructure are not designed.

---

## 2. Assets - what is actually worth protecting

Ranked by what an attacker would want and what a loss would cost the operator.

| # | Asset | Why it matters | Loss impact |
|---|---|---|---|
| A1 | **The inventory catalogue itself** | A list of what a person owns, in what quantity, at which physical address | **Enables physical theft.** This is the highest-value asset and the one most people would overlook |
| A2 | **Site addresses** | A site records a postal address; the tree maps items down to a shelf | **The single most sensitive field.** Everything else says what someone owns; this says where to drive to take it |
| A3 | **User credentials** | Password hashes, session cookies | Account takeover; password reuse damages the user elsewhere |
| A4 | **Uploaded files** | Photographs of possessions and premises, receipts, manuals, warranties | Photos leak interiors, serial numbers, and - via EXIF - GPS coordinates |
| A5 | **Share tokens** | Capability URLs printed on physical labels | A leaked token exposes a slice of A1/A2 without authentication |
| A6 | **Audit and movement history** | Who moved what, when | Reveals occupancy patterns - when a location is visited, and therefore when it is not |
| A7 | **Service availability** | The app and its data | An operator locked out of their own inventory; unrecoverable data loss |
| A8 | **Host and network** | The Docker host and its internal network | Full compromise; pivot to other services on the operator's LAN |
| A9 | **The audit trail itself** | The record of who did what, and when | An insider who can edit history can hide having taken something — which is why warehouse operations treat this as a primary asset, not a log |

**The defining insight of this threat model:** conventional web apps treat the database as the crown jewel because it holds *account* data. Here, the database is a **map to physical property**. A breach does not merely embarrass the operator - it hands a burglar a shopping list with addresses. Every design tradeoff below resolves in favour of protecting A1 and A2.

---

## 3. Actors

### Trusted
- **Operator** - runs the deployment, holds the `.env`, has shell and database access. Trusted absolutely; the system cannot defend against its own root.
- **Authenticated user** - owns their inventory tree. Trusted only with **their own** data. Not trusted with anyone else's, and not trusted to send well-formed input.

### Untrusted
- **Anonymous internet visitor** - can reach the login page, the registration page, and share URLs. Assumed hostile.
- **Share-link holder** - possesses a capability URL. May have obtained it legitimately (scanned a tag) or illegitimately (found a photo of a label online, read it over someone's shoulder, scraped it from a search index).
- **Physical visitor** - stands in front of a bin. Can read, clone, or rewrite an unlocked NFC tag.

### Adversary profiles

| Adversary | Goal | Capability | Priority |
|---|---|---|---|
| **Opportunistic scanner** | Any exploitable host | Automated tooling, no interest in this specific target | High - constant background traffic |
| **Burglar / reconnaissance** | Find valuable goods and their addresses | Browses whatever is publicly reachable; may scrape | **Highest - this is the adversary the domain uniquely attracts** |
| **Curious acquaintance** | Snoop on another user's inventory | A valid account on the same instance; will edit URLs and IDs | High - the classic IDOR attacker |
| **Griefer** | Deny the operator access | Knows a username; can hammer the login form | Medium |
| **Passer-by with a phone** | Tamper with labels | Can rewrite unlocked NFC tags | Low impact, trivially easy |

---

## 4. Trust boundaries

```
┌─ INTERNET ─ untrusted ──────────────────────────────────────────────────────────────┐
│  anonymous visitors · share-link holders · scanners                                 │
└──────────────────────────────────────────┬──────────────────────────────────────────┘
                                           │ ① TLS · the only published port
┌──────────────────────────────────────────▼──────────────────────────────────────────┐
│  caddy - TLS termination, body size cap, XFF normalisation                          │
└──────────────────────────────────────────┬──────────────────────────────────────────┘
                                           │ ② TLS over the docker network
┌──────────────────────────────────────────▼──────────────────────────────────────────┐
│  web (gunicorn / flask) - non-root, read-only rootfs                                │
│  ┌──────────────────────────────────────────────────────────────────────────────┐   │
│  │ ③ authentication  → is this a known user?                                    │   │
│  │ ④ authorisation   → do they own THIS object?                                 │   │
│  │ ⑤ input validation → is this data acceptable at all?                         │   │
│  └──────────────────────────────────────────────────────────────────────────────┘   │
└───────┬───────────────────┬─────────────────────┬────────────────────────┬──────────┘
        │ ⑥ DML-only        │ ⑦ authenticated     │ ⑧ clamd (plain)        │ ⑨ file I/O
┌───────▼───────┐   ┌───────▼───────┐   ┌─────────▼─────────┐   ┌──────────▼──────────┐
│ db (postgres) │   │ cache (redis) │   │ clamav (clamd)    │   │ uploads volume      │
│ internal net  │   │ internal net  │   │ internal + egress │   │ outside webroot     │
└───────────────┘   └───────────────┘   └───────────────────┘   └─────────────────────┘
```

| # | Boundary | Crossing rule |
|---|---|---|
| ① | Internet → Caddy | TLS only. The sole published port. Request bodies capped before reaching the app |
| ② | Caddy → web | TLS, verified against an internal CA. `X-Forwarded-For` is **overwritten**, never appended - a client-supplied value must never be believed, except from a proxy the operator has listed in `DOOM_TRUSTED_PROXIES` |
| ② | Caddy → web | Everything is proxied, including `/healthz`. It is the only unauthenticated application route besides login, registration and share pages: it touches no database, returns two bytes, and is exempt from the rate limiter because the container healthcheck polls it every ten seconds. Reachable on purpose; a probe learns only that something answers, and cannot make it cost anything |
| ③ | Anonymous → authenticated | Argon2id verification, rate limited, timing-equalised |
| ④ | Authenticated → **this** object | Ownership is a `WHERE` clause on every query. **The single most important boundary in the system** |
| ⑤ | Request data → application | Allowlist validation; models never built from raw form data |
| ⑥ | App → database | TLS, verified against an internal CA, plus an App role that holds DML only. Cannot `ALTER`, `DROP`, or read `pg_shadow` |
| ⑦ | App → cache | TLS, verified against an internal CA, and password-protected, on an internal-only network |
| ⑧ | App → clamav | Every upload's raw bytes scanned before anything is decoded; fails closed on a match, a timeout, or an unrecognised reply. clamd's `INSTREAM` protocol has no TLS to offer, so this hop alone stays plaintext behind the network boundary |
| ⑨ | App → filesystem | No user-controlled string ever reaches a filesystem path |

---

## 5. Threats - STRIDE against the boundaries

Each threat carries the control that answers it. `T-##` identifiers are cited by name in `SECURITY.md`.

### Spoofing

| ID | Threat | Control |
|---|---|---|
| T-01 | Credential brute force / password spraying | Argon2id (deliberately slow), 12-char minimum, common-password screening, per-IP rate limit, per-account lockout |
| T-02 | Username enumeration via error text or response timing | Identical error message both ways; a dummy hash verify runs when the user does not exist, equalising timing |
| T-03 | Session hijacking via cookie theft | `HttpOnly` (blocks JS access), `Secure` (blocks plaintext), `SameSite=Lax`, TLS everywhere |
| T-04 | Session fixation | Session ID rotated on every login |
| T-05 | Forged session cookie | `SECRET_KEY` required from the environment; startup **fails closed** if missing or default |
| T-06 | Stolen session outliving a password change | `session_version` compared in the user loader; a bump invalidates every existing session |
| T-07 | Rate-limit evasion by spoofing `X-Forwarded-For` | Caddy overwrites the header; `ProxyFix` trusts exactly one hop. Caddy trusts no upstream proxy unless `DOOM_TRUSTED_PROXIES` names one (D-50) |

### Tampering

| ID | Threat | Control |
|---|---|---|
| T-08 | SQL injection | ORM with bound parameters throughout; LIKE wildcards in a search term are escaped by SQLAlchemy (`icontains(..., autoescape=True)`), and no `text()` is built from user input. **Second layer:** the DML-only role means even a successful injection cannot `DROP` or escalate |
| T-09 | Cross-site request forgery | `CSRFProtect` globally; `SameSite=Lax`; no state change on a GET |
| T-10 | Mass assignment of `owner_id` / `visibility` / `share_token` | Objects built field-by-field from validated forms; never `**request.form` |
| T-11 | Path traversal via filename | Stored names are generated UUIDs. No user string reaches a path - **prevented by construction, not by filtering** |
| T-12 | Malicious upload (polyglot, embedded script, web shell) | Magic-byte sniff, allowlist, full decode-and-re-encode. SVG and archives rejected outright |
| T-13 | NFC tag rewritten by a passer-by | `makeReadOnly()` offered after writing; tags are treated as untrusted input regardless |
| T-14 | Host header poisoning of generated label URLs | URLs built from a configured `PUBLIC_BASE_URL`, never `request.host_url`. Caddy serves only `DOOM_DOMAIN` and the names in `DOOM_EXTRA_HOSTS`, and refuses any other name at the TLS handshake (D-50) |
| T-15 | Lost quantity update under concurrent scans | Row lock, then atomic `UPDATE … SET quantity = quantity + :delta`; never read-modify-write (D-18, D-45) |
| T-39 | Oversubscribed checkout - two people signing out the last unit at once | The invariant spans two tables, so arithmetic in SQL cannot carry it: the item row is taken with `SELECT … FOR UPDATE` before availability is computed |
| T-40 | SSRF via the barcode lookup | Provider from a dict in code, never a request; no user-supplied URL; redirects refused; private, loopback, link-local and every other non-global range (including 100.64.0.0/10) blocked (CWE-918) |
| T-41 | Hostile or broken lookup upstream | Connect and read timeouts, streamed body capped at 256 KB, only expected keys read, our own length limits applied (CWE-400) |
| T-42 | Inventory contents leaked to a third party | Lookup off by default, opt-in, stated in the UI, every call written to the audit log (CWE-200) |
| T-43 | **A printed barcode as an injection vector** | A barcode is arbitrary bytes anyone can print, arriving with the authority of a physical object. Single choke point `^[0-9]{8,14}$` (GS1 GTIN) before any use — form, database CHECK, and browser. A failing code is rejected, never stored. A scanned value is never navigated to (CWE-20, 89, 22) |
| T-44 | Search widening scope across accounts | Items and locations both start from `owned_query()`; ranking never relaxes the filter. Site addresses make this the worst case (CWE-639) |
| T-45 | Silent tampering with the audit trail | Rows hash-chained; `UPDATE` and `DELETE` revoked from the application role, so injection can append but never rewrite (CWE-117, 778) |
| T-46 | Disk exhaustion through uploads | Per-account quota checked before any write; identical files deduplicated (CWE-770) |
| T-47 | Cross-account inference through shared blobs | Deduplication scoped per owner, never globally — a shared blob would make deletion behaviour an oracle for who else holds the same file (CWE-200) |

### Repudiation

| ID | Threat | Control |
|---|---|---|
| T-16 | A user denies moving or deleting an item | `movements` ledger plus `audit_log` record actor, action, and time |
| T-17 | Forged log entries via newlines in user input | Structured JSON logging escapes field values |

### Information disclosure

| ID | Threat | Control |
|---|---|---|
| T-18 | **IDOR - reading another user's items, bins, or files** | Ownership filtered *inside* the query; a miss returns **404, never 403**, because 403 confirms existence |
| T-19 | XSS exfiltrating session or page content | Autoescaping on, zero `|safe` on user data (build-enforced), Markdown sanitised, CSP without `unsafe-inline` |
| T-20 | **A leaked share URL becoming a browsable catalogue of possessions** | Public views never render the parent chain or link to unshared nodes; no public index or search route exists; reduced serializer omits owner, address, and history; hard per-IP rate limits |
| T-21 | Search engines indexing shared pages | `X-Robots-Tag: noindex, nofollow` plus `robots.txt` disallow |
| T-37 | **A site address reaching a public share page** | `address` is absent from the public serializers by construction, not hidden by a template guard; a bin or shelf cannot hold an address at all |
| T-38 | Formula injection in the audit CSV export | Cells beginning `=`, `+`, `-`, `@` are prefixed so a spreadsheet treats them as text - the payload would otherwise execute on the machine of whoever opens the file |
| T-22 | GPS coordinates leaking from uploaded photographs | Re-encode through Pillow strips all EXIF |
| T-23 | Stack traces or DB errors exposing schema and paths | `DEBUG` forced off; generic error pages; users see only a correlation ID |
| T-24 | Direct URL access to the uploads volume bypassing authorisation | Caddy serves **no** file route for uploads; every file is fetched through an ownership-checked handler |
| T-25 | SSRF via the docs-link feature reaching `db`, `cache`, or metadata endpoints | User URLs are **never fetched server-side**. Link previews are out of scope for this reason |
| T-26 | Open redirect via `?next=` laundering a phishing link | `next` must be a single-slash relative path; protocol-relative `//evil.com` rejected |
| T-27 | Secrets committed to git or baked into an image layer | `.gitignore` / `.dockerignore` exclude `.env`, `*.pem`, `uploads/`; `.env.example` holds placeholders that fail loudly |

### Denial of service

| ID | Threat | Control |
|---|---|---|
| T-28 | Oversized upload exhausting disk or memory | Capped at the proxy *and* in the app, before the body is read |
| T-29 | Decompression bomb crashing the image pipeline | `Image.MAX_IMAGE_PIXELS` bounded |
| T-30 | Argon2 memory exhaustion via concurrent logins | Password length capped at 128; login rate-limited; worker count and container memory sized deliberately |
| T-31 | **Malicious account lockout - griefing a known username** | Lockout backoff **capped at 15 minutes** and self-expiring. Accepted tradeoff, reasoned in `DECISIONS.md` |
| T-32 | ReDoS via a pathological validation regex | Validation regexes are anchored and free of nested quantifiers |
| T-33 | Cache outage silently disabling rate limiting | Limiter **fails closed** on authentication and share routes; degraded mode logged loudly |

### Elevation of privilege

| ID | Threat | Control |
|---|---|---|
| T-34 | Container escape or host pivot after app compromise | Every service non-root, `no-new-privileges`, read-only rootfs: `web` (uid 10001) and `cache` (999) with `cap_drop: ALL`; `caddy` (10002) with exactly `NET_BIND_SERVICE`; `db` drops to `postgres` via the official entrypoint. `db`/`cache` on an internal-only network |
| T-35 | Database takeover following any injection | App role is neither superuser nor schema owner; migrations use a **separate** privileged DSN the app never holds |
| T-36 | A share token being mistaken for an authorisation grant | **The token identifies; the session authorizes.** Public routes resolve to a reduced view and expose no mutating endpoint |

---

## 6. Explicit non-goals

Stating these is part of the threat model. An undefended surface that has been reasoned about is a decision; one that has not is a vulnerability.

| Not defended | Why |
|---|---|
| A malicious operator or host root | **Self-hosted: not defended.** The operator holds the keys and the disk and is out of any application's reach. **Hosted: partly addressed, Planned** - which protection is chosen, and so how far an operator can read data, is undecided ([#66](https://github.com/crow50/DOOM/issues/66)). No operator-access protection exists today, so none is claimed |
| Data at rest on a stolen disk | **Self-hosted:** no application-level or disk encryption. Full-disk encryption is the operator's responsibility; this row is where that is stated. Backups are not encrypted either, and the README says to encrypt them before they leave the host. **Hosted:** envelope encryption is **Planned** ([#66](https://github.com/crow50/DOOM/issues/66)) and encrypting backups to a key made at setup is **Planned** ([#72](https://github.com/crow50/DOOM/issues/72)) |
| Compromised administrator workstation | Keylogged or session-stolen credentials are indistinguishable from legitimate use. There is no administrator role inside the application; this means the operator's own machine |
| Self-service password reset | **Open** ([#71](https://github.com/crow50/DOOM/issues/71)). It requires a delivery channel, which a self-hosted deployment cannot assume, and a reset flow is the single most-attacked flow in web authentication. Today recovery is the operator running `flask set-password` (D-12); `make unlock-user` only clears a lockout. The proposed shape is admin-approved and completed by the user with a second factor the admin does not hold |
| Organisations, roles, and sharing between accounts | **Not built, and now a goal: Planned** ([#67](https://github.com/crow50/DOOM/issues/67), a workspace layer above the user with roles, offboarding and inactivity lockout; role names are Open). Today the access model is personal-plus-share-link: an account sees only its own tree, and a share link shows one node. Roles add a privilege-escalation surface that this model does not yet cover |
| Regulated data (health, financial and similar) | **Not supported and not a design target**, self-hosted or hosted. **Planned** (tracker [#55](https://github.com/crow50/DOOM/issues/55)): state it in the README, the terms and the UI. Nothing states it in the README or the UI today, and no terms exist yet |
| Anti-automation on registration (CAPTCHA) | Self-hosted instances are not open registration targets at meaningful scale. Rate limiting is the proportionate answer. A shared deployment would need to revisit this (registration abuse is a hosted-readiness row) |
| Username enumeration on the registration form | Unavoidable - the form must say a name is taken. Mitigated by rate limiting, accepted openly |
| NFC tag cloning | Physically unpreventable with cheap NDEF tags. Handled by making the URL a low-value capability rather than a credential |
| Denial of service at network scale | Requires infrastructure the operator does not have. Application-layer limits only |

Planned and Open rows above cite an issue; none of them is a control that exists. To list the backlog, search this file for the words Planned and Open.

---

## 7. Residual risk

What remains after every control above is in place.

1. **A leaked share URL still discloses one node.** Mitigated by scope reduction, rate limiting, `noindex`, an optional PIN, and revocation by rotation - but a valid unrevoked token shows that bin's contents. This is inherent to printing a scannable label, and the optional PIN exists for cases where it is unacceptable.
2. **A determined griefer can impose repeated 15-minute lockouts** on a username they know. Bounded, not eliminated.
3. **A compromised user account exposes that user's entire inventory.** No inner boundary exists below the account.
4. **Photographs can leak context that EXIF stripping cannot reach** - a visible address on an envelope, a view through a window. No technical control addresses this; the demo documentation notes it as user guidance.
5. **The app is only as current as its dependencies.** `pip-audit`, Trivy and Renovate all run, and the lockfile is hash-pinned and drift-checked. Base images are pinned by digest, so a re-pushed tag goes unused until Renovate proposes it and it is merged - which holds back a same-tag security rebuild just as long. `curlimages/curl`, run by `make verify-internal-tls`, is not pinned. `PIPELINE-NOTES.md` records what runs where.
6. **clamd's wire protocol is plaintext.** `web` -> `clamav:3310` carries no TLS - clamd's `INSTREAM` protocol has none to offer - unlike the caddy->web, web->db and web->cache hops, which now require TLS verified against an internal CA (`CONTROL-12.3.1`/`12.3.3`, closed). `internal: true`, no route off the host, is the compensating position for this one remaining hop.
7. **A share token is still a secret in a URL.** Both logs now scrub it — the application's and gunicorn's, in the path and the `Referer` — but a capability URL can still be shoulder-surfed, pasted into a chat, or left in browser history. Rotation is the answer, not redaction.

---

## 8. How to read this alongside the code

| Question | Document |
|---|---|
| What are we defending, and against whom? | This file |
| Which control answers threat `T-##`, and where does it live? | [SECURITY.md](SECURITY.md) |
| Why *that* limit, algorithm, or tradeoff? | [DECISIONS.md](DECISIONS.md) |
| What would I add next, given more time? | [PIPELINE-NOTES.md](PIPELINE-NOTES.md) |
