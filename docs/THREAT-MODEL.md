# D.O.O.M. - Threat Model

*For: assessors, operators deciding whether to host DOOM for others, and anyone changing a control. Read first: the README. Covers: what is defended, from whom, and what is not.*

*Written before the implementation. Every control in [SECURITY.md](SECURITY.md) traces back to a threat named here, and every deliberate gap is recorded in [DECISIONS.md](DECISIONS.md) rather than left silent.*

---

## 1. What the system is

A self-hosted inventory management system. A user registers an account and builds a tree of physical places - **sites** (a geographic location, usually with an address), **zones** (a building or open yard within a site), **shelves** (fixed storage), and **bins** (anything you can carry) - recording items at any node in that tree. Any location can hold items directly; the tiers describe scale, not permission. Items carry descriptions, quantities, photographs, uploaded documents, and links to external documentation. Physical labels - QR codes and NFC tags - point at a stable URL for a bin or an item so that scanning a tote in a garage opens a page listing its contents.

The system is designed to run on hardware the operator controls: a laptop, a homelab server, a Raspberry Pi in a workshop.

**Current state.** DOOM is in development and runs as a single deployment, self-hosted by its maintainer, who is also its operator and its only trust root (see [HOSTED-READINESS.md](security/HOSTED-READINESS.md)). That deployment may be published on a public name or kept reachable only by a private one ([PRIVATE-ACCESS.md](PRIVATE-ACCESS.md)); the operator is the same person either way. There is no SaaS tenant, no billing, and no email infrastructure.

**Intended future.** The project is meant to grow into deployments run for others: a dedicated stack for each customer (one set of containers and one database each). A shared hosted mode, where unrelated customers share a database, is not planned ([D-60](DECISIONS.md)). None of that is built. This model describes what is true today and marks where the future state differs: a row that is **Planned** has a settled intent and an issue, a row that is **Open** is a question nobody has decided yet, and no control is listed as present unless it exists in the repository. Billing and email infrastructure are not designed.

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
| A10 | **Tenant key material and backups** | Every key and secret is listed in [KEYS](security/KEYS.md) (#61). Today this is the backups alone: `make backup` writes the database and the uploads volume as archives holding password hashes, TOTP secrets and every upload. **Encrypted to a public key once `make backup-key` has been run** (D-56, [#72](https://github.com/crow50/DOOM/issues/72)): this host keeps only the public half, and the private half is held by a person. Until it has been run, they are unencrypted, and `make backup` says so. **Planned:** keys for envelope encryption or customer-held protection, recovered through keyslots and a printed recovery kit with no escrow copy (D-52). The other keys named here do not exist yet | A stolen backup is a full disclosure of A1 to A4. Once keys exist, losing both the key and the recovery kit means losing the data |
| A11 | **Release artifacts and signing identity** | Today the image published to GHCR is unsigned and unattested; a tagged release promotes the exact image that was reviewed, and checks its image ID before publishing. **Planned:** signing, attestation and a protected release environment ([#85](https://github.com/crow50/DOOM/issues/85)) | A tampered image reaches every deployment that pulls it, and the operators of those deployments have no way to tell |

A10 and A11 matter little to one person running one instance and a great deal once other people's data sits on a host the operator runs. A10 is only the backups today; the keys it also names are not built.

**The defining insight of this threat model:** conventional web apps treat the database as the crown jewel because it holds *account* data. Here, the database is a **map to physical property**. A breach does not merely embarrass the operator - it hands a burglar a shopping list with addresses. Every design tradeoff below resolves in favour of protecting A1 and A2.

---

## 3. Actors

### Trusted
- **Self-hosting operator** - runs the deployment, holds the `.env`, has shell and database access. Trusted absolutely; the system cannot defend against its own root. This is the only operator that exists today, and it is what "operator" means in this model unless it says otherwise.
- **Hosting operator** *(future, Planned)* - runs the service for other people. Trusted to run it; whether it is also trusted to read their data depends on the operator-access protection, described under *Operator-access protections* below. **No protection above policy-only is claimed until one is built and verified** (D-52), so until then a hosting operator is trusted with the data, and today nothing is built.
- **Authenticated user** - owns their inventory tree. Trusted only with **their own** data. Not trusted with anyone else's, and not trusted to send well-formed input.
- **Organisation roles** *(future, Planned, names Open)* - a workspace layer above the user, with shared access, offboarding and inactivity lockout ([#67](https://github.com/crow50/DOOM/issues/67)). No organisation, workspace or role exists today: every account is personal.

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
| **Curious account** | Read another account's or workspace's data inside the same stack | A valid account; will edit IDs and URLs. Customers do not share a stack ([D-60](DECISIONS.md)), so this is the curious acquaintance inside one household or organisation | As for any account on that stack |
| **Griefer** | Deny the operator access | Knows a username; can hammer the login form | Medium |
| **Passer-by with a phone** | Tamper with labels | Can rewrite unlocked NFC tags | Low impact, trivially easy |

### Roles: today and proposed

Today the person who runs the deployment holds all operator and administrative power, through the host: the shell, the `.env`, the database, and the commands `flask set-password`, `unlock-user` and `revoke-sessions`. The application itself has no administrator and no role above a user.

| Role | Today | Proposed (future; not decided) |
|---|---|---|
| Operator | Exists. The only privileged actor, through the host | Stays. A hosting operator runs the service for others (see above) |
| Platform administrator | **Does not exist** | An account that administers the deployment (accounts, sign-in methods, SSO, backups, quotas) and, in admin mode, cannot read content ([#69](https://github.com/crow50/DOOM/issues/69), **Planned**) |
| User | Exists. Every registered account owns its own tree | Unchanged |
| Workspace roles | **Built, enforced route by route, and tested**: owner, manager, member, read-only (D-55). People are added by a single-use invitation code from an owner (only its hash is stored, it expires, it can be revoked, and making someone an owner asks for the password again) and removed by an owner, which ends their sessions at once. Until an owner invites someone, every account is the sole owner of its own workspace | Roles inside an organisation, with invites and offboarding ([#67](https://github.com/crow50/DOOM/issues/67), **Planned**) |

**The word "admin" already means three things**, and this model keeps them apart. `doom_admin` is the PostgreSQL role that owns the schema and runs migrations; it is not an application role and the application never holds it (T-35). The *platform administrator* and *admin mode* are proposed application concepts that do not exist yet. The proposal in [#69](https://github.com/crow50/DOOM/issues/69) is to keep `doom_admin` as the database owner and call the application concept platform administration; that vocabulary is **not decided**, and the rows below use "admin" only for the proposed concepts.

### Operator-access protections

Vocabulary for what a hosting operator can and cannot read, weakest to strongest. The documents claim only the strongest one that is built and verified. **Today: none.**

1. **Policy only** - no standing access, break-glass only, a customer-visible access log.
2. **Customer-held keys** - the customer can revoke, but the server sees plaintext while it processes it. A passphrase unwrapped on the server does not stop an operator who patches the server.
3. **Attested hardware** - the operator cannot read memory and clients can verify that. Trust moves to the chip vendor.
4. **Client-side keys** - the server holds only ciphertext. The cost is server-side scanning, image re-encoding and search.

**What is claimed:** none, until something above policy-only is built and verified. **Key recovery, once keys exist:** several keyslots plus a printed recovery kit, with no escrow copy held by the operator. Both are D-52.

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
| ⑩ | Hosting operator → host | **Planned, not built.** No standing shell; break-glass only, logged off the host (D-52, [#77](https://github.com/crow50/DOOM/issues/77)). Today the self-hosting operator has a shell by design, and logs are not shipped off the host |
| ⑪ | Customer → customer | **Not a boundary inside DOOM, by design** ([D-60](DECISIONS.md)): every customer has a stack of their own, so the boundary between customers is the stack. Between accounts and workspaces inside one stack the ownership filter (④) and the roles of D-55 apply and exist today. No row-level security policy exists and none is planned |

| ⑫ | Browser → application | **Present.** The user's device is outside the operator's control. Controls limit what it keeps and what it sends: the session cookie's flags and lifetime, anti-caching on signed-in pages, the referrer policy, the CSP and the other response headers, and clearing site data on sign-out (T-69 to T-76). Malware or a malicious extension on the device stays a non-goal (section 6). This is the far end of ①, seen from the device rather than the network |

The diagram above shows the boundaries that exist, from ① to ⑨. ⑩ and ⑪ are listed so the backlog is in one place, and are not drawn. ⑫ is the same hop as ①.

### What the browser stores and sees

| What | Held where, and for how long | What limits the exposure |
|---|---|---|
| **Session cookie** `__Host-doom_session` | In the browser. A signed token: the server keeps no session store for its contents, so what identifies the user travels in it, with the CSRF token. Ends 12 hours after sign-in, or after 60 minutes unused | `HttpOnly`, `Secure`, `SameSite=Lax`, the `__Host-` prefix (T-69); signed with SHA-256; a revoked or older `session_version` is refused server-side |
| **Page cache and history** | In the browser, for every signed-in page the user opened | `Cache-Control: no-store` on signed-in responses and `Clear-Site-Data` on sign-out (T-70). History still records the URLs, which mostly hold identifiers; a search term sits in its URL |
| **URLs, including share tokens and label URLs** | History, bookmarks, a pasted link, the printed label itself | `Referrer-Policy: same-origin`, so a token never travels to another site (T-71); tokens scrubbed from both server logs; rotation is the remedy for a leaked one (T-76) |
| **Browser storage** | Nothing. No `localStorage`, `sessionStorage`, IndexedDB, service worker or Cache API is used by the application's four scripts | There is nothing stored there to steal |
| **Page content** | Rendered in the page | CSP `default-src 'self'` with `connect-src`, `form-action` and `frame-ancestors` limited to the site: no third-party request is made. The barcode lookup runs on the server and is off by default (T-40 to T-42) |

**The five-minute check.** On a signed-in page, open the browser's developer tools. *Network*, then any page request, shows the response headers: `Cache-Control: no-store`, `Content-Security-Policy`, `Referrer-Policy: same-origin`, `X-Frame-Options`, `Permissions-Policy`, `Strict-Transport-Security`. *Application*, then *Cookies*, shows `__Host-doom_session` with `HttpOnly`, `Secure` and `SameSite=Lax`, and no other cookie. Anything missing there is a gap, and the tests named in the rows below should have failed first.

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
| T-77 | The egress helper is abused to reach somewhere it should not, or to carry something out | It answers one question (an 8 to 14 digit barcode) for one provider fixed by the operator, never by the request; no URL, host or provider is accepted from the caller; it holds no secrets, no database access and no user data; its request goes to a validated public address, pinned, with timeouts, a size cap and no redirects (T-40, T-41); the barcode is not logged. It sits on `internal`, which only DOOM's own containers can reach, over plain HTTP like the telemetry receivers (D-57). `web` keeps no route off the host | A compromised `web` can ask the helper for a lookup and see the provider's answer, and nothing else. A compromised helper can reach the internet but holds nothing worth taking | Present when enabled (D-63) |
| T-43 | **A printed barcode as an injection vector** | A barcode is arbitrary bytes anyone can print, arriving with the authority of a physical object. Single choke point `^[A-Za-z0-9._-]{4,40}$` before any use — form, database CHECK, and browser (D-76; it was 8 to 14 digits until vendors' part numbers with letters were refused). No quote, semicolon, angle bracket, space, colon, slash or backslash can pass. A failing code is rejected, never stored. A scanned value is never navigated to, and only a GTIN (8 to 14 digits) is ever sent to an outside lookup (T-40 to T-42). The scanner reads linear formats only, never QR, so our own labels cannot be scanned in as a barcode (CWE-20, 89, 22) |
| T-44 | Search widening scope across accounts | Items and locations both start from `owned_query()`; ranking never relaxes the filter. Site addresses make this the worst case (CWE-639) |
| T-45 | Silent tampering with the audit trail | Rows hash-chained; `UPDATE` and `DELETE` revoked from the application role, so injection can append but never rewrite (CWE-117, 778) |
| T-46 | Disk exhaustion through uploads | Per-account quota checked before any write; identical files deduplicated (CWE-770). A deleted item goes to the trash and its files stay and **keep counting** until it is purged, so deleting is not a way round the quota (D-58) |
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

### Browser and user device

Boundary ⑫. These identifiers follow T-68 because T-48 to T-68 were taken before this section landed; they are present controls, not planned ones, except where a row says otherwise. T-69 extends T-03, and T-71 extends T-20.

| ID | Threat | Control |
|---|---|---|
| T-69 | Session cookie stolen or replayed | `__Host-doom_session` with `Secure`, `HttpOnly` and `SameSite=Lax` (`config.py`); 12-hour absolute lifetime and 60-minute idle timeout (`validation.py`, enforced in `blueprints/auth.py`); the account page lists every signed-in device and ends one on request (`blueprints/account.py`); password re-entry before the actions listed in the check below (`security/reauth.py`). A stolen cookie still works until it expires or is ended, which is residual risk 3. Pinned by `test_session_timeouts.py` |
| T-70 | Authenticated pages cached after sign-out | `Cache-Control: no-store`, `Pragma: no-cache` and `Vary: Cookie` on every signed-in response except static assets and the two public routes (`security/headers.py`); share pages carry `no-store` too; `Clear-Site-Data: "cache", "cookies", "storage"` on sign-out (`blueprints/auth.py`), which only browsers that implement it, over HTTPS, honour. Pinned by `test_asvs_l2.py` (`no-store`) and `test_asvs_l1_closure.py` (`Clear-Site-Data`) |
| T-71 | Secrets in URLs leak through the Referer header | `Referrer-Policy: same-origin` (`security/headers.py`, `caddy/Caddyfile`): nothing leaves the origin. It is deliberately not `no-referrer`, which also strips the Referer from the site's own form posts and makes Flask-WTF's HTTPS check reject every one of them. Share tokens are scrubbed from the application log and gunicorn's, in the path and in the Referer (`security/logging.py`). Pinned by `test_headers.py` |
| T-72 | Clickjacking and content sniffing | CSP `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy` of `same-origin` (`security/headers.py`, repeated at the edge by `caddy/Caddyfile`). `test_headers.py` pins the CSP, `X-Frame-Options` and `nosniff`; the two cross-origin policies are not pinned by a test |
| T-73 | Injected content abusing browser features | `Permissions-Policy` allows `camera=(self)` for QR scanning and denies accelerometer, geolocation, gyroscope, magnetometer, microphone, payment and usb (`security/headers.py`); the CSP limits where injected content can send anything. **There is no NFC directive**: the Web NFC calls in `static/js/nfc.js` are not limited by this header, and whether to add one is **Open** (tracker [#55](https://github.com/crow50/DOOM/issues/55)). Pinned by `test_headers.py` |
| T-74 | A TOTP code replayed inside its window | The last accepted time step is stored per user (`totp_last_step`, `models.py`) and a step at or below it is refused (`blueprints/auth.py`, `security/totp.py`). Pinned by `test_totp.py` and `test_mfa.py` |
| T-75 | Interception after users learn to click through certificate warnings | `Strict-Transport-Security: max-age=31536000; includeSubDomains` is sent **unconditionally**, by the application (`security/headers.py`) and by Caddy (`caddy/Caddyfile`), with no `preload`. It is not gated on the certificate being publicly trusted. On the default internal CA a browser shows a warning the user has to accept once, and nothing here makes that warning rarer. Whether HSTS should wait for a publicly trusted certificate is **Open** ([#88](https://github.com/crow50/DOOM/issues/88)). Pinned by `test_headers.py` |
| T-76 | A share or NFC URL replayed by whoever holds it | Replayable by design: the URL is the capability (T-20, T-36). Bounded by per-IP rate limits, an optional PIN, `noindex`, rotation, and an **optional expiry** chosen when sharing is saved, which is off by default: the lookup that turns a token into a page ignores a link past its time, so it answers 404 exactly as for an unknown token (`nodes.py`, `blueprints/labels.py`, `models.py`). The NFC URL is the same link, so it expires with it. Switching sharing off keeps the token by default (a printed label is meant to be permanent), so a link switched off and on again is the same URL; the owner can tick *retire* when switching off, or use the rotate action, to retire it for good (D-51). Pinned by `test_share_expiry.py` |
| T-78 | Abuse of opt-in email password reset (account enumeration, inbox flooding, token theft, header injection, MFA bypass, or egress escape) | Opt-in and off by default (`PASSWORD_RESET_DELIVERY` unset -> `/reset/request` and `/reset/email` return 404). Only verified email addresses (confirmed via a one-time code entered while signed in; changing email requires password re-authentication per ASVS 7.5.1) can trigger a reset. `POST /reset/request` returns one generic response regardless of account existence or delivery failure (T-02), bounded by per-IP rate limits (`RESET_REQUEST_RATE_LIMIT`) and a per-account cooldown (`PASSWORD_RESET_COOLDOWN_SECONDS`). Reset tokens are 256-bit random values stored only as SHA-256 hashes (`password_reset_tokens`), single-use, 30-minute TTL, invalidated on reissue or password change, never logged, and carried in the URL fragment (`/reset/email#<token>`, built from `PUBLIC_BASE_URL`, ASVS 14.2.1 / T-14) then scrubbed by `static/js/reset-link.js`. Recipient and subject reject CR/LF/NUL against SMTP header injection. Completing a reset ends all sessions (T-06) and **never touches TOTP** (CONTROL-6.4.3). `web` stays off `edge`: delivery uses an atomic mode-`0600` outbox spool or an internal webhook / opt-in `mail` egress helper (`egress/mail_helper.py`, D-78). Pinned by `test_email_password_reset.py` and `tools/tests/test_compose_egress.py` |
| T-79 | WebAuthn passkey replay, cross-origin phishing, silent enrolment from a borrowed session, or cloned authenticator | Challenges are 32-byte random values stored in the signed session with a 120-second TTL and popped immediately on completion (`blueprints/auth.py`, `blueprints/account.py`). `Fido2Server` enforces `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGINS` derived from `PUBLIC_BASE_URL` (never `Host`, T-14), rejects cross-origin frames (`verify_top_origin=reject_cross_origin`), requires `UP` and `UV` (`userVerification="required"`), uses empty `allowCredentials` (zero username enumeration, T-02), and rejects non-advancing non-zero `sign_count` values (`PasskeyCloneError`, audited as `passkey_clone_suspected`). Enrolment requires password re-authentication plus a current TOTP code when TOTP is enabled (ASVS 7.5.1); removal requires password re-authentication and is owner-scoped; account deletion and `flask reset-passkeys` erase all credentials and end sessions (`security/passkeys.py`, D-79). Pinned by `test_passkeys.py` |

**Check, not a claim: re-authentication for sensitive actions.** The password is asked for again before changing the password, changing the email address, ending a session, starting or disabling two-factor sign-in, and regenerating recovery codes (`security/reauth.py`, called from `blueprints/account.py` and `blueprints/auth.py`). It is **not** asked for before deleting an item or a location, rotating a share link or setting a share PIN, which are guarded by a confirmation page and CSRF only. Treat any sensitive action not in the first list as not covered.

### Planned and Open - not built

Threats that arise once DOOM is run for others. No control in the repository fully answers any of them, so none is in [SECURITY.md](SECURITY.md), which maps built controls only; the *Today* column says what does exist. Search this file for Planned or Open to list the whole backlog. T-57 to T-68 come from [#60](https://github.com/crow50/DOOM/issues/60): roles, admin mode, first-run setup, backups, logs, SSO and import. All of them are future, and none is Present.

| ID | Threat | Today | Intended control | Status |
|---|---|---|---|---|
| T-48 | Cross-account read through a missing ownership filter, inside one stack | The ownership filter alone (T-18, T-44), with a test that classifies every route and a cross-account test (`test_authz_coverage.py`). No second layer | None. Postgres row-level security was considered and is parked ([D-60](DECISIONS.md), `.out-of-scope/shared-tenancy-rls.md`): it would catch a forgotten filter, not a compromised `web` process | **Not planned** |
| T-49 | Hosting operator reads customer data | Nothing. No operator-access protection exists, and none is claimed | A protection above policy-only, built and verified before any is claimed (D-52); which one is not chosen yet | **Planned**, [#66](https://github.com/crow50/DOOM/issues/66) |
| T-50 | Customer-held key lost, so data is unrecoverable | No customer-held keys exist | Several keyslots plus a printed recovery kit, with no escrow copy, because escrow puts the operator back in the trust path. A customer who loses both the key and the kit loses the data, and is told so when the key is made (D-52) | **Planned**, [#66](https://github.com/crow50/DOOM/issues/66) |
| T-51 | A backup leaks, or cannot be restored | Archives are `0600` in a `0700` directory and **not encrypted**, so a leaked backup is a full disclosure. Restore is proven on every push by the restore drill ([#83](https://github.com/crow50/DOOM/issues/83), closed), for unencrypted backups only | Encrypt to a public key made at setup, then drill the encrypted path | Leak: **Planned**, [#72](https://github.com/crow50/DOOM/issues/72). Restore: covered today for unencrypted backups |
| T-52 | Staff escalate inside an organisation; departed staff keep access | **Escalation: answered in code.** Every route is checked against a role table, deny by default, and `tests/test_roles.py` requests every route as every role. **Departed staff: answered.** An owner can remove a member, which ends their sessions at once and keeps the inventory. For when nobody remembers, a workspace can switch on an **inactivity lockout** (off by default, 90 days): a member who comes back after the period is locked out until an owner reactivates them. **Owners are never locked out**, so an owner who has left and was never removed is not caught by it | Roles, offboarding and inactivity lockout in a workspace layer | **Built**, [#67](https://github.com/crow50/DOOM/issues/67); audit events carry the workspace |
| T-53 | Integration abuse: SSRF, webhook targets, leaked tokens | No integration exists. The barcode lookup is the one outbound call (T-40 to T-42), and user URLs are never fetched (T-25) | A threat entry before each integration ships | **Planned**, [#78](https://github.com/crow50/DOOM/issues/78) |
| T-54 | Compromised release artifact | Base images pinned by digest and dependencies by hash. A tagged release promotes the reviewed image and refuses to publish if its image ID differs. Images are **not signed or attested**, and no protected environment gates publishing | Sign and attest released images; a release environment | **Planned**, [#85](https://github.com/crow50/DOOM/issues/85) |
| T-55 | Certificate lapse or downgrade on a hosted stack | `make verify-cert` is a manual check. Nothing runs it on a schedule and nothing alerts on expiry | Monitored renewal, expiry alerts, a scheduled `verify-cert` | **Planned**, [#256](https://github.com/crow50/DOOM/issues/256) |
| T-56 | Host log loss or tampering | Structured JSON to stdout, not shipped off the host (SECURITY.md, accepted risk 6). The database audit chain (T-45) covers application events, not the host | Ship logs off the host and alert on authentication and denial events; would close CONTROL-16.4.3, which is not met today | **Planned**, [#77](https://github.com/crow50/DOOM/issues/77) |
| T-57 | A stranger signs in first on a reachable fresh server and becomes admin | No admin concept exists: registration creates an ordinary user, so there is nothing to take. The threat exists only if the first account is made an administrator | A one-time setup token printed once in the logs; the setup routes removed once setup completes | **Planned**, [#70](https://github.com/crow50/DOOM/issues/70) |
| T-58 | A script on a user-mode page switches into admin mode | No admin mode exists | Step-up re-authentication (password and TOTP), a separate short-lived admin session, and a CSRF token on the switch | **Planned**, [#69](https://github.com/crow50/DOOM/issues/69) |
| T-59 | An admin reads content through the console | No admin console exists. The operator can read everything through the host and the database (section 6). The TOTP seed is **sealed** (AES-256-GCM, bound to the user id) in `users.totp_secret_enc` with a key held in a file outside the database ([#65](https://github.com/crow50/DOOM/issues/65)), so reading the table or a dump no longer yields codes; the process that holds the key (`web`) can still open every seed. Column-level `REVOKE` for a future admin role is not built | Admin routes use a database role with no content access, and row-level security returns no content rows in admin mode; tests assert both. **Scope: this defends against a human admin and bugs in the admin console. It does not defend against a compromised `web` process**, which holds the credentials for every role it connects as, and it does not defend against the operator. It also cannot mean what it says until column access to the seed is withheld from that role too, because a role that can run as `web` can open the seed and pass the step-up | **Planned**, [#69](https://github.com/crow50/DOOM/issues/69), after [#65](https://github.com/crow50/DOOM/issues/65) |
| T-60 | An admin becomes a user by resetting their password | No email reset and no admin. The operator can set any password with `flask set-password`, or issue the person a one-time reset code (`flask issue-reset-code`, D-62); either ends that account's sessions and neither touches the second factor | The admin approves; the user completes the reset with a factor the admin does not hold; sessions are revoked; the user sees it in their own audit view | **Open** (the all-factors-lost case), [#71](https://github.com/crow50/DOOM/issues/71) |
| T-61 | A backup is downloaded in plaintext | Archives are unencrypted and exist only on the host; no route serves a backup. Backups are a proposed platform-administration function ([#69](https://github.com/crow50/DOOM/issues/69)), which is when a download path would appear | Encrypt to a public key made at setup | **Planned**, [#72](https://github.com/crow50/DOOM/issues/72) |
| T-62 | Logs carry content or personal data | Sensitive keys are redacted and share tokens scrubbed in both logs, and the access log drops the query string. The access log still records client IP, user agent and path, and no test asserts that logs carry no content fields | Log only UUIDs, event types and outcomes; a test fails the build on content fields | **Planned**, [#77](https://github.com/crow50/DOOM/issues/77) |
| T-63 | The last admin is lost or locked out | No admin exists. Recovering any account today is the operator running `flask set-password` on the host | Recovery codes at setup, a warning when only one admin exists, and documented host-level recovery | **Planned**, [#70](https://github.com/crow50/DOOM/issues/70) |
| T-64 | An SSO account is linked or taken over through a changed email | No SSO exists; accounts are local, with a password and optional TOTP | Key accounts on issuer and `sub`, never email; verify issuer and audience; validate state, nonce and PKCE; keep a local break-glass admin | **Planned**, [#73](https://github.com/crow50/DOOM/issues/73), after [#67](https://github.com/crow50/DOOM/issues/67) |
| T-65 | Metadata (UUIDs, sizes, timestamps) shows activity patterns | No admin view exists. The operator can read all metadata in the database, and A6 already notes that history reveals occupancy | Minimum exposure: no per-item counts, coarse sizes, the same in admin mode | **Open**, [#69](https://github.com/crow50/DOOM/issues/69) |
| T-66 | The private backup key is lost, or stored beside the backups | No backup key exists | Shown once with a save confirmation or shipped to a vault; kept apart from the backups; the restore drill proves it works | **Open**, [#72](https://github.com/crow50/DOOM/issues/72) |
| T-67 | Bulk import bypasses per-field validation or the per-account quota | No import path exists. Single-item forms enforce the limits in `validation.py`, and uploads the per-account quota (T-46) | Every row goes through the `validation.py` limits and the same quota check as a normal upload; a dry-run preview; hostile files tested | **Planned**, [#76](https://github.com/crow50/DOOM/issues/76) |
| T-68 | An import format carries external URLs the server fetches | No import path exists, and user URLs are never fetched (T-25) | Off by default with an allowlist, timeouts, size caps, no redirects and private ranges blocked; **or** import never fetches and asks for a re-upload | **Open** (design choice), [#76](https://github.com/crow50/DOOM/issues/76) |

---

## 6. Explicit non-goals

Stating these is part of the threat model. An undefended surface that has been reasoned about is a decision; one that has not is a vulnerability.

| Not defended | Why |
|---|---|
| A malicious operator or host root | **Self-hosted: not defended.** The operator holds the keys and the disk and is out of any application's reach. **Hosted: partly addressed, Planned** - which protection is built decides how far an operator can read data, and none above policy-only is claimed until one is built and verified (D-52, [#66](https://github.com/crow50/DOOM/issues/66)). No operator-access protection exists today |
| Data at rest on a stolen disk | **Self-hosted:** no application-level or disk encryption. Full-disk encryption is the operator's responsibility; this row is where that is stated. Backups are not encrypted either, and the README says to encrypt them before they leave the host. **Hosted:** envelope encryption is **Planned**, and becomes work when the first deployment for another customer is committed (D-52, [#66](https://github.com/crow50/DOOM/issues/66)) and encrypting backups to a key made at setup is **Planned** ([#72](https://github.com/crow50/DOOM/issues/72)) |
| Compromised administrator workstation | Keylogged or session-stolen credentials are indistinguishable from legitimate use. There is no administrator role inside the application; this means the operator's own machine |
| Compromised user device or browser | Malware, a malicious extension or a keylogger on the user's own device can read what the user reads and send what the user sends. The controls at boundary ⑫ limit what a browser keeps; they do not make a hostile device safe |
| Self-service password reset | **Not built, by design** (D-12). It requires a delivery channel, which a self-hosted deployment cannot assume. What exists instead is an **operator-issued one-time code** (D-62): the operator runs `flask issue-reset-code`, hands the code over in person, and the person sets a new password at /reset. It works once, for an hour, and five wrong tries burn it; it never bypasses the second factor. `flask set-password` remains; `make unlock-user` only clears a lockout. Email-based reset stays Open ([#71](https://github.com/crow50/DOOM/issues/71)) |
| Organisations, roles, and sharing between accounts | **Partly built** ([#67](https://github.com/crow50/DOOM/issues/67)): the workspace owns the data, four roles are enforced, and an owner can invite people with a single-use code, change their role and remove them. A workspace can switch on an inactivity lockout for members who stay away (owners are exempt), and every audit event records the workspace it happened in. An account sees only the workspaces it belongs to, and a share link shows one node. Roles add a privilege-escalation surface that this model covers only for the routes that exist |
| Regulated data (health, financial and similar) | **Not supported and not a design target**, self-hosted or hosted. **Planned** (tracker [#55](https://github.com/crow50/DOOM/issues/55)): state it in the README, the terms and the UI. Nothing states it in the README or the UI today, and no terms exist yet |
| Anti-automation on registration (CAPTCHA) | Self-hosted instances are not open registration targets at meaningful scale. Rate limiting is the proportionate answer. A deployment run for others with open registration (a stack each, D-60) would need to revisit this (registration abuse is a hosted-readiness row) |
| Username enumeration on the registration form | Unavoidable - the form must say a name is taken. Mitigated by rate limiting, accepted openly |
| NFC tag cloning | Physically unpreventable with cheap NDEF tags. Handled by making the URL a low-value capability rather than a credential |
| Denial of service at network scale | Requires infrastructure the operator does not have. Application-layer limits only |

Planned and Open rows above cite an issue; none of them is a control that exists. To list the backlog, search this file for the words Planned and Open.

---

## 7. Residual risk

What remains after every control above is in place.

1. **A leaked share URL still discloses one node.** Mitigated by scope reduction, rate limiting, `noindex`, an optional PIN, an optional expiry, and revocation by rotation - but a valid unrevoked token shows that bin's contents. This is inherent to printing a scannable label, and the optional PIN exists for cases where it is unacceptable.
2. **A determined griefer can impose repeated 15-minute lockouts** on a username they know. Bounded, not eliminated.
3. **A compromised user account exposes that user's entire inventory.** No inner boundary exists below the account.
4. **Photographs can leak context that EXIF stripping cannot reach** - a visible address on an envelope, a view through a window. No technical control addresses this; the demo documentation notes it as user guidance.
5. **The app is only as current as its dependencies.** `pip-audit`, Trivy and Renovate all run, and the lockfile is hash-pinned and drift-checked. Base images are pinned by digest, so a re-pushed tag goes unused until Renovate proposes it and it is merged - which holds back a same-tag security rebuild just as long. `curlimages/curl`, run by `make verify-internal-tls`, is not pinned. `PIPELINE-NOTES.md` records what runs where.
6. **clamd's wire protocol is plaintext.** `web` -> `clamav:3310` carries no TLS - clamd's `INSTREAM` protocol has none to offer - unlike the caddy->web, web->db and web->cache hops, which now require TLS verified against an internal CA (`CONTROL-12.3.1`/`12.3.3`, closed). `internal: true`, no route off the host, is the compensating position for this one remaining hop.
7. **A share token is still a secret in a URL.** Both logs now scrub it — the application's and gunicorn's, in the path and the `Referer` — but a capability URL can still be shoulder-surfed, pasted into a chat, or left in browser history. Rotation is the answer, not redaction.

Three more apply once DOOM is run for others. None describes today's single self-hosted deployment, where the operator is the owner.

8. **"Operator-blind" is a policy, not a guarantee, until a stronger protection ships.** No operator-access protection is claimed, in the same way no ASVS level is claimed (`docs/security/SUMMARY.md`). Until one is built and verified, a hosting operator is trusted with the data (D-52).
9. **Key recovery trades convenience against blindness.** Escrow lets a customer who loses a key recover data, and puts the operator back in the trust path. The decision is keyslots plus a printed recovery kit and no escrow (D-52), so a customer who loses both loses the data.
10. **Inside a stack, isolation between accounts and workspaces depends on the ownership filter alone.** There is no row-level security and none is planned ([D-60](DECISIONS.md)): between customers the boundary is the stack, and row-level security would catch a forgotten filter, not a compromised `web` process.

---

## 8. How to read this alongside the code

| Question | Document |
|---|---|
| What are we defending, and against whom? | This file |
| Which control answers threat `T-##`, and where does it live? | [SECURITY.md](SECURITY.md) |
| Why *that* limit, algorithm, or tradeoff? | [DECISIONS.md](DECISIONS.md) |
| What would I add next, given more time? | [PIPELINE-NOTES.md](PIPELINE-NOTES.md) |
