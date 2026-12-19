# Telemetry (opt-in): error reports and feature-use counts

Off by default. Nothing is sent, and no thread or SDK is started, until an
operator sets the variables below. The code is `app/doom/telemetry.py`; its
tests are `app/tests/test_telemetry.py`.

## What it does

| | Where it goes | Turned on by |
|---|---|---|
| **Error reports**: an unhandled exception or a 5xx, as a stack trace | A Sentry-compatible receiver (GlitchTip) | `SENTRY_DSN` |
| **Feature-use counts**: one event per use of a feature in `telemetry.FEATURES`, e.g. `item_moved`, `label_opened`, `barcode_lookup` | Umami | `UMAMI_URL` **and** `UMAMI_WEBSITE_ID` |

Which features are counted is a fixed list in code (16 names). A feature counts
when it *succeeded*: a form that failed validation, or a page that was only
opened, is not a use.

## What is never sent

By construction, not by filtering:

- **No request data.** The Sentry Flask integration is not enabled, so the SDK never sees a URL, header, cookie, form field or query string. (URLs here hold object ids and share tokens.)
- **No identity.** No user id or name, no IP address, no user agent. The Umami call is made by the server, so the receiver sees the server's address, not a person's. The SDK's `data_collection` has every category switched off, and a test asserts it.
- **No content.** Item names, notes, locations, barcodes and search terms never reach the module; `track()` accepts a name from the fixed list and drops anything else.
- **No exception messages.** Database errors quote the row (`Key (username)=(…) already exists`), so only the exception *type* and the stack (file, function, line) are kept. No local variables, no source lines, no breadcrumbs, no sessions, no tracing.
- **No device identifiers or location.** Nothing reads them.

A slow or unreachable receiver costs a request nothing: counts go through a
bounded queue to a background thread (2 s timeout, dropped on failure), and
reporting an exception never raises.

## Egress: the decision this needs

`web` has no route off the host on purpose (`docker-compose.yml`: networks
`proxy` and `internal`, both `internal: true`; ASVS 5.0.0-13.2.4 and 13.2.5; an
SSRF has nowhere to go). Telemetry has to leave, so **setting the variables
does nothing until the operator gives `web` a way to reach a receiver.** The
sends then fail quietly. Options, least to most permissive:

1. **A relay on `internal` (recommended).** A tiny container on `internal` and `edge` that forwards only `POST /api/<project>/envelope/` and `POST /api/send` to fixed upstreams. `web` stays deny-all and reaches only the relay (`SENTRY_DSN=http://<key>@telemetry-relay:8080/<project>`, `UMAMI_URL=http://telemetry-relay:8080`). The upstream can be GlitchTip and Umami on the LAN or, from anywhere else, the public envelope host.
2. **Add `edge` to `web`.** The route `POLICIES.md` §9 already describes for the barcode lookup. It gives the application full outbound access, including the LAN, which is exactly what the current design avoids.

Neither is done here. Both change the network posture and are a reviewable
change of their own.

## Turning it on

1. Create a GlitchTip project for DOOM and copy its DSN; create (or pick) an Umami site and copy its website id.
2. Set `SENTRY_DSN` (or `SENTRY_DSN_FILE`), `UMAMI_URL`, `UMAMI_WEBSITE_ID` in `.env`, and optionally `SENTRY_ENVIRONMENT`. Releases are tagged `doom@<version>`.
3. Decide the egress route above, then `make up`.
4. Check: trigger a test error (or watch GlitchTip) and move an item; the Umami site gets an `item_moved` event with hostname `doom`.

The Umami endpoint needs a browser-like `User-Agent` or it silently drops the
event; the module sends `Mozilla/5.0 (compatible; DOOM-server)`.

## Per-user consent

This is **operator** opt-in. Events carry no account, so there is nothing per
user to consent to, and a counted feature cannot be traced to a person. If DOOM
is ever run for other people, add an account-level switch before turning it on
for them.
