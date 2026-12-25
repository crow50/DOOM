# Telemetry (opt-in): error reports and feature-use counts

*For: an operator who wants error reports or feature counts. Read first: the README's quick start. Covers: what is sent and what never is, how to turn it on, and the internal-only network that carries it (D-57).*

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

## Egress: an internal-only network (D-57)

`web` has no route off the host on purpose (`docker-compose.yml`: networks `proxy` and `internal`, both
`internal: true`; ASVS 5.0.0-13.2.4 and 13.2.5; an SSRF has nowhere to go). Telemetry is sent over a third
network instead of giving `web` general outbound access:

- `doom-telemetry`, created by the operator with `docker network create --internal doom-telemetry`: no route to
  the internet or the LAN. Only `web`, GlitchTip and Umami are on it.
- `web` joins it through the operator's own `docker-compose.override.yml`, copied from
  `docker-compose.override.example.yml`. The base `docker-compose.yml` is unchanged, so a default install has no such route.
- The cost, and why it was accepted, are in D-57: `web` can reach the two services' full interfaces (behind their
  logins), and the traffic is plain HTTP inside that network.

Setting the variables without the network does nothing: the sends fail quietly and the app is unaffected.

## Turning it on

1. Create a GlitchTip project for DOOM and copy its DSN; create (or pick) an Umami site and copy its website id.
2. Set `SENTRY_DSN` (or `SENTRY_DSN_FILE`), `UMAMI_URL`, `UMAMI_WEBSITE_ID` in `.env`, and optionally `SENTRY_ENVIRONMENT`. Releases are tagged `doom@<version>`. On the same host as the receivers, the names on the network are `http://<key>@sentry-glitchtip:8000/<project id>` and `http://umami:3000`.
3. Create the network, attach GlitchTip and Umami, copy the override file (see above), then `make up`.
4. Check: trigger a test error (or watch GlitchTip) and move an item; the Umami site gets an `item_moved` event with hostname `doom`.

The Umami endpoint needs a browser-like `User-Agent` or it silently drops the
event; the module sends `Mozilla/5.0 (compatible; DOOM-server)`.

## Per-user consent

This is **operator** opt-in. Events carry no account, so there is nothing per
user to consent to, and a counted feature cannot be traced to a person. If DOOM
is ever run for other people, add an account-level switch before turning it on
for them.
