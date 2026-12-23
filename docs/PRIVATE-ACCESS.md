# Private access

*For: operators who reach DOOM by a private name such as a Tailscale or LAN name. Read first: the README quick start. Covers: the two settings that allow it and the steps, with nothing made public.*

Reach DOOM by a name that never touches the public internet - a Tailscale name,
a LAN name - alongside `DOOM_DOMAIN`, with nothing exposed and nothing to
rebuild. Two optional settings in `.env`, both empty by default. A deployment
that sets neither behaves as it did before.

| Setting | What it is | Why you would set it |
|---|---|---|
| `DOOM_EXTRA_HOSTS` | Space-separated hostnames Caddy also answers to | Caddy serves only the names it is told about. A name that is not listed is refused at the TLS handshake, before any request is read |
| `DOOM_TRUSTED_PROXIES` | Space-separated addresses or CIDR ranges of a proxy in front of Caddy | So rate limits and audit rows see the real client, not the proxy |

Why this is a setting rather than an edit to the Caddyfile: a private name
cannot pass a public ACME challenge, so it cannot share a site block with a
public `DOOM_DOMAIN`, and every deployment that wants a second name would
otherwise fork the file.

## How it works

Caddy chooses the certificate by the name in the TLS handshake (SNI) and the
site by the `Host` header. Each name in `DOOM_EXTRA_HOSTS` gets a site of its own
with a certificate from Caddy's internal CA (`tls internal`), never Let's
Encrypt: that spends rate limit on a challenge that cannot succeed and publishes
the name to Certificate Transparency logs. Everything else about the site - the
body limits, the security headers, the proxy to the application - is one shared
definition, so a name added here is held to the same rules as `DOOM_DOMAIN`.

So the list is also an allowlist of hostnames the stack will serve. Names are
bare: no `https://`, no port.

`DOOM_TRUSTED_PROXIES` is read by Caddy and nothing else. Caddy overwrites
`X-Forwarded-For` with the client address it works out, and by default that is
the connecting peer, so a forged header is ignored (T-07). Listing a proxy lets
Caddy take the client from the header the proxy wrote instead. The application
trusts exactly one hop and is unchanged.

## Tailscale

Tailscale Serve terminates HTTPS on your tailnet name and forwards to Caddy. It
is reachable from devices on your tailnet only. Do not use Funnel, which
publishes to the internet.

**Once, in the Tailscale admin console:** on the DNS page, MagicDNS and HTTPS
Certificates must both be on. Serve cannot answer HTTPS for a name that has no
certificate.

**1. Tell DOOM about the name.** In `.env`, with your own machine's name from
`tailscale status --json` (`Self.DNSName`, without the trailing dot):

```
DOOM_EXTRA_HOSTS=myhost.tail1234.ts.net
DOOM_TRUSTED_PROXIES=100.101.102.103/32
```

The second value is this machine's own Tailscale address, from `tailscale ip -4`,
as a single address. Serve connects to Caddy over the machine's tailnet name, so
that is the address Caddy sees it come from. Then `make up` to recreate Caddy
with the new values.

**2. Let your user run Serve without root** (once per machine), or put `sudo` in
front of the next command:

```
sudo tailscale set --operator=$USER
```

**3. Start Serve:**

```
tailscale serve --bg --https=443 https+insecure://myhost.tail1234.ts.net:8443
```

- The backend is your own name from `DOOM_EXTRA_HOSTS`, **not** `127.0.0.1` or
  `localhost`. Serve uses the backend's host as the name in its TLS handshake,
  and Caddy picks the certificate from that. A backend of `127.0.0.1` sends no
  name, Caddy has nothing to match, and Serve answers 502.
- `8443` is `HTTPS_PORT` in `.env`. The plain HTTP port only answers with a
  redirect to HTTPS, never the application.
- `https+insecure` means Serve does not verify Caddy's certificate. It is the
  internal CA's, which Serve does not know, and the connection never leaves this
  machine.
- `--bg` keeps the configuration in `tailscaled`, so it survives a reboot with
  nothing else to enable. `tailscale serve status` shows it and
  `tailscale serve reset` removes it.

**4. Check it.** From another device on the tailnet, open
`https://myhost.tail1234.ts.net`. Then sign in and look at the activity feed or the
audit trail: the address recorded should be that device's Tailscale address
(`100.x.y.z`), not the machine's own. If it is the machine's own, or a `172.x`
Docker address, `DOOM_TRUSTED_PROXIES` does not match what Caddy sees; Caddy is
working, but every visitor shares one rate-limit bucket.

`tailscale funnel status` should say nothing is funnelled.

### Labels

QR codes and NFC tags are built from `PUBLIC_BASE_URL`, not from the name a
request arrived on (T-14). If phones reach DOOM by the Tailscale name, set
`PUBLIC_BASE_URL=https://myhost.tail1234.ts.net` **before printing labels**, and
leave `DOOM_DOMAIN=localhost`. If you also have a public `DOOM_DOMAIN` that
labels should keep pointing at, leave `PUBLIC_BASE_URL` alone: a "back" link on a
label page falls back to its default when you browse by the other name, and
nothing else is affected.

### Alternative: a Tailscale container

A Tailscale sidecar in the Compose file, with its own `TS_SERVE_CONFIG`, gives the
stack a tailnet identity that is independent of the host. It is not provided
here because it ties the Compose file to one network product, and the settings
above do the same job for every other kind of private name. If you build one,
the settings are the same: its name in `DOOM_EXTRA_HOSTS`, and its address on the
Compose network in `DOOM_TRUSTED_PROXIES`.

## Other private names

A LAN name works the same way without Serve: point DNS at this machine, list the
name, and open `https://doom.lan:8443`. Caddy presents a certificate from its
internal CA, so each device needs that CA once (`make trust-cert` exports it), or
it shows a certificate warning. A name behind your own reverse proxy is topology
A in [caddy/conf.d/README.md](../caddy/conf.d/README.md); list the name here
instead of in `DOOM_DOMAIN` if it is private.

## Things to know

- **Setting `DOOM_TRUSTED_PROXIES` too wide defeats the rate limit.** Anything
  inside the range can write the client address Caddy believes. List the proxy
  only, as a single address where you can. Never a range your clients can reach
  directly, and never `0.0.0.0/0`.
- **The published port is still published.** Serve is the front door for the
  tailnet, but Caddy's HTTPS port is bound on the machine's addresses as it
  always was, and a tailnet device can reach it directly. It is subject to the
  same name allowlist and the same login, and it adds nothing a LAN device could
  not already do. Tailscale's identity headers are ignored; DOOM authenticates
  only with its own session.
- **Plain HTTP.** Listed names redirect from the HTTP port to HTTPS the same way
  `DOOM_DOMAIN` does. A name that is not listed gets an empty answer rather than
  a redirect; before this setting existed Caddy's automatic redirect sent any
  `Host` somewhere, including names this stack does not serve.
- **Changing either value** needs `make up` (a plain `restart` does not re-read
  `.env`).

## Troubleshooting

| Symptom | Cause |
|---|---|
| Serve answers 502 Bad Gateway | The backend host is not in `DOOM_EXTRA_HOSTS`, or is `127.0.0.1` or `localhost`. Serve and `curl -k https://NAME:8443` from the machine itself should both work |
| Browser: connection reset or no certificate for a name you listed | `make up` has not been run since `.env` changed; check `docker compose logs caddy` |
| Caddy will not start, "ambiguous site definition" | A name is listed in both `DOOM_DOMAIN` and `DOOM_EXTRA_HOSTS` |
| Every visitor shows the machine's address | `DOOM_TRUSTED_PROXIES` is empty or is not the address in step 1 |
| Browser warns about the certificate when you go straight to Caddy by name | Expected: it is the internal CA. Through Serve the browser sees Tailscale's certificate and does not |
