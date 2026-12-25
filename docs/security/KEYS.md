# Keys and secrets

*For: the operator, and anyone judging what a stolen file or a lost key costs. Read first: [POLICIES](POLICIES.md) section 16 (what each algorithm may be used for). Covers: every key and secret DOOM has, what it protects, where it lives, who can read it, how it rotates, what happens if it is lost, and whether it is in a backup.*

This is the one list (#61). If a key is not here it does not exist; if a row says **Planned** it does **not** exist yet and the issue says what is meant to be built. `make verify-secrets` checks the five application secrets in the first table against every container's environment and `docker inspect`, so a value that leaks into either fails the check.

All files below live in `secrets/` on the host. That directory is mode 0700 and git-ignored; the files inside are 0444, because the containers run as unprivileged users that do not own them (see `make init`). The directory is what protects them, so **anyone who can read `secrets/` can read every key here that is a file.**

## What exists

| Item | Protects | Lives in | Readers | Rotation | If lost | In a backup? | Ledger control (`findings.json`) |
|---|---|---|---|---|---|---|---|
| `SECRET_KEY` | Session cookies, CSRF tokens, the share-PIN approval cookie (via its own salt) | `secrets/secret_key`; `web`, `migrate` | Host users who can read `secrets/`; the `web` and `migrate` processes | Put a new value in `.env`, `make init`, `make up`. Every session and CSRF token is invalidated; everyone signs in again | Nothing is stored under it. Generate a new one; people sign in again | No | 13.3.1 open |
| `TOTP_KEY` | The second-factor seeds in `users.totp_secret_enc` (AES-256-GCM, user id bound in; D-59) | `secrets/totp_key`; `web`, `migrate` | As above | Keep the old file as `TOTP_KEY_PREVIOUS`, put the new key in `secrets/totp_key`, run `flask totp-reencrypt`, drop the old one when it reports nothing unreadable | **Every seed becomes unreadable.** Accounts with a second factor can sign in only with a recovery code until the operator runs `flask reset-totp USERNAME` and they enrol again. Passwords and data are untouched | **No, and the dump holds only the sealed seeds**: keep a copy apart from the archives (RESTORE.md) | 13.3.1 open |
| Postgres admin password (`doom_admin`) | The database owner role: schema changes, the audit table, role grants | `secrets/postgres_password`; `db` (initialisation), `migrate`, and the `test` service | As above | Change the role's password in Postgres and in the file together, then restart `db`'s clients. No helper exists | Migrations stop; the app keeps running on its own role. Reset the role from inside the `db` container, then update the file | No (the role exists in the dump; the password does not) | 13.2.1 open |
| App database password (`doom_app`) | The restricted role the web process connects as: no ALTER, DROP, or rewriting `audit_log` | `secrets/app_db_password`; `web` | As above | As above, for the `doom_app` role | `web` cannot connect. Set a new password on the role and in the file | No | 13.2.1 open |
| Redis password | Rate-limit counters, nothing durable | `secrets/redis_password` **and** `secrets/redis.conf` (the conf embeds it, see #54); `web`, `cache` | As above | Replace in `.env`, `make init`, restart `cache` and `web`; counters reset | Counters are in memory only; regenerate | No | 13.2.1 open |
| Internal CA key and certificate | Signs the three internal TLS certificates (`db`, `cache`, `web`) that `caddy`, `web` and the clients verify | `secrets/internal_ca.key` and `internal_ca.crt`; only the **certificate** is mounted into containers, the key is not mounted anywhere | The host user; nothing at runtime | Delete the files and the leaf files, `make init`, restart the stack. 10-year CA, 825-day leaves | Issue a new CA and leaves as above; nothing is stored under it | No | 12.3.1 closed |
| Internal TLS leaf keys (`db_tls`, `cache_tls`, `web_tls`) | The channel between containers | `secrets/<svc>_tls.key` and `.crt`; each mounted only into its own service | As above | As the CA row (leaves are re-issued by `make init` when missing) | Re-issue | No | 12.3.1 closed |
| Caddy's own root CA | The certificate a browser or phone sees on the public name. The private key stays in the `caddy_data` volume | `caddy_data` volume; `certs/doom-root-ca.crt` after `make trust-cert` (public half only) | `caddy`; anyone who can read the Docker volume | Remove the `caddy_data` volume and restart; every device that trusted it must install the new `certs/doom-root-ca.crt` (the Android flow, README) | A new root is created on start; devices re-trust it | No | - |
| Backup **public** key | Encrypts `make backup` archives | `secrets/backup_public.asc` | Anyone; it can only encrypt | `make backup-key FORCE=1`. Old archives stay readable only with the **old** private key | Re-run `make backup-key`; archives made before it are unaffected | n/a | 6.4.3 open |
| Backup **private** key | Opens `make backup` archives (restore only) | **Not on this host.** Printed once with the recovery codes (D-56); `KEY_OUT=path` writes a 0600 file for a vault | Whoever holds the paper or the vault; never the operator's host, no escrow | Replace the pair; old archives still need the old private key | **Every encrypted archive is unrecoverable.** Restore needs this key (see below) | n/a | 6.4.3 open |
| Recovery codes | One-time second-factor bypass | Argon2id hashes in `recovery_codes.code_hash`; the person holds the codes | The database holds only hashes | Regenerate from the account page | Operator `flask reset-totp` | Hashes only | - |
| Passwords, share PINs | Sign-in; opening a PIN-protected share | Argon2id hashes in the database | Hashes only | A change ends the person's sessions | `flask set-password` | Hashes only | - |
| Share tokens | The link on a label | `items`/`locations` columns, as the token itself (they are the addressable secret) | Anyone with the link; the owner's account | Rotate from the label page: the printed label stops working | Rotate | **Yes, in the clear** | - |
| Error-report address (`SENTRY_DSN`) | Lets a process send error reports to GlitchTip; cannot read anything back | `.env` or `SENTRY_DSN_FILE` | Host users who can read `.env` | Make a new key in GlitchTip | Reports stop arriving | No | - |
| Uploaded files | Photos and documents | The uploads volume, **not encrypted at rest** (#66) | Anyone with the host or the volume | n/a | n/a | Yes, inside the encrypted archive | - |

## The two backup-key decisions, resolved

Two earlier notes disagreed. One said *backups stay restorable without the key if encryption is at the application layer*; the other said the private backup key *is needed only to restore*, so a backup is not restorable without it. Both cannot hold, and the second is what is built (D-56):

- **A backup that has been encrypted to the backup key cannot be restored without the private key.** That is the whole point of it, and the restore refuses a missing or wrong key before touching the database.
- "Restorable without the key" is true only for a **database-level** reading: the `pg_dump` inside an archive restores into any Postgres once it has been decrypted. It is not a way round the key.
- **Application-level encryption does not change that.** The second-factor seeds are sealed with `TOTP_KEY` (D-59), and that key is **not** inside the archives. A restore onto a host without it works for everything except authenticator codes, and the operator clears those accounts with `flask reset-totp`. Plan for it: keep a copy of `secrets/totp_key` apart from the archives.

So there are two separate things to keep apart from the host: **the private backup key** (to open an archive at all) and **`secrets/totp_key`** (to keep authenticator codes working afterwards).

## Planned, not built

Never list these as present. The issue is where the design lives.

| Item | Meant for | Issue |
|---|---|---|
| Per-tenant data keys | Envelope encryption of a customer's data, if hosted tenancy ever exists (it is out of scope: D-58 and the #68 decision say each customer gets a stack of their own) | #66 |
| Release signing identity | Signing images and releases so an operator can verify what they run | #85 |
| Column-level `REVOKE` on `users.totp_secret_enc` | Keeps a future admin database role from selecting the sealed seed at all | #69 |
| Encrypted uploads at rest | The uploads volume | #66 |

## Related

[THREAT-MODEL](../THREAT-MODEL.md) A10 (tenant key material and backups), T-59 (an admin reads content), [POLICIES](POLICIES.md) sections 3 and 16, [RESTORE](../RESTORE.md), [DECISIONS](../DECISIONS.md) D-52, D-56, D-59.
