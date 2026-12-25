# Restoring from a backup

*For: whoever runs a DOOM stack and has to get it back. Read first: the README's
Backups and Restoring paragraphs. Covers: the restore step by step, how to know it
worked, and what CI proves about it.*

A backup is a **pair**: the database dump (`doom-db-<stamp>.sql.gz`) and the uploads
archive (`doom-uploads-<stamp>.tar.gz`). Every photo and document lives in the
uploads volume, not in Postgres, so a restore needs both. Always keep the two files
with the same stamp together.

## Encrypted backups

`make backup-key` makes the backup key once. It keeps only the **public** half, in
`secrets/backup_public.asc`, and shows the **private** half once, asking you to type
`SAVED` before it keeps anything. Print it with your recovery codes and store the paper
apart from this host and from the backups. From then on `make backup` writes
`doom-db-<stamp>.sql.gz.gpg` and `doom-uploads-<stamp>.tar.gz.gpg`. This host, a
scheduled job and anyone who steals the files can make or hold them but not read them.

**If you lose the private key, every encrypted backup is unrecoverable. Nobody can
get it back**, including the operator, and no copy is escrowed (D-52, D-56). Replacing the
key (`make backup-key FORCE=1`) does not make old backups readable with the new one.

To restore, pass the key file:

```sh
make restore DB=backups/doom-db-<stamp>.sql.gz.gpg UPLOADS=backups/doom-uploads-<stamp>.tar.gz.gpg KEY=backup-private-key.asc FORCE=1
```

Both archives are decrypted and checked in full before the database is touched, so a
wrong key is refused with nothing changed. Type the key in from the paper into a file, or
store it in a vault; `make backup-key KEY_OUT=path` writes it to a file (0600) instead of
showing it, for a vault or for CI. It needs `gpg` on the host (`apt install gnupg`).

Neither archive contains `secrets/` or `.env`. Keep a separate copy of those two,
stored apart from the archives. A host rebuilt without them gets new generated
passwords (the database roles are re-created from the new ones, so that works) and a
new `SECRET_KEY`, so cookies and tokens issued before the loss stop validating.

`secrets/totp_key` needs the same care as the archives' key: it seals every account's
second-factor seed, and the database dump holds only the sealed values. A host rebuilt
**without** it can sign in with a password and a recovery code, but not with an
authenticator code, until the operator clears each affected account with
`flask reset-totp USERNAME` and the person enrols again. Keep a copy of it apart from
the archives (D-59).

## Before you start

- Record the audit head hash **before** anything goes wrong, somewhere outside this
  host: `make audit-verify` prints `Head hash: ...`. It is the only thing that lets
  you tell afterwards that the audit log came back whole rather than merely
  self-consistent.
- Do the restore on the host you intend to run, with the stack up (`make up`): the
  uploads half is unpacked by the running `web` container.

## Restore into a fresh install

1. `make init` (or put your saved `secrets/` and `.env` back), then `make up`.
   Do **not** run `make seed`. `make up` has already created the empty schema (the
   `migrate` service runs before the app starts), so the restore needs `FORCE=1`: it
   replaces that empty schema with the one in the dump, inside the same transaction.
2. Restore both halves in one command:

   ```sh
   make restore DB=backups/doom-db-<stamp>.sql.gz UPLOADS=backups/doom-uploads-<stamp>.tar.gz FORCE=1
   ```

   Both archives are checked first. The database is restored in a single
   transaction, so a failure changes nothing. It then re-applies the privilege rules
   (`flask db-grants`), because a dump does not carry the `REVOKE` that makes
   `audit_log` append-only for the application role. `restore complete` is printed
   only if everything succeeded; any other ending means it did not.
3. Verify (below).

To restore over a database that already holds data, add `FORCE=1`: what is there is
dropped inside the same transaction and replaced with the backup. Take a fresh
`make backup` first if there is any chance you want it back.

## Verify

```sh
make audit-verify
```

It must print `Audit chain intact: N of N rows verified.` and a `Head hash`. If you
recorded the head before the loss, compare it. A head that differs from a recorded
one, with a chain that still verifies, means the backup is older than the hash you
recorded: rows written after it are gone. A chain that does not verify exits `2` and
names the first broken link.

Then run `make verify-db-roles`: it must report `audit_log is append-only for
doom_app`. Finally sign in, and open an item that has a photo: that proves the uploads half.

## What CI proves about this

The `restore-drill` job in `.github/workflows/ci.yml` runs `tools/restore-drill.sh` on
every push and pull request:

1. `make up seed` (`make up` migrates), record the audit head hash, plant a file in the uploads
   volume and record the checksum of every uploaded file.
2. `make backup`.
3. `docker compose down -v` (every data volume), `make up`, and check that the
   database holds no users or audit rows and the uploads volume is empty.
4. `make restore FORCE=1` (the empty schema is already there), then `make audit-verify`. The head hash and the uploads checksums
   must be identical to step 1, and `make verify-db-roles` must still pass.
5. Twice more, leaving out the database leg and then the uploads leg, and requiring
   the comparison to **fail**. A drill that skipped a leg cannot go green.

6. The same four steps again through an encrypted backup (a key is made, the backup is
   sealed to it, the restore uses the private key), then a restore with a **different**
   key, which must be refused and leave the database empty.

It does not cover a restore onto a host with a different
`secrets/`, or restoring across application versions. Run the same steps by hand
before relying on any of those.

To run the drill yourself, use a throwaway machine. It **deletes the data volumes** of
the Compose project `doom`, so it refuses to run outside GitHub Actions unless
`DRILL_I_KNOW_THIS_WIPES_DATA=yes` is set.
