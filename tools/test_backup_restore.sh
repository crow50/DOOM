#!/usr/bin/env bash
# Shell-level tests for `make backup` and `make restore` (#126, #127).
#
# These run the REAL Makefile recipes against throwaway containers, not the
# live stack: the recipes call `$(COMPOSE) exec -T <service> ...`, so a small
# shim passed as COMPOSE= maps `db` and `web` onto two disposable containers.
# Needs Docker and an image that carries postgres, tar and gzip (the same
# postgres image db/Dockerfile builds from is used by default).
#
#   bash tools/test_backup_restore.sh
#
# Exits non-zero at the first failed check and prints which one.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
IMAGE=${TEST_PG_IMAGE:-$(sed -n 's/^FROM //p' "$ROOT/db/Dockerfile")}
TMP=$(mktemp -d)
PG=; WEB=; VOL=doom-backup-test-$$
cleanup() {
  [ -z "$PG" ]  || docker rm -f "$PG"  >/dev/null 2>&1 || true
  [ -z "$WEB" ] || docker rm -f "$WEB" >/dev/null 2>&1 || true
  docker volume rm -f "$VOL" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   - $*"; }

PG=$(docker run -d -e POSTGRES_PASSWORD=t -e POSTGRES_HOST_AUTH_METHOD=trust "$IMAGE")
WEB=$(docker run -d -v "$VOL":/var/lib/doom --entrypoint sleep "$IMAGE" 3600)
# `compose exec -T <service> <cmd...>`  ->  `docker exec -i <container> <cmd...>`
cat > "$TMP/compose" <<EOF
#!/bin/sh
[ "\$1" = exec ] && [ "\$2" = -T ] || { echo "shim: unsupported: \$*" >&2; exit 2; }
svc=\$3; shift 3
case "\$svc" in
  db)  exec docker exec -i $PG  "\$@" ;;
  web) exec docker exec -i $WEB "\$@" ;;
  *)   echo "shim: unknown service \$svc" >&2; exit 2 ;;
esac
EOF
chmod +x "$TMP/compose"

B="$TMP/backups"
mk() {  # mk <target> [VAR=value ...]  - quiet make against the throwaway stack
  local target=$1; shift
  make -s -C "$ROOT" "$target" COMPOSE="$TMP/compose" BACKUP_DIR="$B" BACKUP_PUBKEY="$TMP/no-key.asc" \
    POSTGRES_ADMIN_USER=postgres POSTGRES_DB=postgres RESTORE_GRANTS=true "$@"
}
sql() { docker exec -i "$PG" psql -U postgres -d "${DBNAME:-postgres}" -X -qtA -c "$1"; }
items() { sql "select string_agg(id || ':' || name, ',' order by id) from items"; }
mode() { stat -c %a "$1"; }
files() { find "$B" -type f 2>/dev/null | wc -l | tr -d ' '; }
# Wait until the REAL server answers a query, and has stayed up.
#
# `pg_isready`, or a query over the unix socket, is not enough on a first start. The
# image's entrypoint runs a temporary server to set the database up, stops it, then
# starts the real one. The temporary server listens on the unix socket only; both
# answer there, so a check that passes in the temporary phase is followed by a gap
# with no server at all, and the next psql fails with "No such file or directory" on
# the socket. Only the real server listens on TCP, so a query over 127.0.0.1 can
# only succeed against it; two passes a second apart show it stayed up.
wait_for_postgres() {
  local ok=0 tries=0
  while [ "$ok" -lt 2 ]; do
    if docker exec "$PG" psql -h 127.0.0.1 -U postgres -qtAc 'select 1' >/dev/null 2>&1
    then ok=$((ok + 1)); else ok=0; fi
    tries=$((tries + 1))
    [ "$tries" -le 120 ] || fail "postgres did not come up within two minutes"
    [ "$ok" -ge 2 ] || sleep 1
  done
}
no_postgres() {  # stop the container, run $@, start it again, report the exit code
  docker stop "$PG" >/dev/null
  local rc=0; "$@" || rc=$?
  docker start "$PG" >/dev/null
  wait_for_postgres
  return $rc
}

wait_for_postgres
# An enum type, as the real schema has (location_kind and friends): FORCE=1 must drop those too.
sql "create type size_level as enum ('small','large'); create table items(id int primary key, name text, size size_level default 'small'); insert into items values (1,'drill'),(2,'saw');"
docker exec "$WEB" sh -c 'mkdir -p /var/lib/doom/uploads && echo hello > /var/lib/doom/uploads/a.txt'

# 1. A healthy backup succeeds, and everything it makes is private (#127),
#    including when the directory already existed with looser permissions.
mkdir -p "$B"; chmod 755 "$B"
mk backup STAMP=good >/dev/null || fail "a healthy backup should succeed"
[ -s "$B/doom-db-good.sql.gz" ] && [ -s "$B/doom-uploads-good.tar.gz" ] || fail "backup did not write both archives"
[ "$(mode "$B")" = 700 ] || fail "backups directory is $(mode "$B"), want 700"
[ "$(mode "$B/doom-db-good.sql.gz")" = 600 ] || fail "database archive is not 0600"
[ "$(mode "$B/doom-uploads-good.tar.gz")" = 600 ] || fail "uploads archive is not 0600"
pass "backup succeeds; files are 0600 in a 0700 directory"

# 2. A dump that fails is an error and leaves nothing that looks valid (#126).
before=$(files)
if no_postgres mk backup STAMP=nodb >/dev/null 2>&1; then fail "backup reported success with the database down"; fi
[ "$(files)" = "$before" ] || fail "a failed backup left files behind: $(ls "$B")"
pass "a failing dump is a non-zero exit and leaves no archive"

# 3. Same for the uploads half: the pair is kept whole or not at all.
docker stop "$WEB" >/dev/null
if mk backup STAMP=noweb >/dev/null 2>&1; then fail "backup reported success with the web container down"; fi
docker start "$WEB" >/dev/null
[ "$(files)" = "$before" ] || fail "a half-failed backup left files behind: $(ls "$B")"
pass "a failing uploads archive discards the database half too"

# 4. A bad archive is detected before anything is touched.
head -c 40 "$B/doom-db-good.sql.gz" > "$TMP/truncated.sql.gz"
sql "delete from items where id=2; insert into items values (3,'new');"
changed=$(items)
if mk restore DB="$TMP/truncated.sql.gz" FORCE=1 >/dev/null 2>&1; then fail "restore accepted a truncated archive"; fi
[ "$(items)" = "$changed" ] || fail "a bad archive changed the database"
if mk restore DB="$TMP/missing.sql.gz" >/dev/null 2>&1; then fail "restore accepted a missing file"; fi
# A cleanly gzipped dump that was cut off (no closing marker) must not be applied either.
printf 'create table cut(id int);\n' | gzip > "$TMP/cut.sql.gz"
if mk restore DB="$TMP/cut.sql.gz" FORCE=1 >/dev/null 2>&1; then fail "restore accepted a dump with no completion marker"; fi
[ "$(items)" = "$changed" ] || fail "a cut-off dump changed the database"
pass "a truncated, cut-off or missing archive is refused and changes nothing"

# 5. Restoring over existing data is refused, and changes nothing.
out=$(mk restore DB="$B/doom-db-good.sql.gz" 2>&1) && fail "restore over existing data should be refused"
case "$out" in *"refusing to restore"*) ;; *) fail "refusal did not explain itself: $out";; esac
case "$out" in *"restore complete"*) fail "refused restore still said 'restore complete'";; esac
[ "$(items)" = "$changed" ] || fail "a refused restore changed the database"
pass "restore into a non-empty database is refused without FORCE=1"

# 6. FORCE=1 replaces what is there, in one transaction.
out=$(mk restore DB="$B/doom-db-good.sql.gz" FORCE=1 2>&1) || fail "FORCE=1 restore failed: $out"
case "$out" in *"restore complete"*) ;; *) fail "successful restore did not say so";; esac
[ "$(items)" = "1:drill,2:saw" ] || fail "FORCE=1 restore left $(items)"
pass "FORCE=1 replaces the data with the backup"

# 7. A round trip into a genuinely empty database restores rows and files.
docker exec "$PG" createdb -U postgres empty
docker exec "$WEB" sh -c 'rm -rf /var/lib/doom/uploads/*'
out=$(mk restore DB="$B/doom-db-good.sql.gz" UPLOADS="$B/doom-uploads-good.tar.gz" POSTGRES_DB=empty 2>&1) \
  || fail "restore into an empty database failed: $out"
case "$out" in *"restore complete"*) ;; *) fail "successful restore did not say so";; esac
[ "$(DBNAME=empty items)" = "1:drill,2:saw" ] || fail "rows were not restored into the empty database"
[ "$(docker exec "$WEB" cat /var/lib/doom/uploads/a.txt)" = hello ] || fail "uploads were not restored"
pass "round trip restores rows and files into an empty database"

# 8. A restore that fails part-way rolls back and never says it completed.
docker exec "$PG" createdb -U postgres broken
printf 'create table half(id int);\nselect * from no_such_table;\n-- PostgreSQL database dump complete\n' | gzip > "$TMP/broken.sql.gz"
if out=$(mk restore DB="$TMP/broken.sql.gz" POSTGRES_DB=broken 2>&1); then fail "a failing dump was reported as restored"; fi
case "$out" in *"restore complete"*) fail "failed restore still said 'restore complete'";; esac
[ "$(DBNAME=broken sql "select count(*) from pg_tables where tablename='half'")" = 0 ] || fail "a failed restore left partial data"
pass "a restore that errors rolls back and is reported as failed"

# --- Encrypted backups (#72, D-56) ---------------------------------------------
command -v gpg >/dev/null || fail "gpg is needed for the encrypted-backup checks"
PUB="$TMP/backup_public.asc"; PRIV="$TMP/backup-private.asc"

# 9. Without a key the backup is made and says plainly that it is not encrypted.
out=$(mk backup STAMP=plain 2>&1) || fail "a backup without a key should still succeed: $out"
case "$out" in *"NOT ENCRYPTED"*) ;; *) fail "an unencrypted backup did not say so: $out";; esac
pass "a backup with no key says NOT ENCRYPTED"

# 10. make backup-key keeps only the public half and writes the private half where asked.
mk backup-key KEY_OUT="$PRIV" BACKUP_PUBKEY="$PUB" >/dev/null 2>&1 || fail "backup-key failed"
grep -q 'BEGIN PGP PUBLIC KEY BLOCK' "$PUB" && ! grep -q 'PRIVATE KEY' "$PUB" || fail "the kept key file is not public-only"
grep -q 'BEGIN PGP PRIVATE KEY BLOCK' "$PRIV" || fail "the private key was not written to KEY_OUT"
[ "$(mode "$PRIV")" = 600 ] || fail "the private key file is not 0600"
if mk backup-key KEY_OUT="$TMP/other.asc" BACKUP_PUBKEY="$PUB" >/dev/null 2>&1; then fail "backup-key replaced an existing key without FORCE=1"; fi
[ ! -e "$TMP/other.asc" ] || fail "a refused backup-key still wrote a private key"
pass "backup-key keeps the public half, writes the private half to KEY_OUT, and will not replace a key"

# 11. With a key, both archives are ciphertext, still private, and nothing plain is left behind.
mk backup STAMP=enc BACKUP_PUBKEY="$PUB" >/dev/null || fail "an encrypted backup should succeed"
E_DB="$B/doom-db-enc.sql.gz.gpg"; E_UP="$B/doom-uploads-enc.tar.gz.gpg"
[ -s "$E_DB" ] && [ -s "$E_UP" ] || fail "the encrypted backup did not write both archives"
[ "$(mode "$E_DB")" = 600 ] && [ "$(mode "$E_UP")" = 600 ] || fail "encrypted archives are not 0600"
if gzip -t "$E_DB" 2>/dev/null; then fail "the database archive is still gzip: it is not encrypted"; fi
if gzip -t "$E_UP" 2>/dev/null; then fail "the uploads archive is still gzip: it is not encrypted"; fi
[ -z "$(find "$B" -name '.work.*')" ] || fail "a working directory with plaintext was left behind"
[ -z "$(find "$B" -name '*enc*' ! -name '*.gpg')" ] || fail "an unencrypted copy of the encrypted backup was left behind"
pass "an encrypted backup is ciphertext, 0600, and leaves no plaintext"

# 12. The public key alone cannot read it: this host can make backups, not read them.
PUBONLY=$(mktemp -d "$TMP/pubonly.XXXXXX"); chmod 700 "$PUBONLY"
gpg --homedir "$PUBONLY" --batch --quiet --import "$PUB" 2>/dev/null
if gpg --homedir "$PUBONLY" --batch --quiet --decrypt "$E_DB" >/dev/null 2>&1; then fail "the public key decrypted the backup"; fi
gpgconf --homedir "$PUBONLY" --kill all >/dev/null 2>&1 || true
pass "the public key on the server cannot decrypt a backup"

# 13. An encrypted round trip, into an empty database.
docker exec "$PG" createdb -U postgres enc1
docker exec "$WEB" sh -c 'rm -rf /var/lib/doom/uploads/*'
out=$(mk restore DB="$E_DB" UPLOADS="$E_UP" KEY="$PRIV" POSTGRES_DB=enc1 2>&1) || fail "encrypted restore failed: $out"
case "$out" in *"restore complete"*) ;; *) fail "encrypted restore did not say so: $out";; esac
[ "$(DBNAME=enc1 items)" = "1:drill,2:saw" ] || fail "encrypted restore did not bring the rows back"
[ "$(docker exec "$WEB" cat /var/lib/doom/uploads/a.txt)" = hello ] || fail "encrypted restore did not bring the uploads back"
pass "an encrypted backup restores with the private key"

# 14. A wrong key, or no key, is refused before anything is touched.
mk backup-key KEY_OUT="$TMP/wrong.asc" BACKUP_PUBKEY="$TMP/wrong_pub.asc" >/dev/null 2>&1 || fail "second backup-key failed"
docker exec "$PG" createdb -U postgres enc2
if out=$(mk restore DB="$E_DB" UPLOADS="$E_UP" KEY="$TMP/wrong.asc" POSTGRES_DB=enc2 2>&1); then fail "a wrong key restored the backup"; fi
case "$out" in *"cannot read"*) ;; *) fail "a wrong key was not explained: $out";; esac
case "$out" in *"restore complete"*) fail "a wrong key still said 'restore complete'";; esac
[ "$(DBNAME=enc2 sql "select count(*) from pg_tables where schemaname='public'")" = 0 ] || fail "a wrong key left tables behind"
if out=$(mk restore DB="$E_DB" UPLOADS="$E_UP" POSTGRES_DB=enc2 2>&1); then fail "an encrypted backup restored with no key"; fi
case "$out" in *"KEY="*) ;; *) fail "a missing key was not explained: $out";; esac
if mk restore DB="$E_DB" UPLOADS="$E_UP" KEY="$TMP/not-a-key.asc" POSTGRES_DB=enc2 >/dev/null 2>&1; then fail "a missing key file was accepted"; fi
pass "a wrong or missing key is refused and changes nothing"

echo "all backup/restore checks passed"
