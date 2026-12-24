#!/usr/bin/env bash
# The restore drill (#83): prove that a backup can actually be restored.
#
# A backup nobody has restored is a hope. This runs the real `make backup` and
# `make restore` against the real stack, in four steps so each one is its own
# line in the CI log:
#
#   before    verify the audit chain, record its head hash, plant an uploaded
#             file, record a checksum of every file in the uploads volume,
#             `make backup`
#   wipe      remove every data volume, `make up` again, and PROVE the database
#             and the uploads volume hold no data (make up applies the
#             migrations, so the tables exist but are empty), so whatever comes
#             back later can only have come from the backup
#   restore   `make restore FORCE=1` the pair `before` wrote (FORCE, because make
#             up has already created the empty schema)
#   after     `make audit-verify`, then compare the head hash AND the uploads
#             checksums with what `before` recorded
#
# `restore --skip=db` and `restore --skip=uploads` leave one leg out on
# purpose. CI runs `after` behind each and requires it to FAIL: that is the
# proof that a drill which silently skipped a leg could not have passed.
#
# Needs a running, migrated, seeded stack (`make up upgrade seed`) and the
# secrets/ and .env that `make init` wrote. It never runs `make clean`: that
# prompts, and deletes secrets/ and .env, which the restored database needs.
# `docker compose down -v` removes the data volumes and nothing else.
#
# DESTROYS the data volumes of the Compose project `doom` (or whatever
# COMPOSE_PROJECT_NAME names). Do not run it on a
# host that serves a live stack. It refuses to run outside GitHub Actions unless
# DRILL_I_KNOW_THIS_WIPES_DATA=yes.
#
#   tools/restore-drill.sh before | wipe | restore [--skip=db|--skip=uploads] | after
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
STATE=${DRILL_DIR:-${RUNNER_TEMP:-/tmp}/doom-restore-drill}
UPLOADS_DIR=/var/lib/doom/uploads
# `name: doom` in docker-compose.yml, unless COMPOSE_PROJECT_NAME overrides it
# (which is how the drill is tried on a machine that already runs a stack).
PROJECT=${COMPOSE_PROJECT_NAME:-doom}

fail() { echo "FAIL: $*" >&2; exit 1; }
say()  { echo "== $*"; }

if [ "${GITHUB_ACTIONS:-}" != true ] && [ "${DRILL_I_KNOW_THIS_WIPES_DATA:-}" != yes ]; then
  fail "this wipes the data volumes of the 'doom' Compose project. Run it in CI, or set DRILL_I_KNOW_THIS_WIPES_DATA=yes on a machine you can lose."
fi

# `make audit-verify` prints "Head hash: <64 hex>" for a non-empty chain. An
# empty chain prints no head, and comparing nothing with nothing would pass a
# drill that restored nothing, so an empty chain is a failure here.
audit_head() {
  local out head
  out=$(make -s audit-verify 2>&1) || { echo "$out" >&2; fail "audit-verify failed"; }
  echo "$out" >&2
  head=$(printf '%s\n' "$out" | tr -d '\r' | sed -n 's/^Head hash: \([0-9a-f]\{64\}\)$/\1/p')
  [ -n "$head" ] || fail "audit-verify printed no head hash: the chain is empty, so there is nothing to compare"
  printf '%s\n' "$head"
}

# One line per file in the uploads volume, "<sha256>  ./<path>", sorted by path.
# Run inside web, whose user owns the volume.
uploads_manifest() {
  docker compose exec -T web sh -c "cd $UPLOADS_DIR && find . -type f -exec sha256sum {} + | sort -k2"
}

wait_for_stack() {
  local i
  for i in $(seq 1 60); do
    if docker compose exec -T db pg_isready -q -h 127.0.0.1 && docker compose exec -T web true 2>/dev/null; then
      return 0
    fi
    sleep 2
  done
  docker compose ps -a >&2 || true
  fail "the stack did not come back after the wipe"
}

cmd_before() {
  rm -rf "$STATE"; mkdir -p "$STATE/backups"; chmod 700 "$STATE"

  say "audit chain before the backup"
  audit_head > "$STATE/head"
  echo "head: $(cat "$STATE/head")"

  say "planting an uploaded file"
  docker compose exec -T web sh -c "umask 077; head -c 65536 /dev/urandom > $UPLOADS_DIR/restore-drill.bin"
  uploads_manifest > "$STATE/uploads.manifest"
  grep -q 'restore-drill.bin' "$STATE/uploads.manifest" || fail "the planted file is not in the uploads volume"
  cat "$STATE/uploads.manifest"

  # DRILL_ENCRYPT=1 runs the same drill through an encrypted backup (#72): a key is
  # made, the backup is sealed to it, and the later steps restore with the private
  # key. The key lives in $STATE, which is the CI runner's temp directory.
  local keyargs=()
  if [ "${DRILL_ENCRYPT:-}" = 1 ]; then
    say "make backup-key"
    make backup-key KEY_OUT="$STATE/backup-private.asc" BACKUP_PUBKEY="$STATE/backup_public.asc"
    keyargs=(BACKUP_PUBKEY="$STATE/backup_public.asc")
  fi

  say "make backup"
  make backup BACKUP_DIR="$STATE/backups" "${keyargs[@]}"
  local db up
  db=$(find "$STATE/backups" -name 'doom-db-*.sql.gz*')
  up=$(find "$STATE/backups" -name 'doom-uploads-*.tar.gz*')
  [ -n "$db" ] && [ -n "$up" ] && [ "$(printf '%s\n' "$db" | wc -l)" = 1 ] && [ "$(printf '%s\n' "$up" | wc -l)" = 1 ] \
    || fail "expected exactly one backup pair in $STATE/backups"
  if [ "${DRILL_ENCRYPT:-}" = 1 ]; then
    case "$db$up" in *.gpg*.gpg) ;; *) fail "the backup was not encrypted" ;; esac
    if gzip -t "$db" 2>/dev/null || tar tzf "$up" >/dev/null 2>&1; then fail "an encrypted backup can be read without the key"; fi
  else
    tar tzf "$up" | grep -q 'restore-drill.bin' || fail "the uploads archive does not contain the planted file"
  fi
  printf '%s\n' "$db" > "$STATE/db.path"
  printf '%s\n' "$up" > "$STATE/uploads.path"
}

cmd_wipe() {
  test -s "$STATE/db.path" || fail "run 'before' first: no backup recorded in $STATE"

  say "removing every data volume (secrets/ and .env are kept)"
  docker compose --profile test down -v
  if docker volume ls -q --filter label=com.docker.compose.project="$PROJECT" | grep -q .; then
    docker volume ls --filter label=com.docker.compose.project="$PROJECT" >&2
    fail "volumes survived the wipe"
  fi

  say "make up"
  make up
  wait_for_stack

  # `make up` runs the migrate service now (#41), so the schema is back but no
  # row is: an empty `users` and `audit_log` is the proof that whatever returns
  # later came from the backup. Reading them also proves the migration ran.
  say "proving the stack is empty"
  local users audit files
  users=$(docker compose exec -T db sh -c \
    "psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -X -tA -c 'select count(*) from users'") \
    || fail "could not read the users table after the wipe: did make up run the migrations?"
  [ "$(echo "$users" | tr -d '[:space:]')" = 0 ] || fail "the database still has $users users after the wipe"
  audit=$(docker compose exec -T db sh -c \
    "psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -X -tA -c 'select count(*) from audit_log'") \
    || fail "could not read the audit log after the wipe"
  [ "$(echo "$audit" | tr -d '[:space:]')" = 0 ] || fail "the audit log still has $audit rows after the wipe"
  files=$(docker compose exec -T web sh -c "find $UPLOADS_DIR -type f | wc -l")
  [ "$(echo "$files" | tr -d '[:space:]')" = 0 ] || fail "the uploads volume still has files after the wipe"
  echo "database and uploads volume are empty"
}

cmd_restore() {
  local skip=${1:-}
  case "$skip" in ""|--skip=db|--skip=uploads) ;; *) fail "unknown option: $skip" ;; esac
  test -s "$STATE/db.path" || fail "run 'before' first: no backup recorded in $STATE"
  local db up
  db=$(cat "$STATE/db.path"); up=$(cat "$STATE/uploads.path")

  local keyargs=()
  if [ -s "$STATE/backup-private.asc" ]; then
    keyargs=(KEY="$STATE/backup-private.asc")
    [ -z "$skip" ] || fail "--skip is only for the plain drill"
  fi

  case "$skip" in
    --skip=db)
      say "restoring ONLY the uploads (the database leg is skipped on purpose)"
      gzip -dc "$up" | docker compose exec -T web tar xf - -C /var/lib/doom
      ;;
    --skip=uploads)
      say "restoring ONLY the database (the uploads leg is skipped on purpose)"
      make restore DB="$db" FORCE=1
      ;;
    *)
      say "make restore"
      make restore DB="$db" UPLOADS="$up" FORCE=1 "${keyargs[@]}"
      ;;
  esac
}

# A restore with a key that is not the one the backup was sealed to must be
# refused, and must change nothing. Run after `wipe`, so the database is empty
# and any change would show.
cmd_wrong_key() {
  test -s "$STATE/backup-private.asc" || fail "run 'before' with DRILL_ENCRYPT=1 first"
  local db up out
  db=$(cat "$STATE/db.path"); up=$(cat "$STATE/uploads.path")
  say "a different key must not restore the backup"
  make backup-key KEY_OUT="$STATE/wrong-private.asc" BACKUP_PUBKEY="$STATE/wrong_public.asc"
  if out=$(make restore DB="$db" UPLOADS="$up" FORCE=1 KEY="$STATE/wrong-private.asc" 2>&1); then
    echo "$out"; fail "a wrong key restored the backup"
  fi
  echo "$out"
  echo "$out" | grep -q "cannot read" || fail "it failed, but not for the expected reason"
  case "$out" in *"restore complete"*) fail "a refused restore still said it completed" ;; esac
  local users
  users=$(docker compose exec -T db sh -c \
    "psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -X -tA -c 'select count(*) from users'")
  [ "$(echo "$users" | tr -d '[:space:]')" = 0 ] || fail "a refused restore changed the database"
  echo "the wrong key was refused and the database is untouched"
}

cmd_after() {
  test -s "$STATE/head" || fail "run 'before' first: no head hash recorded in $STATE"

  say "audit chain after the restore"
  local before after
  before=$(cat "$STATE/head")
  after=$(audit_head)
  echo "before: $before"
  echo "after:  $after"
  [ "$before" = "$after" ] || fail "the audit head hash changed across the backup and restore"

  say "uploads after the restore"
  uploads_manifest > "$STATE/uploads.after"
  diff -u "$STATE/uploads.manifest" "$STATE/uploads.after" \
    || fail "the uploads volume does not match what was backed up"

  echo "restore drill passed: audit head $after and $(wc -l < "$STATE/uploads.after" | tr -d ' ') uploaded file(s) match"
}

case "${1:-}" in
  before)  cmd_before ;;
  wipe)    cmd_wipe ;;
  restore) shift; cmd_restore "${1:-}" ;;
  after)   cmd_after ;;
  wrong-key) cmd_wrong_key ;;
  *) echo "usage: $0 before | wipe | restore [--skip=db|--skip=uploads] | after | wrong-key  (DRILL_ENCRYPT=1 with before)" >&2; exit 2 ;;
esac
