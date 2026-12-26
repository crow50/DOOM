#!/bin/sh
# Create .env and generate the secrets, the internal CA and its certificates (safe to re-run).
#
# `make init` runs this; the release bundle (#80) ships the same file as `init.sh`,
# so a host with no checkout and no make gets exactly what a contributor gets. Run it
# from the directory that holds .env.example and docker-compose.yml. It needs openssl.
set -eu

test -f .env || { cp .env.example .env; echo "created .env from .env.example"; }
for key in SECRET_KEY POSTGRES_PASSWORD APP_DB_PASSWORD REDIS_PASSWORD; do
	current=$(grep -E "^$key=" .env | cut -d= -f2- || true)
	if [ "$current" = "CHANGE_ME" ] || [ -z "$current" ]; then
		secret=$(openssl rand -hex 32)
		sed -i.bak "s|^$key=.*|$key=$secret|" .env && rm -f .env.bak
		echo "  generated $key"
	else
		echo "  $key already set, leaving it alone"
	fi
done
chmod 600 .env
# ASVS 6.4.1 — the real secrets live in files, not the environment.
# .env keeps only non-secret settings plus the values the admin tooling
# needs; the running application reads /run/secrets/* instead.
mkdir -p secrets && chmod 700 secrets
# Existing files are 0444 from a prior run (see the chmod below). Without
# this, re-running init on a deployment that already has secrets - which
# upgrading to internal TLS requires, to get the new CA and certs below -
# fails every redirect in the next block with "Permission denied".
chmod -f u+w secrets/* 2>/dev/null || true
set -a; . ./.env; set +a
printf '%s' "$SECRET_KEY"        > secrets/secret_key
printf '%s' "$POSTGRES_PASSWORD" > secrets/postgres_password
printf '%s' "$APP_DB_PASSWORD"   > secrets/app_db_password
printf '%s' "$REDIS_PASSWORD"    > secrets/redis_password
{ echo "requirepass $REDIS_PASSWORD"
  echo "save \"\""
  echo "appendonly no"
  echo "port 0"
  echo "tls-port 6379"
  echo "tls-cert-file /run/secrets/doom_cache_tls_cert"
  echo "tls-key-file /run/secrets/doom_cache_tls_key"
  echo "tls-auth-clients no"
  echo "tls-protocols \"TLSv1.2 TLSv1.3\""
} > secrets/redis.conf
# --- internal TLS: a private CA for caddy->web, web->db, web->cache -----
# (ASVS 5.0.0-12.3.1, 12.3.3, 12.3.4). One CA; three leaf certs, one per
# hostname a client on the internal network actually dials. Idempotent
# like the secrets above - an existing CA and its issued certs are left
# alone, so re-running init does not invalidate certificates
# already trusted by a running stack.
test -f secrets/internal_ca.key || {
	openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
		-keyout secrets/internal_ca.key -out secrets/internal_ca.crt \
		-subj "/CN=DOOM internal CA" \
		-addext "basicConstraints=critical,CA:true" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
	echo "  generated secrets/internal_ca.{key,crt} (10-year validity)"
}
for svc in db cache web; do
	test -f secrets/${svc}_tls.key || {
		tmp=$(mktemp -d)
		openssl req -newkey rsa:2048 -sha256 -nodes \
			-keyout secrets/${svc}_tls.key -out "$tmp/${svc}.csr" \
			-subj "/CN=${svc}" 2>/dev/null
		printf 'subjectAltName=DNS:%s\n' "${svc}" > "$tmp/${svc}.ext"
		openssl x509 -req -in "$tmp/${svc}.csr" -CA secrets/internal_ca.crt \
			-CAkey secrets/internal_ca.key -CAcreateserial -days 825 -sha256 \
			-extfile "$tmp/${svc}.ext" -out secrets/${svc}_tls.crt 2>/dev/null
		rm -rf "$tmp"
		echo "  generated secrets/${svc}_tls.{key,crt} (signed for CN=${svc})"
	}
done
# The key that seals each account's second-factor seed (#65). Generated once and
# never rewritten: replacing it would make every stored seed unreadable.
test -s secrets/totp_key || {
	openssl rand -hex 32 | tr -d '\n' > secrets/totp_key
	echo "  generated secrets/totp_key (seals the second-factor seeds; keep it with the other secrets)"
}
rm -f secrets/internal_ca.srl
# Mode 0444, not 0400.
#
# Compose bind-mounts file-based secrets with their host permissions, and
# the containers run as unprivileged users that do not own these files
# (uid 10001 for the app, 999 for redis). A 0400 file owned by the host
# user is simply unreadable to them, so the containers fail to start.
#
# What actually protects these is the directory, not the file mode: the
# secrets/ directory is 0700, so no other host user can reach it, and
# each container runs a single process. The security gain over environment
# variables is unchanged and is the point of the exercise - these values
# do not appear in `docker inspect`, are not inherited by child processes,
# and cannot be read out of /proc/<pid>/environ.
chmod 444 secrets/*
echo "  wrote secrets/ (files 0444 inside a 0700 directory, gitignored)"
echo
echo "Secrets are hex-encoded: URL-safe, so they cannot corrupt a DSN."
echo "The application reads them from /run/secrets/, never from its"
echo "environment - an env var is visible in docker inspect and in"
echo "/proc/<pid>/environ, a mounted 0400 file is not."
echo
echo "Now set PUBLIC_BASE_URL in .env before printing any labels."
