# ---------------------------------------------------------------------------
# D.O.O.M. - Don't Organize Only Move
# ---------------------------------------------------------------------------
.DEFAULT_GOAL := help
SHELL := /bin/bash

# Load .env so recipes can reach the DB credentials.  Missing file is fine -
# `make init` creates it.
-include .env
export

COMPOSE := docker compose

# Which build the app reports on the account page (app/doom/build_info.py).
# Taken from git, never typed. The date is the commit's, not today's, so `make
# up` leaves a running stack alone until the code changes; CI passes the real
# build date. `?=` lets an outer environment (CI) win, and outside a git
# checkout both stay empty and the page says "unknown".
export DOOM_BUILD_COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null)
export DOOM_BUILD_DATE   ?= $(shell git log -1 --format=%cs 2>/dev/null)

# Fixed by `name:` in docker-compose.yml. A second checkout on the same host
# shares it, which is why `make clean` names it before it asks.
COMPOSE_PROJECT := doom

# Migrations run as the schema OWNER, never as the application role (T-35):
# doom_app holds DML only and cannot ALTER TABLE or CREATE EXTENSION. That is
# the `migrate` service in docker-compose.yml, which mounts the admin password
# as a file, so no recipe here holds it (#50, #51).

BACKUP_DIR := backups
STAMP      := $(shell date +%Y%m%d-%H%M%S)

## ---------------------------------------------------------------- lifecycle
.PHONY: up
up: ## Build if needed and start the whole stack
	@# Warns, never blocks (#38): silent on localhost and on a passing check.
	@# `|| true` is for a crash (no python3, a traceback), not for a failed check.
	@python3 tools/verify_public_reachability.py --warn-only || true
	@# The one-shot `migrate` service runs first and web waits for it (#41). If it
	@# refuses (a failed or destructive migration, or a database ahead of this
	@# build) Compose stops here without starting web, and its message is what
	@# the operator needs, so print it rather than leave them to find it.
	@$(COMPOSE) up -d --build || { \
		echo; echo "  make up stopped. The migrate service said:"; \
		$(COMPOSE) logs --no-log-prefix --tail 40 migrate; \
		exit 1; }
	@echo
	@echo "  DOOM is starting at $(PUBLIC_BASE_URL)"
	@echo "  Follow boot with:  make logs"

.PHONY: down
down: ## Stop the stack, keep all data
	$(COMPOSE) down

.PHONY: restart
restart: down up ## Stop then start

.PHONY: build
build: ## Build images
	$(COMPOSE) build

.PHONY: rebuild
rebuild: ## Rebuild images from scratch, ignoring cache
	$(COMPOSE) build --no-cache

.PHONY: logs
logs: ## Follow logs from every service (interactive)
	$(COMPOSE) logs -f --tail=100

# `logs` follows, which is right at a terminal and wrong in CI: as a failure
# handler it never returns, so the job hangs until the runner times out instead
# of printing the reason it failed. This is the same thing without the -f.
.PHONY: logs-dump
logs-dump: ## Print recent logs and container state, then exit
	-$(COMPOSE) ps -a
	-$(COMPOSE) logs --no-color --tail=200

.PHONY: ps
ps: ## Show container status
	$(COMPOSE) ps

## ----------------------------------------------------------------- preview
# A throwaway instance of the working tree, for clicking through a branch
# (#218). Its own compose project, port and networks, so it runs beside a live
# stack without touching it; see preview/compose.yml for what it leaves out.
# -p and -f are explicit so a COMPOSE_PROJECT_NAME or COMPOSE_FILE exported
# from .env can never point these recipes at the live project.
PREVIEW_PORT    ?= 8443
PREVIEW_RUN     := preview/.run
PREVIEW_COMPOSE := docker compose -p doom-preview -f preview/compose.yml

.PHONY: preview
preview: ## Throwaway instance of the working tree at https://localhost:8443, beside any live stack
	@mkdir -p $(PREVIEW_RUN)
	@# Fresh throwaway secrets for each preview. World-readable on purpose: the
	@# container user (10001) reads them through a bind mount, and they guard
	@# nothing but this instance.
	@test -s $(PREVIEW_RUN)/secret_key || openssl rand -hex 32 > $(PREVIEW_RUN)/secret_key
	@test -s $(PREVIEW_RUN)/totp_key || openssl rand -hex 32 > $(PREVIEW_RUN)/totp_key
	@test -s $(PREVIEW_RUN)/web_tls.key || openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
		-subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
		-keyout $(PREVIEW_RUN)/web_tls.key -out $(PREVIEW_RUN)/web_tls.crt 2>/dev/null
	@chmod 644 $(PREVIEW_RUN)/*
	PREVIEW_PORT=$(PREVIEW_PORT) $(PREVIEW_COMPOSE) up -d --build --wait db cache clamav web
	@echo
	@echo "  Preview of the working tree at https://localhost:$(PREVIEW_PORT) (self-signed certificate)."
	@$(PREVIEW_COMPOSE) logs --no-color --no-log-prefix migrate | grep -iE "username|password" || true
	@echo "  Data is in memory. Stop and remove everything with: make preview-down"

.PHONY: preview-down
preview-down: ## Stop the preview and remove its containers, networks and secrets
	$(PREVIEW_COMPOSE) down --volumes --remove-orphans
	@rm -rf $(PREVIEW_RUN)

.PHONY: preview-logs
preview-logs: ## Print the preview's recent logs
	-$(PREVIEW_COMPOSE) logs --no-color --tail=200

## ------------------------------------------------------------------- setup
.PHONY: init
init: ## Create .env and generate strong secrets (safe to re-run)
	@test -f .env || { cp .env.example .env; echo "created .env from .env.example"; }
	@for key in SECRET_KEY POSTGRES_PASSWORD APP_DB_PASSWORD REDIS_PASSWORD; do \
		current=$$(grep -E "^$$key=" .env | cut -d= -f2-); \
		if [ "$$current" = "CHANGE_ME" ] || [ -z "$$current" ]; then \
			secret=$$(openssl rand -hex 32); \
			sed -i.bak "s|^$$key=.*|$$key=$$secret|" .env && rm -f .env.bak; \
			echo "  generated $$key"; \
		else \
			echo "  $$key already set, leaving it alone"; \
		fi; \
	done
	@chmod 600 .env
	@# ASVS 6.4.1 — the real secrets live in files, not the environment.
	@# .env keeps only non-secret settings plus the values the admin tooling
	@# needs; the running application reads /run/secrets/* instead.
	@mkdir -p secrets && chmod 700 secrets
	@# Existing files are 0444 from a prior run (see the chmod below). Without
	@# this, re-running init on a deployment that already has secrets - which
	@# upgrading to internal TLS requires, to get the new CA and certs below -
	@# fails every redirect in the next block with "Permission denied".
	@chmod -f u+w secrets/* 2>/dev/null || true
	@set -a; . ./.env; set +a; \
	 printf '%s' "$$SECRET_KEY"        > secrets/secret_key; \
	 printf '%s' "$$POSTGRES_PASSWORD" > secrets/postgres_password; \
	 printf '%s' "$$APP_DB_PASSWORD"   > secrets/app_db_password; \
	 printf '%s' "$$REDIS_PASSWORD"    > secrets/redis_password; \
	 { echo "requirepass $$REDIS_PASSWORD"; \
	   echo "save \"\""; \
	   echo "appendonly no"; \
	   echo "port 0"; \
	   echo "tls-port 6379"; \
	   echo "tls-cert-file /run/secrets/doom_cache_tls_cert"; \
	   echo "tls-key-file /run/secrets/doom_cache_tls_key"; \
	   echo "tls-auth-clients no"; \
	   echo "tls-protocols \"TLSv1.2 TLSv1.3\""; \
	 } > secrets/redis.conf
	@# --- internal TLS: a private CA for caddy->web, web->db, web->cache -----
	@# (ASVS 5.0.0-12.3.1, 12.3.3, 12.3.4). One CA; three leaf certs, one per
	@# hostname a client on the internal network actually dials. Idempotent
	@# like the secrets above - an existing CA and its issued certs are left
	@# alone, so re-running `make init` does not invalidate certificates
	@# already trusted by a running stack.
	@test -f secrets/internal_ca.key || { \
		openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
			-keyout secrets/internal_ca.key -out secrets/internal_ca.crt \
			-subj "/CN=DOOM internal CA" \
			-addext "basicConstraints=critical,CA:true" \
			-addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null; \
		echo "  generated secrets/internal_ca.{key,crt} (10-year validity)"; \
	}
	@for svc in db cache web; do \
		test -f secrets/$${svc}_tls.key || { \
			tmp=$$(mktemp -d); \
			openssl req -newkey rsa:2048 -sha256 -nodes \
				-keyout secrets/$${svc}_tls.key -out $$tmp/$${svc}.csr \
				-subj "/CN=$${svc}" 2>/dev/null; \
			printf 'subjectAltName=DNS:%s\n' "$${svc}" > $$tmp/$${svc}.ext; \
			openssl x509 -req -in $$tmp/$${svc}.csr -CA secrets/internal_ca.crt \
				-CAkey secrets/internal_ca.key -CAcreateserial -days 825 -sha256 \
				-extfile $$tmp/$${svc}.ext -out secrets/$${svc}_tls.crt 2>/dev/null; \
			rm -rf "$$tmp"; \
			echo "  generated secrets/$${svc}_tls.{key,crt} (signed for CN=$${svc})"; \
		}; \
	done
	@# The key that seals each account's second-factor seed (#65). Generated once and
	@# never rewritten: replacing it would make every stored seed unreadable.
	@test -s secrets/totp_key || { \
		openssl rand -hex 32 | tr -d '\n' > secrets/totp_key; \
		echo "  generated secrets/totp_key (seals the second-factor seeds; keep it with the other secrets)"; \
	}
	@rm -f secrets/internal_ca.srl
	@# Mode 0444, not 0400.
	@#
	@# Compose bind-mounts file-based secrets with their host permissions, and
	@# the containers run as unprivileged users that do not own these files
	@# (uid 10001 for the app, 999 for redis). A 0400 file owned by the host
	@# user is simply unreadable to them, so the containers fail to start.
	@#
	@# What actually protects these is the directory, not the file mode: the
	@# secrets/ directory is 0700, so no other host user can reach it, and
	@# each container runs a single process. The security gain over environment
	@# variables is unchanged and is the point of the exercise - these values
	@# do not appear in `docker inspect`, are not inherited by child processes,
	@# and cannot be read out of /proc/<pid>/environ.
	@chmod 444 secrets/*
	@echo "  wrote secrets/ (files 0444 inside a 0700 directory, gitignored)"
	@echo
	@echo "Secrets are hex-encoded: URL-safe, so they cannot corrupt a DSN."
	@echo "The application reads them from /run/secrets/, never from its"
	@echo "environment - an env var is visible in docker inspect and in"
	@echo "/proc/<pid>/environ, a mounted 0400 file is not."
	@echo
	@echo "Now set PUBLIC_BASE_URL in .env before printing any labels."

## --------------------------------------------------------------- database
# NOT the development path right now - see `make baseline` and D-38.  While the
# schema is still moving there is one regenerated baseline rather than a chain
# of revisions, so this target is for when that stops being true and real
# history starts.
#
# Generating a migration has to WRITE files, but the web container runs with a
# read-only root filesystem.  Rather than weaken that, generation happens in a
# throwaway container with a writable layer and the result is copied out.
.PHONY: migrate
migrate: ## Generate a migration from model changes (M="message")
	@docker rm -f doom-mig >/dev/null 2>&1 || true
	@# Runs the migrate-dev service (a writable, root variant of `migrate`, #51),
	@# so the admin password, SECRET_KEY and the Redis password arrive as mounted
	@# files: nothing sensitive is in this recipe, the docker argv or `docker
	@# inspect`. The database must already be at head, which make up does. The
	@# trap removes the stopped container even if `flask db migrate` fails.
	@echo "  running 'flask db migrate' as $(POSTGRES_ADMIN_USER) in a throwaway container..."
	@set -e; \
	trap 'docker rm -f doom-mig >/dev/null 2>&1 || true' EXIT; \
	before=$$(ls app/migrations/versions/*.py 2>/dev/null | sort); \
	$(COMPOSE) run -T --name doom-mig migrate-dev flask db migrate -m "$(or $(M),auto)"; \
	docker cp doom-mig:/srv/doom/migrations/versions ./app/migrations/; \
	after=$$(ls app/migrations/versions/*.py 2>/dev/null | sort); \
	if [ "$$before" = "$$after" ]; then \
		echo "  no schema changes detected - nothing written"; \
	else \
		echo "  new migration written to app/migrations/versions - review it, then: make build && make upgrade"; \
	fi

# Two steps, because only one of them is schema.  `flask db-grants` applies the
# audit_log REVOKE, which used to live inside a migration - a bad home for it
# twice over: it depended on a particular revision having run, and that
# revision's downgrade() handed the verbs back.  Now the migration history is a
# regenerable baseline (D-38), so nothing durable can live in it at all.
# Development only, and deliberately destructive.
#
# While the schema is still moving, the migration history is a single baseline
# regenerated from the models rather than a chain of incremental revisions
# (D-38).  The trade is: no per-change migration file to write and review, at
# the cost of recreating the database whenever the schema changes.  This is that
# recreation.
#
# Autogenerate diffs the models against what is already in the database, so a
# database that is already up to date produces an EMPTY migration.  That is why
# this drops the volume first rather than just deleting the files.
.PHONY: baseline
baseline: ## Regenerate the one baseline migration from models (DESTROYS the database)
	@echo "This deletes every migration file and recreates the database from scratch."
	@read -p "Type 'yes' to continue: " ok; [ "$$ok" = "yes" ] || exit 1
	rm -f app/migrations/versions/*.py
	$(COMPOSE) down -v
	$(MAKE) up
	@docker rm -f doom-mig >/dev/null 2>&1 || true
	@# The same migrate-dev service as `make migrate` (#51): mounted secret files,
	@# no -e. make up has just run the (empty) migration step against a new volume.
	@echo "  running 'flask db migrate' as $(POSTGRES_ADMIN_USER) in a throwaway container..."
	@set -e; \
	trap 'docker rm -f doom-mig >/dev/null 2>&1 || true' EXIT; \
	$(COMPOSE) run -T --name doom-mig migrate-dev flask db migrate -m "baseline schema"; \
	docker cp doom-mig:/srv/doom/migrations/versions ./app/migrations/
	@echo
	@echo "Baseline written to app/migrations/versions - read it, then:"
	@echo "  make build && make upgrade && make verify-db-roles"

.PHONY: upgrade
upgrade: ## Re-run the migration step by hand (make up already does this)
	@# The one-shot migrate service (#50): extensions, migrations and the privilege
	@# rules, as the schema owner, with the admin password mounted as a file. No
	@# secret is passed here, so nothing sensitive is echoed or in the docker argv.
	@# Add DOOM_ALLOW_DESTRUCTIVE_MIGRATION=1 only after make backup, to accept a
	@# migration that drops or rewrites data.
	$(COMPOSE) run --rm migrate

.PHONY: seed
seed: upgrade ## Load demo data (runs make upgrade first)
	$(COMPOSE) run --rm web flask seed

.PHONY: db-shell
db-shell: ## psql as the ADMIN role
	$(COMPOSE) exec db psql -U $(POSTGRES_ADMIN_USER) -d $(POSTGRES_DB)

.PHONY: db-shell-app
db-shell-app: ## psql as the RESTRICTED app role - use this to prove least privilege
	@# The password is read from the secret file INSIDE the db container, so
	@# it never crosses the host command line or the terminal (#52).  `exec`
	@# keeps psql as the foreground process, which is what lets the TTY through.
	$(COMPOSE) exec db sh -c 'PGPASSWORD="$$(cat /run/secrets/doom_app_db_password)" exec psql "$$@"' sh \
		-U $(APP_DB_USER) -d $(POSTGRES_DB) -h 127.0.0.1

# The two-role split is the control T-08, T-35 and D-08 all rest on, and until
# this target existed nothing checked it: `make test` connects to a separate
# doom_test database as the ADMIN role, so the whole suite passes whether or not
# doom_app exists.  It did not exist - db/init/01-roles.sh aborted on an unbound
# variable before creating it, and the container restarted onto an already
# initialised data directory, skipping the script and looking healthy.  Postgres
# reports a missing role as "password authentication failed" (it will not confirm
# whether a role exists), so the only symptom was `make seed` failing as though
# the password were wrong.
#
# The grant sweep below was added for the same reason one step further in: the
# original version proved doom_app could SELECT and stopped there, so INSERT -
# the one verb `make seed` actually needs - was never checked by anything.  A
# table that missed the ALTER DEFAULT PRIVILEGES grant would have passed every
# check in CI and failed on the first row written.  It asks the catalogue
# instead of writing a probe row, because the app role cannot clean up after
# itself on audit_log by design.
#
# Each assertion below is the executable evidence for a row in the ASVS ledger.
.PHONY: verify-db-roles
verify-db-roles: ## Prove the app role exists and is properly restricted
	@set -e; \
	app_psql() { $(COMPOSE) exec -T db sh -c 'PGPASSWORD="$$(cat /run/secrets/doom_app_db_password)" exec psql "$$@"' sh \
		-v ON_ERROR_STOP=1 -qtAX -U $(APP_DB_USER) -d $(POSTGRES_DB) -h 127.0.0.1 "$$@"; }; \
	echo "checking the application database role..."; \
	\
	app_psql -c 'SELECT 1' >/dev/null \
		|| { echo "FAIL: $(APP_DB_USER) cannot log in - was db/init/01-roles.sh skipped?"; exit 1; }; \
	echo "  ok: $(APP_DB_USER) can connect over TCP"; \
	\
	test "$$(app_psql -c \
		"SELECT count(*) FROM pg_extension WHERE extname = 'citext'")" = "1" \
		|| { echo "FAIL: citext missing - 01-roles.sh creates it, so init did not complete"; exit 1; }; \
	echo "  ok: citext is installed"; \
	\
	app_psql -c 'SELECT count(*) FROM items' >/dev/null \
		|| { echo "FAIL: $(APP_DB_USER) cannot SELECT (migrations run?)"; exit 1; }; \
	echo "  ok: DML reads are permitted"; \
	\
	missing="$$(app_psql -c "SELECT coalesce(string_agg(c.relname || ' ' || v.verb, ', ' ORDER BY c.relname, v.verb), '') FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE')) AS v(verb) WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname NOT IN ('alembic_version') AND NOT (c.relname = 'audit_log' AND v.verb IN ('UPDATE', 'DELETE')) AND NOT has_table_privilege(c.oid, v.verb)")"; \
	[ -z "$$missing" ] || { echo "FAIL: $(APP_DB_USER) is missing DML grants on: $$missing"; exit 1; }; \
	echo "  ok: every table grants the verbs the application needs"; \
	\
	if app_psql -c 'CREATE TABLE doom_privilege_probe (id int)' >/dev/null 2>&1; then \
		app_psql -c 'DROP TABLE IF EXISTS doom_privilege_probe' >/dev/null 2>&1 || true; \
		echo "FAIL: $(APP_DB_USER) can CREATE TABLE - it holds DDL it must not have"; exit 1; \
	fi; \
	echo "  ok: DDL is refused"; \
	\
	if app_psql -c "UPDATE audit_log SET detail = 'x'" >/dev/null 2>&1; then \
		echo "FAIL: $(APP_DB_USER) can UPDATE audit_log - history is rewritable"; exit 1; \
	fi; \
	if app_psql -c 'DELETE FROM audit_log' >/dev/null 2>&1; then \
		echo "FAIL: $(APP_DB_USER) can DELETE from audit_log - history is erasable"; exit 1; \
	fi; \
	echo "  ok: audit_log is append-only for $(APP_DB_USER)"; \
	echo "  clean: the two-role split is in place"

# The 6.4.1 claim is that no password reaches a process environment.  The
# check that used to stand behind it grepped PID 1's environ for
# `APP_DB_PASSWORD=` and `REDIS_PASSWORD=` - and returned zero while both
# passwords sat right beside them inside DATABASE_URL= and REDIS_URL=, put
# there by an entrypoint that assembled the DSNs in shell and exported them.
# A check that names the variables it expects can only find the leak it
# already knows about.  This one looks for the password values themselves,
# in every process of every running container, and in what `docker inspect`
# shows for each.  It used to look at `web` alone, which said nothing about db,
# cache, caddy or clamav.  `check-secret-env` is the static half: it reads the
# Compose render and this Makefile, which a running container cannot show.
.PHONY: verify-secrets
verify-secrets: check-secret-env ## Prove no secret value is in any container's process environment or docker inspect
	@set -e; \
	echo "checking that secret values stay out of process environments..."; \
	services=$$($(COMPOSE) ps --services --status running); \
	[ -n "$$services" ] || { echo "FAIL: no running service to check - is the stack up?"; exit 1; }; \
	for svc in $$services; do \
		inspected=$$(docker inspect $$($(COMPOSE) ps -q $$svc) --format '{{range .Config.Env}}{{println .}}{{end}}{{json .Config.Cmd}} {{json .Config.Entrypoint}}'); \
		environs=$$($(COMPOSE) exec -T $$svc sh -c 'for p in /proc/[0-9]*; do cat $$p/environ 2>/dev/null; echo; done | tr "\\0" "\\n"') \
			|| { echo "FAIL: could not read the process environments inside $$svc"; exit 1; }; \
		for f in secret_key totp_key postgres_password app_db_password redis_password; do \
			val=$$(cat secrets/$$f); \
			if printf '%s' "$$inspected" | grep -qF -- "$$val"; then \
				echo "FAIL: the value of secrets/$$f appears in docker inspect of $$svc"; exit 1; fi; \
			if printf '%s' "$$environs" | grep -qF -- "$$val"; then \
				echo "FAIL: the value of secrets/$$f is in a process environment inside $$svc"; exit 1; fi; \
		done; \
		echo "  ok: $$svc"; \
	done; \
	echo "  ok: no secret value in docker inspect or any process environment, in any service"; \
	if $(COMPOSE) exec -T web sh -c "tr '\\0' '\\n' < /proc/1/environ" | grep -qE '^(DATABASE_URL|REDIS_URL|SECRET_KEY|TOTP_KEY|APP_DB_PASSWORD|REDIS_PASSWORD)='; then \
		echo "FAIL: a DSN or raw secret variable is set in PID 1's environment"; exit 1; fi; \
	echo "  ok: only *_FILE paths reach the process; the DSNs are assembled in-process"; \
	echo "  clean: secrets are files, and stay files"

# Needs `make init` (secrets/ and .env); the stack need not be up.  Fails on a
# secret value in a rendered Compose service, or on a recipe in this file that
# hands one to docker.  Known gaps are in tools/secret-env-allowlist.txt, each
# against the issue that removes it; the check fails when one stops leaking
# too, so the list only shrinks.
.PHONY: check-secret-env
check-secret-env: ## Fail if a secret value reaches a Compose service environment or a docker argv in this Makefile
	@python3 tools/check_secret_env.py

.PHONY: verify-internal-tls
verify-internal-tls: ## Prove db, cache and caddy->web require TLS, verified against our CA
	@$(COMPOSE) exec -T web python3 - < tools/verify_internal_tls.py
	@echo "checking caddy -> web (ASVS 5.0.0-12.3.3)..."
	@docker run --rm --network doom_proxy curlimages/curl \
		-sS --max-time 3 http://web:8000/healthz >/dev/null 2>&1 \
		&& { echo "FAIL: web accepted a plaintext connection"; exit 1; } \
		|| echo "  ok: web refuses a plaintext connection"
	@docker run --rm --network doom_proxy \
		-v "$(CURDIR)/secrets/internal_ca.crt:/ca.crt:ro" curlimages/curl \
		-fsS --max-time 3 --cacert /ca.crt https://web:8000/healthz >/dev/null \
		&& echo "  ok: web serves a certificate verify-full trusts" \
		|| { echo "FAIL: caddy's view of web's certificate did not verify against the internal CA"; exit 1; }
	@echo "clean: every internal hop requires TLS, verified against the CA make init generated"

.PHONY: shell
shell: ## Shell inside the web container
	$(COMPOSE) exec web /bin/bash

## ----------------------------------------------------------------- operate
.PHONY: unlock-user
unlock-user: ## Clear a lockout: make unlock-user USER=alice
	@test -n "$(USER_NAME)" || { echo "usage: make unlock-user USER_NAME=alice"; exit 1; }
	$(COMPOSE) run --rm web flask unlock-user "$(USER_NAME)"

## ------------------------------------------------------------------ verify
# Tests need CREATE privileges for db.create_all(), so they run against a
# separate database under the ADMIN role.  The application itself never gets
# these credentials.
#
# They run from the `test` build stage - the runtime image plus the suite and
# pytest - because the runtime image no longer carries either (ASVS 14.2.2).
# The service sits behind a compose profile so nothing but this target builds
# or starts it.  The one-off `-e` overrides that used to live here are now the
# service's own environment in docker-compose.yml.
.PHONY: test
test: ## Run the test suite
	@$(COMPOSE) exec -T db psql -U $(POSTGRES_ADMIN_USER) -d postgres \
		-c "SELECT 1 FROM pg_database WHERE datname='doom_test'" | grep -q 1 || { \
		$(COMPOSE) exec -T db psql -U $(POSTGRES_ADMIN_USER) -d postgres -c "CREATE DATABASE doom_test;" && \
		$(COMPOSE) exec -T db psql -U $(POSTGRES_ADMIN_USER) -d doom_test -c "CREATE EXTENSION IF NOT EXISTS citext; CREATE EXTENSION IF NOT EXISTS pg_trgm;"; }
	$(COMPOSE) --profile test build --quiet test
	$(COMPOSE) --profile test run --rm test python -m pytest -p no:cacheprovider -q

.PHONY: audit-verify
audit-verify: ## Verify the audit hash chain and print the head hash
	$(COMPOSE) run --rm web flask audit-verify

.PHONY: lint
lint: ## Template safety grep - fails on an autoescape bypass or an inline style
	@echo "checking templates for autoescape bypasses..."
	@if grep -rnE '\|\s*safe|Markup\(' app/doom/templates app/doom 2>/dev/null | grep -v '^Binary'; then \
		echo; \
		echo "FAIL: '|safe' or 'Markup()' found."; \
		echo "User-supplied content must never bypass Jinja2 autoescaping (T-19)."; \
		echo "Render user content as text. If a genuine untrusted-HTML surface"; \
		echo "is ever needed, add a sanitiser as a dependency and a ledger row"; \
		echo "for ASVS 5.2.1 first - do not reach for |safe."; \
		exit 1; \
	fi
	@echo "  clean: no autoescape bypasses"
	@echo "checking templates for inline styles..."
	@if grep -rnE '[[:space:]]style[[:space:]]*=[[:space:]]*["'"'"']' app/doom/templates; then \
		echo; \
		echo "FAIL: inline style attribute (blocked by the CSP)."; \
		echo "style-src is 'self' with no 'unsafe-inline', so the browser refuses it."; \
		echo "Put the rule in app/doom/static/css/doom.css and use a class (#114)."; \
		exit 1; \
	fi
	@echo "  clean: no inline styles"
	@python3 tools/security_assessment.py

.PHONY: verify-version
verify-version: ## Check a release tag agrees with __version__ (TAG=v1.2.3, or HEAD's tag)
	@code=$$(grep -oE '^__version__ = "[^"]+"' app/doom/__init__.py | cut -d'"' -f2); \
	if [ -z "$$code" ]; then \
		echo "FAIL: no __version__ found in app/doom/__init__.py"; exit 1; \
	fi; \
	if ! echo "$$code" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$$'; then \
		echo "FAIL: __version__ '$$code' is not a bare semantic version (1.2.3)"; exit 1; \
	fi; \
	tag="$(TAG)"; \
	if [ -z "$$tag" ]; then \
		tag=$$(git describe --exact-match --tags HEAD 2>/dev/null || true); \
	fi; \
	if [ -z "$$tag" ]; then \
		echo "  note: HEAD carries no release tag; __version__ is $$code"; \
		exit 0; \
	fi; \
	if [ "$$tag" != "v$$code" ]; then \
		echo "FAIL: tag $$tag disagrees with __version__ $$code."; \
		echo "      A container tagged $$tag would report $$code at startup."; \
		echo "      Either retag as v$$code, or bump __version__ in"; \
		echo "      app/doom/__init__.py to $${tag#v} and commit before tagging."; \
		exit 1; \
	fi; \
	echo "  clean: tag $$tag matches __version__ $$code"

## --------------------------------------------------------------- scorecard
# OpenSSF Scorecard: how the repository is run (token scopes, pinning, branch
# rules). The published score comes from .github/workflows/scorecard.yml; these
# two are for looking before a merge. Compare per check, never by aggregate:
# local mode runs only the checks that need no GitHub data, so its average is
# over a different set.
#
# Renovate moves the tag and digest, in one PR with the workflow's action. Check
# that this is the Scorecard version the action bundles (its go.mod): if the two
# differ, a local row can disagree with the published one.
# ghcr.io, not gcr.io/openssf, which refuses pulls.
SCORECARD_IMAGE := ghcr.io/ossf/scorecard:v5.7.0@sha256:70b14bcf41b0a1dda48742257a95bf284f81a6dca866e5c96e3f533bb102666f

# The token is read when the recipe runs and handed over by NAME, so its value
# is in no argv, no file and not in .env (#54). Reading the branch rules needs a
# login that can see this repository's settings.
.PHONY: scorecard
scorecard: ## Score crow50/DOOM as it is on GitHub with OpenSSF Scorecard (needs gh auth login)
	@set -eu; \
	GITHUB_AUTH_TOKEN="$$(gh auth token)" || { echo "no GitHub token: run 'gh auth login' first" >&2; exit 1; }; \
	export GITHUB_AUTH_TOKEN; \
	docker run --rm -e GITHUB_AUTH_TOKEN $(SCORECARD_IMAGE) \
		--repo=github.com/crow50/DOOM --show-details

# The container gets an export of HEAD, streamed into it, and no mount: .env,
# secrets/ and anything else untracked or ignored cannot be reached, and nothing
# is written to the host. Commit a change before scoring it. --rm removes the
# container, and the copy with it, when the run ends.
.PHONY: scorecard-local
scorecard-local: ## Score the last commit (HEAD) with Scorecard's local-mode checks, before merging
	@set -euo pipefail; \
	cid=$$(docker create --rm $(SCORECARD_IMAGE) --local=/src --show-details); \
	git archive --prefix=src/ HEAD | docker cp - "$$cid:/" \
		|| { docker rm "$$cid" >/dev/null; exit 1; }; \
	docker start -a "$$cid"

.PHONY: passwords-corpus
passwords-corpus: ## Regenerate the breach corpus in security/data/
	@python3 tools/build_password_corpus.py

## ------------------------------------------------------------------- certs
# Topology C only (caddy/conf.d/README.md).  Local checks: DOOM_DOMAIN through
# this host's resolver and Caddy's own listeners.  Nothing leaves the host, and
# whether the outside can reach it is always reported as unverified.
.PHONY: verify-public-reachability
verify-public-reachability: ## Pre-flight before an ACME attempt: DNS, CGNAT, local ports (no outside traffic)
	@python3 tools/verify_public_reachability.py

.PHONY: verify-cert
verify-cert: ## Check the served certificate, and that a renewed file was picked up
	@set -e; \
	command -v openssl >/dev/null 2>&1 \
		|| { echo "SKIP: openssl is not on this host, so the served certificate cannot be read"; exit 0; }; \
	host=$${DOOM_DOMAIN:-localhost}; port=$${HTTPS_PORT:-443}; \
	echo "checking the certificate served on 127.0.0.1:$$port for $$host..."; \
	served=$$(openssl s_client -connect 127.0.0.1:$$port -servername $$host </dev/null 2>/dev/null \
		| openssl x509 2>/dev/null); \
	test -n "$$served" \
		|| { echo "FAIL: nothing answered TLS on 127.0.0.1:$$port - is the stack up?"; exit 1; }; \
	printf '%s\n' "$$served" | openssl x509 -noout -subject -issuer -enddate | sed 's/^/  /'; \
	\
	configured=$$(cat caddy/conf.d/site/*.caddy 2>/dev/null \
		| sed -n 's/^[[:space:]]*tls[[:space:]]\{1,\}\([^[:space:]]*\).*/\1/p' | head -1); \
	\
	if [ -z "$$configured" ]; then \
		if printf '%s\n' "$$served" | openssl x509 -noout -checkend 0 >/dev/null 2>&1; then \
			echo "  ok: Caddy is managing this certificate itself, and it is valid"; \
			echo "      A short expiry here is normal and not a finding: Caddy's"; \
			echo "      internal CA issues 12-hour leaves and renews them itself."; \
			exit 0; \
		fi; \
		echo "FAIL: the served certificate has expired and Caddy manages it, so"; \
		echo "      renewal is broken rather than merely due. Check the caddy logs."; \
		exit 1; \
	fi; \
	\
	if printf '%s\n' "$$served" | openssl x509 -noout -checkend $$((21*86400)) >/dev/null 2>&1; then \
		echo "  ok: more than 21 days of validity left"; \
	else \
		echo "FAIL: this certificate comes from a file, so nothing here renews it,"; \
		echo "      and it expires within 21 days (or already has)."; exit 1; \
	fi; \
	\
	onhost=caddy/certs/$${configured##*/}; \
	test -f "$$onhost" \
		|| { echo "FAIL: $$configured is configured but $$onhost does not exist"; exit 1; }; \
	disk=$$(openssl x509 -noout -fingerprint -sha256 -in "$$onhost" 2>/dev/null | cut -d= -f2); \
	wire=$$(printf '%s\n' "$$served" | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2); \
	if [ "$$disk" = "$$wire" ]; then \
		echo "  ok: the file on disk is the certificate being served"; \
	else \
		echo "FAIL: $$onhost has been replaced but Caddy is still serving the old"; \
		echo "      certificate. Caddy reads a 'tls <file>' certificate once, at"; \
		echo "      config load, and does not watch the file - so a renewal in"; \
		echo "      place takes effect only on restart:"; \
		echo; \
		echo "          docker compose restart caddy"; \
		echo; \
		echo "      Hook that onto your renewal (acme.sh --reloadcmd, certbot"; \
		echo "      --deploy-hook) so this cannot happen again."; \
		exit 1; \
	fi

.PHONY: trust-cert
trust-cert: ## Export Caddy's root CA for installing on a demo phone
	@mkdir -p certs
	$(COMPOSE) cp caddy:/data/caddy/pki/authorities/local/root.crt certs/doom-root-ca.crt
	@echo
	@echo "Wrote certs/doom-root-ca.crt"
	@echo "Transfer it to the phone and install under Settings > Security >"
	@echo "Encryption & credentials > Install a certificate > CA certificate."
	@echo
	@echo "If Android refuses it, use the cloudflared fallback in docs/DEMO.md -"
	@echo "Web NFC needs a genuine secure context and will not run without one."

## ------------------------------------------------------------------ backup
# Why each of these recipes is ONE shell command with its own `set -o pipefail`
# rather than a global `.SHELLFLAGS := -o pipefail -c`: existing recipes (for
# example `make test`'s `psql | grep -q`) rely on a pipeline's status being that
# of its last command, and pipefail would turn grep's early exit into a SIGPIPE
# failure there.
#
# What a backup contains: dumps hold password hashes, TOTP secrets and the audit
# log, and the uploads archive holds every photo, so everything is created under
# `umask 077` in a 0700 directory (an existing directory is tightened too).
#
# A backup is only reported when both archives are verifiably complete. A dump
# that ends without pg_dump's closing marker (a failed or cut-off dump gzips
# just as happily as a good one) or an archive tar cannot list is an error, and
# both files of the pair are removed so nothing that looks valid is left behind.
# The uploads archive is streamed over stdout rather than written through a bind
# mount: the container runs as uid 10001 and cannot necessarily write to a host
# directory, which fails silently and leaves an empty archive.
# Encrypted backups (#72, D-56). The public key is the only half that lives on
# this host, so `make backup` (and any scheduled job) can make backups but not
# read them; the private key is shown once by `make backup-key` and kept by a
# person, printed with the recovery codes. Losing it makes every encrypted backup
# unrecoverable, and nothing here can get it back. GnuPG, because it is on every
# host and in CI, streams, and a restore needs nothing but the private key.
BACKUP_PUBKEY ?= secrets/backup_public.asc

.PHONY: backup
backup: ## Back up BOTH the database and the uploaded files (encrypted once make backup-key has run)
	@set -euo pipefail; umask 077; \
	mkdir -p $(BACKUP_DIR); chmod 700 $(BACKUP_DIR); \
	ext=; home=; fpr=; \
	if [ -s "$(BACKUP_PUBKEY)" ]; then \
		command -v gpg >/dev/null || { echo "gpg is needed to encrypt backups (apt install gnupg)" >&2; exit 1; }; \
		ext=.gpg; home=$$(mktemp -d); \
		gpg --homedir "$$home" --batch --quiet --import "$(BACKUP_PUBKEY)" 2>/dev/null \
			|| { echo "$(BACKUP_PUBKEY) is not a usable public key" >&2; exit 1; }; \
		fpr=$$(gpg --homedir "$$home" --list-keys --with-colons 2>/dev/null | awk -F: '/^fpr/ {print $$10; exit}'); \
	fi; \
	work=$$(mktemp -d "$(BACKUP_DIR)/.work.XXXXXX"); \
	db=$(BACKUP_DIR)/doom-db-$(STAMP).sql.gz$$ext; \
	up=$(BACKUP_DIR)/doom-uploads-$(STAMP).tar.gz$$ext; \
	ok=; trap '[ -z "$$home" ] || { gpgconf --homedir "$$home" --kill all >/dev/null 2>&1 || true; rm -rf "$$home"; }; rm -rf "$$work"; [ -n "$$ok" ] || { rm -f "$$db" "$$up"; echo "backup FAILED - no archives kept" >&2; }' EXIT; \
	seal() { gpg --homedir "$$home" --batch --yes --quiet --trust-model always --compress-algo none -r "$$fpr" -o "$$2" -e "$$1"; \
		{ gpg --homedir "$$home" --batch --list-packets "$$2" 2>/dev/null || true; } | grep -qE 'pubkey enc packet|tag=1 ' \
			|| { echo "$$2 was not encrypted" >&2; exit 1; }; }; \
	$(COMPOSE) exec -T db pg_dump -U $(POSTGRES_ADMIN_USER) -d $(POSTGRES_DB) | gzip > "$$work/db.gz"; \
	gzip -dc "$$work/db.gz" | tail -n 5 | grep -q 'PostgreSQL database dump complete' \
		|| { echo "the database dump is incomplete" >&2; exit 1; }; \
	$(COMPOSE) exec -T web tar czf - -C /var/lib/doom uploads > "$$work/uploads.tgz"; \
	tar tzf "$$work/uploads.tgz" > /dev/null || { echo "the uploads archive is unreadable" >&2; exit 1; }; \
	if [ -n "$$ext" ]; then seal "$$work/db.gz" "$$db"; seal "$$work/uploads.tgz" "$$up"; \
	else mv "$$work/db.gz" "$$db"; mv "$$work/uploads.tgz" "$$up"; fi; \
	ok=1; \
	echo; echo "  $$db"; echo "  $$up"; echo; \
	echo "A database dump alone is NOT a backup here - every photo and"; \
	echo "document lives in the uploads volume, not in Postgres."; \
	if [ -n "$$ext" ]; then \
		echo; echo "Encrypted to the key in $(BACKUP_PUBKEY). Restoring needs the private key:"; \
		echo "  make restore DB=... UPLOADS=... KEY=path/to/backup-private-key.asc"; \
	else \
		echo; echo "NOT ENCRYPTED: these files hold password hashes, TOTP secrets and every upload."; \
		echo "Run 'make backup-key' once to make a key; later backups are encrypted."; \
	fi

# Makes the backup keypair. The private half is shown ONCE (or written to
# KEY_OUT for a vault or CI) and is never kept here; only the public half is
# written, and only after the person confirms they have saved the private one, so
# declining leaves nothing behind. An existing key is not replaced without
# FORCE=1, because backups made with the old key can then only be read with it.
.PHONY: backup-key
backup-key: ## Make the backup key: keeps the public half here, shows the private half once
	@set -euo pipefail; umask 077; \
	command -v gpg >/dev/null || { echo "gpg is needed (apt install gnupg)" >&2; exit 1; }; \
	if [ -s "$(BACKUP_PUBKEY)" ] && [ -z "$(FORCE)" ]; then \
		echo "a backup key already exists ($(BACKUP_PUBKEY))." >&2; \
		echo "A new key cannot read backups made with the old one. Run again with FORCE=1 to replace it." >&2; \
		exit 1; \
	fi; \
	home=$$(mktemp -d); \
	trap 'gpgconf --homedir "$$home" --kill all >/dev/null 2>&1 || true; rm -rf "$$home"' EXIT; \
	g=(gpg --homedir "$$home" --batch --quiet --pinentry-mode loopback --passphrase ''); \
	"$${g[@]}" --quick-generate-key "DOOM backup key" ed25519 cert never 2>/dev/null; \
	fpr=$$(gpg --homedir "$$home" --list-keys --with-colons 2>/dev/null | awk -F: '/^fpr/ {print $$10; exit}'); \
	"$${g[@]}" --quick-add-key "$$fpr" cv25519 encr never 2>/dev/null; \
	"$${g[@]}" --armor --export "$$fpr" > "$$home/public.asc"; \
	"$${g[@]}" --armor --export-secret-keys "$$fpr" > "$$home/private.asc"; \
	if [ -n "$(KEY_OUT)" ]; then \
		install -m 600 "$$home/private.asc" "$(KEY_OUT)"; \
		echo "private key written to $(KEY_OUT) (0600). Move it somewhere that is not this host."; \
	else \
		echo; \
		echo "  BACKUP KEY - shown once. Print it with your recovery codes and keep the"; \
		echo "  paper somewhere that is not this host. Anyone with it can read every backup;"; \
		echo "  if you lose it, every encrypted backup is unrecoverable and nobody can help."; \
		echo; echo "  Fingerprint: $$fpr"; echo; \
		cat "$$home/private.asc"; echo; \
		read -p "Type SAVED once you have printed or stored it (anything else cancels): " ans; \
		[ "$$ans" = "SAVED" ] || { echo "cancelled: no key was set up" >&2; exit 1; }; \
	fi; \
	mkdir -p "$$(dirname "$(BACKUP_PUBKEY)")"; \
	install -m 644 "$$home/public.asc" "$(BACKUP_PUBKEY)"; \
	echo "public key kept in $(BACKUP_PUBKEY); make backup now encrypts."

# Relations in the public schema that do not belong to an extension: what makes
# a database "not empty" for `make restore`.
RESTORE_COUNT_SQL := SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m','S','f') AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e')

# The privilege rules `flask db-grants` applies are not in a dump: pg_dump records
# `GRANT SELECT,INSERT` on audit_log and no REVOKE, and the default privileges
# from db/init/01-roles.sh hand the application role UPDATE and DELETE on every
# table the restore creates. A restored database would therefore let the
# application rewrite the audit log, so the rules are applied again here, as
# `make upgrade` applies them (the restore drill and `make verify-db-roles`
# prove the outcome). Overridable only so the shell test, which has no
# application image, can stand it down.
RESTORE_GRANTS ?= $(COMPOSE) run --rm migrate flask db-grants

# Nothing is touched until both archives pass a check and the target database
# is known to be empty (or FORCE=1 was given). The dump then runs as ONE
# transaction that stops at its first error, so a restore either happens whole
# or not at all. "restore complete" is the last thing printed, and only if
# everything before it succeeded. The uploads are extracted by the web
# container's own user, so they come back owned by it.
#
# An archive ending in .gpg is encrypted (#72) and needs KEY=<the private key
# file>. The key is imported into a throwaway keyring that is deleted on exit.
# Both archives are decrypted and checked in full BEFORE the database is touched,
# so a wrong key is refused with nothing changed.
.PHONY: restore
restore: ## Restore a backup pair into an EMPTY database: make restore DB=... UPLOADS=... [KEY=...] [FORCE=1]
	@test -n "$(DB)" || { echo "usage: make restore DB=backups/doom-db-*.sql.gz[.gpg] UPLOADS=backups/doom-uploads-*.tar.gz[.gpg] [KEY=private-key.asc] [FORCE=1]"; exit 1; }
	@set -euo pipefail; umask 077; \
	home=; trap '[ -z "$$home" ] || { gpgconf --homedir "$$home" --kill all >/dev/null 2>&1 || true; rm -rf "$$home"; }' EXIT; \
	open() { case "$$1" in *.gpg) gpg --homedir "$$home" --batch --quiet --decrypt "$$1";; *) cat "$$1";; esac; }; \
	test -f "$(DB)" || { echo "no such file: $(DB)" >&2; exit 1; }; \
	if [ -n "$(UPLOADS)" ]; then test -f "$(UPLOADS)" || { echo "no such file: $(UPLOADS)" >&2; exit 1; }; fi; \
	case "$(DB) $(UPLOADS)" in *.gpg*) \
		test -n "$(KEY)" || { echo "this backup is encrypted: pass the private key, KEY=path/to/backup-private-key.asc" >&2; exit 1; }; \
		test -f "$(KEY)" || { echo "no such file: $(KEY)" >&2; exit 1; }; \
		command -v gpg >/dev/null || { echo "gpg is needed to read an encrypted backup (apt install gnupg)" >&2; exit 1; }; \
		home=$$(mktemp -d); \
		gpg --homedir "$$home" --batch --quiet --import "$(KEY)" 2>/dev/null \
			|| { echo "$(KEY) is not a usable private key" >&2; exit 1; };; \
	esac; \
	open "$(DB)" 2>/dev/null | gzip -t 2>/dev/null \
		|| { echo "cannot read $(DB): it is damaged, or the key is not the one it was encrypted to" >&2; exit 1; }; \
	open "$(DB)" | gzip -dc | tail -n 5 | grep -q 'PostgreSQL database dump complete' \
		|| { echo "$(DB) is not a complete database dump" >&2; exit 1; }; \
	if [ -n "$(UPLOADS)" ]; then \
		open "$(UPLOADS)" 2>/dev/null | gzip -dc 2>/dev/null | tar t > /dev/null 2>&1 \
			|| { echo "cannot read $(UPLOADS): it is damaged, or the key is not the one it was encrypted to" >&2; exit 1; }; \
	fi; \
	rows=$$($(COMPOSE) exec -T db psql -U $(POSTGRES_ADMIN_USER) -d $(POSTGRES_DB) -X -tA -c "$(RESTORE_COUNT_SQL)"); \
	if [ "$$rows" != 0 ] && [ -z "$(FORCE)" ]; then \
		echo "refusing to restore: database $(POSTGRES_DB) already holds $$rows tables/views/sequences." >&2; \
		echo "Restore into an empty database, or run again with FORCE=1 to replace what is there." >&2; \
		exit 1; \
	fi; \
	{ test -z "$(FORCE)" || cat db/restore-clear.sql; open "$(DB)" | gzip -dc; } \
		| $(COMPOSE) exec -T db psql -U $(POSTGRES_ADMIN_USER) -d $(POSTGRES_DB) \
			-X -q --single-transaction -v ON_ERROR_STOP=1 -f -; \
	if [ -n "$(UPLOADS)" ]; then \
		open "$(UPLOADS)" | gzip -dc | $(COMPOSE) exec -T web tar xf - -C /var/lib/doom; \
	fi; \
	$(RESTORE_GRANTS); \
	echo "restore complete"

## ------------------------------------------------------------------- clean
.PHONY: clean
clean: ## Stop and DELETE all data volumes
	@echo "About to destroy the Compose project '$(COMPOSE_PROJECT)' on this host."
	@echo
	@echo "Containers running in it:"
	@if out=$$($(COMPOSE) --profile test ps --format '  {{.Name}}  ({{.Status}})' 2>&1); then \
		echo "$${out:-  none - nothing is running}"; \
	else echo "  could not list them - Compose said: $$out"; fi
	@echo "Volumes it will remove:"
	@if out=$$(docker volume ls --filter label=com.docker.compose.project=$(COMPOSE_PROJECT) --format '  {{.Name}}' 2>&1); then \
		echo "$${out:-  none}"; \
	else echo "  could not list them - Docker said: $$out"; fi
	@echo
	@echo "This destroys the database, every uploaded file, .env, and secrets."
	@echo "If this host serves a live stack, do not continue - run 'make backup' first."
	@read -p "Type 'yes' to continue: " ok; [ "$$ok" = "yes" ] || exit 1
	$(COMPOSE) --profile test down -v --rmi local
	@rm -f .env
	@rm -rf secrets

# Images the review and test tooling leaves behind, which `make clean` cannot
# see because `--rmi local` only removes what docker-compose.yml builds:
#   doom-review-*, doomreview-<hash>-*   tools/run_security_review.py
#   doom-clamav:test, doom-db-tls-test   one-off test builds
# Matched on repository:tag.  The stack's own images (doom-web, doom-db,
# doom-clamav:latest, doom-web-test) deliberately do not match.
DEV_IMAGE_PATTERN := ^(doom-review-[^:]+|doomreview-[^:]+|doom-db-tls-test):|^doom-clamav:test$$

# Kept apart from `clean`: that deletes data volumes behind a confirmation,
# this deletes nothing that cannot be rebuilt, so it asks nothing.  `docker
# rmi` is run without -f, so an image a container still uses is kept and
# reported rather than removed.  Volumes are never touched.  Build cache is
# per Docker daemon, not per project, so `builder prune` also clears cache
# other projects on this host left behind; it only costs them a slower build.
.PHONY: prune-dev-artifacts
prune-dev-artifacts: ## Remove review/test images and build cache (the stack is untouched)
	@set -eo pipefail; removed=0; kept=0; \
	all=$$(docker image ls --format '{{.Repository}}:{{.Tag}}'); \
	for img in $$(printf '%s\n' "$$all" | grep -E '$(DEV_IMAGE_PATTERN)' || true); do \
		if out=$$(docker rmi "$$img" 2>&1); then \
			echo "  removed image  $$img"; removed=$$((removed + 1)); \
		else \
			echo "  kept image     $$img  ($$(printf '%s' "$$out" | head -1))"; kept=$$((kept + 1)); \
		fi; \
	done; \
	echo "review/test images: $$removed removed, $$kept kept"; \
	docker builder prune -f | sed -n 's/^Total:[[:space:]]*/build cache reclaimed: /p'

.PHONY: help
help: ## Show this help
	@echo "D.O.O.M. - Don't Organize Only Move"
	@echo
	@grep -hE '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'
