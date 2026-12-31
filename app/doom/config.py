"""Application configuration - fails closed.

Every setting that matters to security is read from the environment and
validated here, at import time.  If something required is missing, weak, or
still holds a placeholder, the process raises and the container never starts.

That is deliberate.  A misconfigured deployment that boots anyway is worse
than one that refuses to: a guessable SECRET_KEY silently makes every session
cookie forgeable (T-05), and nobody notices until it is exploited.  A crash
loop is loud.
"""

from __future__ import annotations

import os
from datetime import timedelta
from urllib.parse import quote

from sqlalchemy.engine import URL

from . import validation as v


class ConfigError(RuntimeError):
    """Raised when the environment cannot support a safe boot."""


#: Where every internal TLS client in this stack finds the CA that signed
#: db, cache and web's certificates (ASVS 5.0.0-12.3.1, 12.3.4). Fixed by
#: docker-compose.yml's secret mount, the same way `db` and `cache` are
#: fixed hostnames rather than something an operator would configure.
INTERNAL_CA_PATH = "/run/secrets/doom_internal_ca_cert"


#: Values that mean "nobody has set this yet".
_PLACEHOLDERS = {
    "",
    "CHANGE_ME",
    "changeme",
    "secret",
    "dev",
    "development",
    "test",
    "password",
}


def _read_secret(name: str) -> str:
    """Read a secret from a file if one is configured, else the environment.

    ASVS 6.4.1 asks for secrets to be created, stored and access-controlled
    outside the application. Environment variables are the weakest common
    option: they are inherited by every child process, appear in
    ``docker inspect``, and are trivially dumped by anything that can read
    ``/proc/<pid>/environ``.

    A file read once at startup is strictly better — it can be mode 0400,
    owned by one user, mounted read-only, and it never lands in a process
    listing. ``<NAME>_FILE`` therefore wins over ``<NAME>`` when both are set,
    which is also the convention Docker secrets and Kubernetes use, so moving
    to a real vault later is a mount change rather than a code change.
    """
    path = os.environ.get(f"{name}_FILE", "").strip()
    if path:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return handle.read().strip()
        except OSError as exc:
            raise ConfigError(
                f"{name}_FILE points at {path!r}, which could not be read: {exc}. "
                f"Refusing to fall back to the environment — a secret that "
                f"silently comes from somewhere other than where you configured "
                f"it is worse than no secret at all."
            ) from exc

    return os.environ.get(name, "").strip()


def _require(name: str, *, min_length: int = 1) -> str:
    """Read a required secret or setting, rejecting placeholder values."""
    value = _read_secret(name)

    if value in _PLACEHOLDERS:
        raise ConfigError(
            f"{name} is unset or still holds a placeholder value. "
            f"Run `make init` to generate real secrets. "
            f"Refusing to start rather than run with a guessable {name}."
        )
    if len(value) < min_length:
        raise ConfigError(
            f"{name} must be at least {min_length} characters; got {len(value)}."
        )
    return value


def app_db_role() -> str:
    """The restricted application role's name: one definition, read by the DSN
    below and by ``flask db-grants``.

    The default is ``doom_app``, which is also what ``docker-compose.yml`` and
    ``db/init/01-roles.sh`` fall back to. Stripped, so a stray space in ``.env``
    cannot make the DSN and the REVOKE name two different roles.
    """
    return os.environ.get("APP_DB_USER", "doom_app").strip()


def _database_url() -> str:
    """The application's DSN, assembled here so no password touches the environment.

    ``DATABASE_URL`` wins when it is set: that is how ``make migrate`` and
    ``make baseline`` still hand a throwaway container the ADMIN role's DSN
    (#51 removes that). ``make upgrade`` and ``make up`` no longer do: the
    ``migrate`` service reads the admin password from a mounted file, through
    ``DB_CONNECT_USER`` and ``DB_CONNECT_PASSWORD_FILE`` (#50).  The running application never receives one.  It gets the
    parts - a role name, a database name, and a password that lives in a
    mounted file - and builds the URL in-process (ASVS 6.4.1).

    This used to be done by a shell entrypoint that ``export``ed the finished
    URL before ``exec``ing gunicorn.  That put the password into PID 1's
    environment and, by inheritance, into every worker's - precisely the
    exposure the file-based secrets were introduced to remove, and the
    published check (a grep for ``APP_DB_PASSWORD=``) could not see it because
    the variable was called ``DATABASE_URL``.  ``make verify-secrets`` now
    greps for the password itself.
    """
    explicit = os.environ.get("DATABASE_URL", "").strip()
    if explicit:
        return explicit

    name = os.environ.get("POSTGRES_DB", "doom").strip()
    # The one-shot ``migrate`` service signs in as the schema owner, but it must
    # still know who the application role is: ``flask db-grants`` revokes from
    # ``APP_DB_USER``. So the role it connects as has its own pair of variables,
    # and ``APP_DB_USER`` keeps meaning "the application's role" everywhere.
    # ``web`` never sets these, so it cannot be pointed at the admin password.
    if os.environ.get("DB_CONNECT_USER", "").strip():
        login = os.environ["DB_CONNECT_USER"].strip()
        password = _require("DB_CONNECT_PASSWORD", min_length=16)
    else:
        login = app_db_role()
        password = _require("APP_DB_PASSWORD", min_length=16)
    # URL.create rather than trusting `make init`'s hex or building a string by
    # hand: every part is data to SQLAlchemy, so a password that arrives from
    # somewhere else cannot smuggle a host or a query string into the DSN.
    #
    # sslmode=verify-full, not require: `require` encrypts but accepts any
    # certificate, which is encryption without authentication - a
    # person-in-the-middle with any certificate at all would pass it. Only
    # verify-full checks the presented certificate is signed by our CA AND
    # names the host being dialled (ASVS 5.0.0-12.3.1, 12.3.4). db/init/00-hba.sh
    # is the other half: pg_hba.conf refuses a connection that isn't TLS at all.
    #
    # Rendered to a string at the end, because DATABASE_URL (above) is a plain
    # string and Flask-SQLAlchemy, tools/verify_internal_tls.py and the engine
    # all take one. hide_password=False is the point: str(URL) would mask it.
    return URL.create(
        "postgresql+psycopg",
        username=login,
        password=password,
        host="db",
        port=5432,
        database=name,
        query={"sslmode": "verify-full", "sslrootcert": INTERNAL_CA_PATH},
    ).render_as_string(hide_password=False)


def _redis_url() -> str:
    """The rate limiter's DSN.  Same rule, same reason as :func:`_database_url`."""
    explicit = os.environ.get("REDIS_URL", "").strip()
    if explicit:
        return explicit
    password = _require("REDIS_PASSWORD", min_length=16)
    # rediss://, not redis://: cache/redis.conf (written by `make init`) turns
    # the plaintext listener off entirely (`port 0`), so a scheme that asks
    # for TLS is the only one that connects at all. ssl_check_hostname
    # verifies the presented certificate names "cache", the same verify-full
    # property the database DSN asks for above.
    ca_path = quote(INTERNAL_CA_PATH, safe="/")
    return (
        f"rediss://:{quote(password, safe='')}@cache:6379/0"
        f"?ssl_cert_reqs=required&ssl_check_hostname=true&ssl_ca_certs={ca_path}"
    )


def _bounded_int(name: str, default: int, low: int, high: int) -> int:
    """An integer setting that must sit in ``low..high``; refuses to start otherwise."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, got {raw!r}.") from None
    if not low <= value <= high:
        raise ConfigError(f"{name} must be between {low} and {high}, got {value}.")
    return value


def _webauthn_config(public_base_url: str) -> tuple[str, str, tuple[str, ...]]:
    """Derive WebAuthn Relying Party id, name and allowed origins (#372).

    Defaults to ``PUBLIC_BASE_URL`` (never the inbound ``Host`` header, T-14).
    Deployments answering on extra hostnames (e.g. ``DOOM_EXTRA_HOSTS``) can list
    additional origins in ``WEBAUTHN_ORIGINS`` (space-separated) and optionally
    override ``WEBAUTHN_RP_ID``.
    """
    from urllib.parse import urlparse

    parsed_base = urlparse(public_base_url)
    base_host = (parsed_base.hostname or "").strip().lower()
    if not base_host:
        raise ConfigError(f"PUBLIC_BASE_URL {public_base_url!r} has no hostname for WebAuthn RP ID.")

    rp_id = os.environ.get("WEBAUTHN_RP_ID", "").strip().lower() or base_host
    if any(ch.isspace() for ch in rp_id) or "/" in rp_id or ":" in rp_id:
        raise ConfigError(f"WEBAUTHN_RP_ID must be a bare hostname, got {rp_id!r}.")

    rp_name = os.environ.get("WEBAUTHN_RP_NAME", "DOOM").strip() or "DOOM"

    def _origin_of(url: str) -> str:
        p = urlparse(url)
        if p.scheme not in {"https", "http"} or not p.hostname:
            raise ConfigError(f"Invalid WebAuthn origin {url!r}.")
        if p.scheme == "http" and p.hostname.lower() not in {"localhost", "127.0.0.1"}:
            raise ConfigError(f"WebAuthn origin must use https:// (got {url!r}).")
        if p.path not in {"", "/"} or p.query or p.fragment:
            raise ConfigError(f"WebAuthn origin must not include a path or query (got {url!r}).")
        host = p.hostname.lower()
        default_port = 443 if p.scheme == "https" else 80
        if p.port and p.port != default_port:
            return f"{p.scheme}://{host}:{p.port}"
        return f"{p.scheme}://{host}"

    origins: list[str] = [_origin_of(public_base_url)]
    raw_extra = os.environ.get("WEBAUTHN_ORIGINS", "").strip()
    if raw_extra:
        for item in raw_extra.split():
            origin = _origin_of(item)
            if origin not in origins:
                origins.append(origin)
    return rp_id, rp_name, tuple(origins)


def _flag(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _reset_delivery_config() -> tuple[str | None, str | None, str | None, str | None]:
    """Validate optional email password-reset delivery settings (#371).

    Off by default. When enabled, fails closed if the mode is unknown or its
    required destination is missing/malformed.
    """
    from urllib.parse import urlparse

    mode = os.environ.get("PASSWORD_RESET_DELIVERY", "").strip().lower() or None
    if mode is None:
        return None, None, None, None
    if mode not in v.PASSWORD_RESET_DELIVERY_MODES:
        allowed = ", ".join(v.PASSWORD_RESET_DELIVERY_MODES)
        raise ConfigError(
            f"PASSWORD_RESET_DELIVERY must be one of ({allowed}) or blank; got {mode!r}."
        )
    if mode == "spool":
        outbox = os.environ.get("PASSWORD_RESET_OUTBOX_DIR", "/var/lib/doom/outbox").strip()
        if not outbox:
            raise ConfigError("PASSWORD_RESET_OUTBOX_DIR must not be empty when delivery is 'spool'.")
        return mode, outbox, None, None

    webhook_url = os.environ.get("PASSWORD_RESET_WEBHOOK_URL", "").strip()
    parsed = urlparse(webhook_url)
    if not webhook_url or parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ConfigError(
            "PASSWORD_RESET_WEBHOOK_URL must be an http:// or https:// URL when delivery is 'webhook'."
        )
    webhook_token = _read_secret("PASSWORD_RESET_WEBHOOK_TOKEN") or None
    return mode, None, webhook_url, webhook_token


class Config:
    """Base configuration shared by every environment."""

    # --- identity -----------------------------------------------------------
    # 64 hex characters is what `make init` produces (openssl rand -hex 32).
    # Anything materially shorter is rejected outright.
    SECRET_KEY = _require("SECRET_KEY", min_length=32)
    # Seals the second factor's seed before it is stored (#65). A separate key
    # from SECRET_KEY on purpose: rotating the session key ends sessions, and
    # must not lock anyone out of their second factor. Required, because a
    # silent fallback would store the seed in plain text again.
    TOTP_KEY = _require("TOTP_KEY", min_length=64)
    # Only opens values sealed before a rotation (flask totp-reencrypt).
    TOTP_KEY_PREVIOUS = _read_secret("TOTP_KEY_PREVIOUS") or None

    # --- database -----------------------------------------------------------
    # This is the RESTRICTED role.  The application never receives credentials
    # capable of ALTER or DROP; migrations use a separate admin DSN supplied
    # only by `make upgrade` (T-35).  Assembled from APP_DB_PASSWORD_FILE
    # in-process, so the finished URL exists nowhere but here.
    SQLALCHEMY_DATABASE_URI = _database_url()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 300,
    }

    # --- rate limiting ------------------------------------------------------
    REDIS_URL = _redis_url()
    RATELIMIT_STORAGE_URI = REDIS_URL
    RATELIMIT_STRATEGY = "fixed-window"
    RATELIMIT_HEADERS_ENABLED = True

    # --- public identity ----------------------------------------------------
    # Every QR code and NFC tag is built from this value and never from the
    # inbound Host header.  Trusting the request would let an attacker poison
    # generated links, and would bake "localhost" into physical labels that
    # then have to be reprinted (T-14).
    PUBLIC_BASE_URL = _require("PUBLIC_BASE_URL", min_length=8).rstrip("/")
    WEBAUTHN_RP_ID, WEBAUTHN_RP_NAME, WEBAUTHN_ORIGINS = _webauthn_config(PUBLIC_BASE_URL)

    # --- sessions -----------------------------------------------------------
    # The "__Host-" prefix is a browser-enforced binding (ASVS 3.4.4): a cookie
    # carrying it is accepted only when it is Secure, has Path=/, and names no
    # Domain.  That makes it impossible for a sibling host, or anything that
    # manages to answer on a subdomain, to set or overwrite this cookie - a
    # guarantee the attributes below ask for but cannot enforce on their own.
    # It is refused outright over plaintext HTTP, which is already true of this
    # cookie because SESSION_COOKIE_SECURE is set.
    SESSION_COOKIE_NAME = "__Host-doom_session"
    SESSION_COOKIE_HTTPONLY = True          # JavaScript cannot read it (T-03)
    SESSION_COOKIE_SECURE = True            # never sent over plaintext (T-03)
    SESSION_COOKIE_SAMESITE = "Lax"         # cross-site POSTs drop the cookie
    PERMANENT_SESSION_LIFETIME = timedelta(hours=v.SESSION_LIFETIME_HOURS)
    SESSION_REFRESH_EACH_REQUEST = False

    # --- CSRF ---------------------------------------------------------------
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = None              # tied to session lifetime instead
    WTF_CSRF_SSL_STRICT = True

    # --- uploads ------------------------------------------------------------
    # Werkzeug refuses a larger body before buffering it, so an oversized
    # upload costs almost nothing to reject (T-28). The upload routes get
    # UPLOAD_REQUEST_MAX_BYTES instead, through doom.wrappers.DoomRequest.
    MAX_CONTENT_LENGTH = v.UPLOAD_MAX_BYTES
    UPLOAD_DIR = os.environ.get("UPLOAD_DIR", "/var/lib/doom/uploads")

    #: Days a trashed item can be restored before it may be purged (#75, D-58).
    TRASH_RETENTION_DAYS = _bounded_int(
        "TRASH_RETENTION_DAYS", v.TRASH_RETENTION_DAYS_DEFAULT, 1, v.TRASH_RETENTION_DAYS_MAX
    )

    # --- antivirus scanning (ASVS 5.0.0-5.4.3) -------------------------------
    # Same trust model as db and cache: clamd sits on the internal,
    # no-route-off-host network, so its hostname is fixed by
    # docker-compose.yml rather than exposed as something an operator would
    # ever legitimately point elsewhere. The timeout is the one knob that
    # varies by hardware - a cold engine on constrained CPU scans slower - so
    # it alone is configurable.
    CLAMD_HOST = "clamav"
    CLAMD_PORT = 3310
    CLAMD_SCAN_TIMEOUT = float(os.environ.get("CLAMD_SCAN_TIMEOUT", "20"))

    # --- barcode lookup (opt-in, off by default) ----------------------------
    # The application's only outbound call, and a deliberate, narrow exception
    # to D-13. Unset means no network access is attempted at all.
    #
    # The value names a provider in validation.BARCODE_PROVIDERS - a dict in
    # code. It is not a URL, and no request can make it one: the user supplies
    # a barcode (a parameter), never a destination (T-40).
    BARCODE_LOOKUP_PROVIDER = os.environ.get("BARCODE_LOOKUP_PROVIDER", "").strip() or None
    # Where the egress helper listens (#92), e.g. http://lookup:8081. Set, web asks the helper and
    # needs no route off the host; unset, web would have to make the request itself.
    BARCODE_LOOKUP_HELPER_URL = os.environ.get("BARCODE_LOOKUP_HELPER_URL", "").strip() or None

    # --- password reset & email verification delivery (opt-in, off by default, #371) ---
    # Off when PASSWORD_RESET_DELIVERY is unset: DOOM sends nothing and only
    # operator-issued reset codes work (D-12). Set to "spool" (atomic JSON files
    # in PASSWORD_RESET_OUTBOX_DIR for a host process) or "webhook" (internal HTTP
    # POST to PASSWORD_RESET_WEBHOOK_URL, e.g. http://mail:8082/send).
    (
        PASSWORD_RESET_DELIVERY,
        PASSWORD_RESET_OUTBOX_DIR,
        PASSWORD_RESET_WEBHOOK_URL,
        PASSWORD_RESET_WEBHOOK_TOKEN,
    ) = _reset_delivery_config()

    # --- telemetry (opt-in, off by default) ---------------------------------
    # Empty means nothing is sent. See doom/telemetry.py for what is and is
    # never sent, and docs/TELEMETRY.md for the egress decision it needs. The
    # DSN's key is a public ingest key, not a credential, but it can still be
    # read from a file like every other setting here (SENTRY_DSN_FILE).
    SENTRY_DSN = _read_secret("SENTRY_DSN")
    SENTRY_ENVIRONMENT = os.environ.get("SENTRY_ENVIRONMENT", "production").strip() or "production"
    UMAMI_URL = os.environ.get("UMAMI_URL", "").strip()
    UMAMI_WEBSITE_ID = os.environ.get("UMAMI_WEBSITE_ID", "").strip()

    # --- logging ------------------------------------------------------------
    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

    # --- hard invariants ----------------------------------------------------
    # A stack trace in the browser hands an attacker the schema, the file
    # layout, and often fragments of configuration (T-23).  DEBUG is not a
    # toggle in this application; the debugger is also a remote code execution
    # console, which has no place in anything reachable over a network.
    DEBUG = False
    TESTING = False

    @staticmethod
    def verify_runtime() -> None:
        """Final guard against a debug-enabled boot.

        Checked at application-factory time as well as here, because
        FLASK_DEBUG in the environment would otherwise switch on the
        interactive debugger without touching this class at all.
        """
        if _flag("FLASK_DEBUG") or _flag("DEBUG"):
            raise ConfigError(
                "FLASK_DEBUG/DEBUG is set. The Werkzeug debugger is a remote "
                "code execution console and must never run in a container "
                "that serves real traffic. Unset it and restart."
            )


class TestConfig(Config):
    """Used only by the pytest suite."""

    TESTING = True
    WTF_CSRF_ENABLED = False        # forms are exercised directly
    SESSION_COOKIE_SECURE = False   # the test client speaks plain HTTP
    TOTP_KEY = "a" * 64
    TOTP_KEY_PREVIOUS = None
    # A "__Host-" cookie is only valid alongside Secure, so the prefix comes off
    # with it rather than asserting a combination no browser would accept.
    SESSION_COOKIE_NAME = "doom_session"
    RATELIMIT_ENABLED = False
    PASSWORD_RESET_DELIVERY = None
    PASSWORD_RESET_OUTBOX_DIR = None
    PASSWORD_RESET_WEBHOOK_URL = None
    PASSWORD_RESET_WEBHOOK_TOKEN = None
