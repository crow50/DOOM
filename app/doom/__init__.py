"""Application factory."""

from __future__ import annotations

import logging

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from . import telemetry
from . import validation as v
from .build_info import build_info
from .config import Config, ConfigError
from .extensions import csrf, db, limiter, login_manager, migrate
from .localtime import current_zone_name, local_time
from .security import headers as security_headers
from .security import logging as structured_logging
from .security import sessions as secure_sessions
from .wrappers import DoomRequest

__version__ = "0.2.1"

logger = logging.getLogger(__name__)


def create_app(config_object: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)

    # Raises before a single request is served if the environment is unsafe.
    Config.verify_runtime()
    if app.config.get("DEBUG"):
        raise ConfigError("DEBUG must remain off; refusing to start.")

    _apply_proxy_fix(app)
    app.request_class = DoomRequest

    # Before the extensions: Flask-WTF reads the itsdangerous default when it
    # first builds a CSRF serializer, and the login manager reads the session
    # interface on the first request.
    secure_sessions.init_app(app)

    structured_logging.init_app(app)
    _init_extensions(app)
    security_headers.init_app(app)
    _register_blueprints(app)
    # Deny by default: no route runs unless the role table allows it (#67).
    from .security import roles
    app.before_request(roles.enforce_route_access)
    app.add_template_global(roles.can, "can")
    _register_template_globals(app)
    _register_cli(app)
    telemetry.init_app(app, version=__version__)

    build = build_info()
    logger.info(
        "doom_started",
        extra={"extra_fields": {
            "version": __version__,
            "build_commit": build["commit"],
            "build_date": build["date"],
            "public_base_url": app.config["PUBLIC_BASE_URL"],
        }},
    )
    return app


def _apply_proxy_fix(app: Flask) -> None:
    """Trust exactly one reverse-proxy hop.

    Without this, ``request.remote_addr`` is Caddy's container address for
    every request.  Every client would then share a single rate-limit bucket,
    and per-IP limiting would silently stop meaning anything - the failure is
    invisible, which is what makes it dangerous (T-07).

    The count matters as much as the flag.  ``x_for=1`` takes the *last* entry
    in X-Forwarded-For, which is the value Caddy itself wrote.  Trusting more
    hops than actually exist would let a client prepend a forged address and
    mint themselves a fresh bucket per request.  This pairs with the
    ``header_up X-Forwarded-For {remote_host}`` line in the Caddyfile, which
    overwrites rather than appends; both halves are required.
    """
    # Caddy supplies the port in X-Forwarded-Host. It does not replace an
    # inbound X-Forwarded-Port, so that separate field must never be trusted.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=0)


def _init_extensions(app: Flask) -> None:
    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)
    login_manager.init_app(app)
    limiter.init_app(app)


def _register_blueprints(app: Flask) -> None:
    from .blueprints import (
        account, auth, checkouts, errors, files, imports, items, labels, links, locations, main, nfc,
        search, share, workspaces,
    )

    errors.init_app(app)
    app.register_blueprint(main.bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(locations.bp)
    app.register_blueprint(items.bp)
    app.register_blueprint(checkouts.bp)
    app.register_blueprint(imports.bp)
    app.register_blueprint(labels.bp)
    app.register_blueprint(share.bp)
    app.register_blueprint(files.bp)
    app.register_blueprint(links.bp)
    app.register_blueprint(nfc.bp)
    app.register_blueprint(account.bp)
    app.register_blueprint(search.bp)
    app.register_blueprint(workspaces.bp)


def _register_template_globals(app: Flask) -> None:
    """Expose validation constants to templates.

    Templates render limits from the same module the validators use, so an
    HTML hint cannot drift out of step with the rule it is advertising.
    """

    # Timestamps are stored in UTC and shown in the user's own zone (#129).
    app.add_template_filter(local_time)

    # A macro imported with ``{% from ... import %}`` sees Jinja globals but not
    # the context processors below, so the upload limits it prints are globals
    # as well. Without this an imported macro renders them as empty (#47).
    app.jinja_env.globals.update(
        upload_max_mb=v.UPLOAD_MAX_BYTES // (1024 * 1024),
        upload_max_files=v.UPLOAD_REQUEST_MAX_FILES,
        upload_request_max_mb=v.UPLOAD_MAX_BYTES * v.UPLOAD_REQUEST_MAX_FILES // (1024 * 1024),
    )

    @app.context_processor
    def inject_limits() -> dict:
        return {
            "local_zone": current_zone_name,
            "password_min": v.PASSWORD_MIN,
            "username_min": v.USERNAME_MIN,
            "username_max": v.USERNAME_MAX,
            "upload_max_mb": v.UPLOAD_MAX_BYTES // (1024 * 1024),
            "upload_max_files": v.UPLOAD_REQUEST_MAX_FILES,
            "upload_request_max_mb": (
                v.UPLOAD_MAX_BYTES * v.UPLOAD_REQUEST_MAX_FILES // (1024 * 1024)
            ),
            "quantity_max": v.QUANTITY_MAX,
            "search_max": v.SEARCH_QUERY_MAX,
            "lookup_enabled": bool(app.config.get("BARCODE_LOOKUP_PROVIDER")),
        }


def _register_cli(app: Flask) -> None:
    from .cli import register_cli

    register_cli(app)
