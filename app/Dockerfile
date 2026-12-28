# ---------------------------------------------------------------------------
# Build stage - compilers and headers live here and never reach the runtime
# image, so the shipped container has a much smaller attack surface.
# ---------------------------------------------------------------------------
FROM python:3.15.2-alpine3.23@sha256:32f06114a111c2467804d06194c5584f16804a78cfaf427fb1fcbb0b3391d0f1 AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]

# The exact revision is a Renovate-managed pin (renovate.json, custom manager
# for the repology datasource): Alpine's index keeps only the current revision of
# a package, so a stale pin stops resolving and the build fails. The alpine_3_23
# in depName is the Alpine release of the base image above; change it with it.
# renovate: datasource=repology depName=alpine_3_23/build-base versioning=loose
ARG BUILD_BASE_VERSION=0.5-r3
RUN apk add --no-cache build-base=${BUILD_BASE_VERSION}

# --require-hashes on both installs: a lockfile that ever lost its hashes fails
# the build instead of installing unchecked.
COPY requirements.txt requirements-dev.txt ./
RUN python -m venv --upgrade-deps /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r requirements.txt

# Pillow's ImageMath is never used here (uploads are opened, EXIF-transposed, re-encoded and
# thumbnailed), and GHSA-rr9w-vmjp-9cg9 is a crash in its integer divide and modulo with no
# fixed release yet (#291, D-75). So the module and its compiled extension are deleted rather
# than excepted alone: a later `import PIL.ImageMath` fails loudly, and the exception cannot
# quietly become reachable. This is the builder stage on purpose: /opt/venv-test below is
# copied from it, so the whole test suite runs against the same stripped Pillow the runtime
# image ships. Remove this step in the pull request that bumps Pillow to a fixed release.
RUN set -eux; \
    site="$(/opt/venv/bin/python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"; \
    rm -f "$site"/PIL/ImageMath.py "$site"/PIL/_imagingmath.* "$site"/PIL/__pycache__/ImageMath.*; \
    if /opt/venv/bin/python -c "import PIL.ImageMath" 2>/dev/null; then echo "ImageMath is still importable" >&2; exit 1; fi; \
    if ls "$site"/PIL/_imagingmath.* >/dev/null 2>&1; then echo "_imagingmath is still there" >&2; exit 1; fi; \
    /opt/venv/bin/python -c "import io; from PIL import Image, ImageOps; b = io.BytesIO(); Image.new('RGB', (8, 8)).save(b, 'JPEG'); Image.open(io.BytesIO(b.getvalue())).load()"

# A second venv for the `test` stage: the runtime venv plus pytest.  Built
# here, where pip and the compilers are, so the test stage below can copy it
# in without reinstating either.  Nothing from it reaches the runtime image.
#
# `python -m pip`, not `bin/pip`: the copied venv's console scripts still carry
# the ORIGINAL venv's interpreter in their shebang, so `venv-test/bin/pip`
# would install straight back into /opt/venv - which is exactly what happened
# the first time, and what the `! import pytest` check in the runtime stage
# exists to catch.  The interpreter resolves its prefix from its own location.
RUN cp -a /opt/venv /opt/venv-test \
 && /opt/venv-test/bin/python -m pip install --no-cache-dir --require-hashes -r requirements-dev.txt


# ---------------------------------------------------------------------------
# Runtime stage
# ---------------------------------------------------------------------------
FROM python:3.15.2-alpine3.23@sha256:32f06114a111c2467804d06194c5584f16804a78cfaf427fb1fcbb0b3391d0f1 AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:$PATH"

# The file package provides libmagic, which identifies uploads by their content
# rather than their filename (T-12).
# Upgrade the pinned Alpine branch before installing libmagic. Renovate keeps
# the language and distro tag current while the package manager takes security
# updates from that same stable branch. That includes zlib: Alpine's own
# package carries the CVE-2026-85091 fix, so no patched copy is built here.
#
# sqlite-libs is removed. The base image installs it only so the standard
# library's sqlite3 module can load; this application talks to PostgreSQL and
# imports sqlite3 nowhere (SQLAlchemy's sqlite dialect is never loaded), so
# the library is code that is shipped, scanned and patched for nothing
# (ASVS 14.2.2: unneeded features are removed).
#
# apk will not delete it directly: the base image's virtual package
# .python-rundeps depends on it ("not removed due to: .python-rundeps"). So
# every other installed package is first made an explicit entry in apk's
# world, and only then are .python-rundeps and sqlite-libs deleted; with
# nothing left depending on the virtual package, the delete cannot cascade into
# libraries Python needs. The checks that follow fail the build if sqlite-libs
# is still installed, if sqlite3 still imports, or if anything Python needs is
# missing.
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
# Renovate-managed exact pin; see the note on BUILD_BASE_VERSION above.
# renovate: datasource=repology depName=alpine_3_23/file versioning=loose
ARG FILE_VERSION=5.46-r2
RUN apk upgrade --no-cache \
 && apk add --no-cache file=${FILE_VERSION} \
 && apk info | grep -v -x -e sqlite-libs -e '\.python-rundeps' | xargs apk add --no-cache \
 && apk del --no-cache .python-rundeps sqlite-libs \
 && ! apk info -e sqlite-libs \
 && ! python -c "import sqlite3" 2>/dev/null \
 && python -c "import ssl, ctypes, zlib, bz2, lzma, pyexpat" \
 && addgroup -S -g 10001 doom \
 && adduser -S -u 10001 -G doom -H -D -s /sbin/nologin doom

COPY --from=builder /opt/venv /opt/venv

# pip is a build-time tool; nothing in the runtime image ever installs anything.
# Removing it removes its *vendored* dependency tree with it, which is where every
# Python CVE reported against this image has come from - pip vendors setuptools
# and msgpack (see pip/_vendor/vendor.txt), neither of which this application
# imports and neither of which appears in requirements.txt.  Stripping them
# deletes the vulnerable code rather than filing an exception for it (ASVS
# 14.2.2: unneeded features are removed).
#
# pip is present twice: once from the base image's --with-ensurepip, and once in
# /opt/venv from `python -m venv --upgrade-deps` above.
#
# The import check on the last line is the point of doing this in one layer: if
# stripping setuptools breaks anything still reaching for pkg_resources, the
# build fails here rather than the container failing at boot.
RUN set -eux; \
    for site in /usr/local/lib/python3.*/site-packages \
                /opt/venv/lib/python3.*/site-packages; do \
      rm -rf "$site"/pip          "$site"/pip-*.dist-info \
             "$site"/setuptools   "$site"/setuptools-*.dist-info \
             "$site"/pkg_resources \
             "$site"/wheel        "$site"/wheel-*.dist-info; \
    done; \
    rm -rf /usr/local/lib/python3.*/ensurepip; \
    rm -f /opt/venv/bin/pip /opt/venv/bin/pip3 /opt/venv/bin/pip3.*; \
    python -c "import flask, sqlalchemy, gunicorn, PIL, magic, argon2, redis, qrcode"; \
    ! python -c "import pytest" 2>/dev/null

WORKDIR /srv/doom
# An explicit allowlist, not `COPY .`: the shipped image holds the package,
# the WSGI entry and the migrations, and nothing else from this directory -
# not the tests, not pytest.ini, not the lockfiles, not this file.  A glob
# with a .dockerignore beside it can regress silently (the ignore file was in
# the wrong directory for a while and excluded nothing); three named paths
# cannot.  ASVS 14.2.2.
COPY --chown=root:root doom       /srv/doom/doom
COPY --chown=root:root egress     /srv/doom/egress
COPY --chown=root:root migrations /srv/doom/migrations
COPY --chown=root:root wsgi.py    /srv/doom/wsgi.py

# The upload directory is the one writable path in an otherwise read-only
# filesystem, and it must be owned by the unprivileged runtime user or the
# first write fails at boot.  Application code stays root-owned and
# non-writable so a compromised process cannot rewrite its own source.
RUN mkdir -p /var/lib/doom/uploads \
 && chown -R 10001:10001 /var/lib/doom

# Which build this is, shown on the account page (app/doom/build_info.py).
# CI passes both; an image built by hand without them says "unknown". Declared
# this late on purpose: a build argument that changes on every commit
# invalidates every layer after it, so it sits after the slow ones.
ARG BUILD_COMMIT=unknown
ARG BUILD_DATE=unknown
ENV DOOM_BUILD_COMMIT=${BUILD_COMMIT} \
    DOOM_BUILD_DATE=${BUILD_DATE}

USER 10001:10001

EXPOSE 8000

# No ENTRYPOINT.  There used to be a shell script here that read the secret
# files and exported DATABASE_URL and REDIS_URL before exec'ing gunicorn - which
# put both passwords into PID 1's environment and every worker's, the exact
# thing the file-based secrets exist to prevent.  config.py now assembles the
# DSNs in-process (ASVS 6.4.1); `make verify-secrets` proves nothing leaks.

# PYTHONDONTWRITEBYTECODE matters here: with read_only:true set in compose,
# any attempt to write .pyc files next to the source would fail.
#
# --no-control-socket: gunicorn 25.1+ opens a management socket under the
# user's home by default, for `gunicornc`.  Nothing here uses it, the user has
# no home and the filesystem is read-only, so every boot logged
# "[ERROR] Control server error: Read-only file system: '/home/doom'" - an
# unneeded interface being attempted rather than removed (ASVS 14.2.2).
#
# --certfile/--keyfile: gunicorn terminates TLS itself rather than accepting
# plaintext and trusting the network boundary (ASVS 5.0.0-12.3.1, 12.3.3).
# Unlike db, gunicorn's TLS stack does not check who owns the key file, only
# that it can read it - the same host-owned, world-readable secret mount
# every other file here uses works without db/entrypoint.sh's extra step.
CMD ["sh", "-c", "exec gunicorn \
      --bind 0.0.0.0:8000 \
      --certfile /run/secrets/doom_web_tls_cert \
      --keyfile /run/secrets/doom_web_tls_key \
      --workers ${GUNICORN_WORKERS:-2} \
      --threads ${GUNICORN_THREADS:-4} \
      --worker-tmp-dir /tmp \
      --access-logfile - \
      --error-logfile - \
      --logger-class doom.security.gunicorn_logging.JsonAccessLogger \
      --forwarded-allow-ips '*' \
      --no-control-socket \
      wsgi:app"]


# ---------------------------------------------------------------------------
# Test stage - the runtime image plus the suite and a runner.  Never shipped.
#
# This is the LAST stage on purpose only in the sense that it has to come
# after `runtime`; it is NOT the default.  A plain `docker build` picks the
# final stage, so every consumer names its target: compose builds `web` with
# `target: runtime`, the Trivy and publish workflows pass `--target runtime`,
# and `make test` is the only thing that asks for this one.
# ---------------------------------------------------------------------------
FROM runtime AS test

USER 0:0
COPY --from=builder /opt/venv-test /opt/venv
COPY --chown=root:root tests      /srv/doom/tests
COPY --chown=root:root pytest.ini /srv/doom/pytest.ini
USER 10001:10001
