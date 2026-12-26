# ---------------------------------------------------------------------------
# postgres, plus the one entrypoint change TLS needs: see entrypoint.sh for
# why the private key cannot be handled as a plain bind-mounted secret the
# way every other credential in this stack is.
# ---------------------------------------------------------------------------
FROM postgres:19.0-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8

# db/init/*.sh (including 00-hba.sh) arrives via docker-compose.yml's own
# bind mount at /docker-entrypoint-initdb.d, not a COPY here - a build-time
# copy at that exact path would just be shadowed by the mount anyway.

# The upstream image's OS packages are older than what Alpine ships, and the
# gosu it bundles is a Go binary carrying the Go standard library it was built
# with, which the scans (D-64) report as dozens of HIGH+ findings; the newest
# Alpine gosu is still built with a Go that has fixes pending. `apk upgrade`
# brings the OS packages current, as the app image does (D-39). su-exec is the
# same job in C (drop to a user, then exec the command) and takes the same
# arguments, so it stands in under the name the official entrypoint calls. The
# bundled binary is deleted, not overwritten, so no scanner finds it in a lower layer.
# renovate: datasource=repology depName=alpine_3_25/su-exec versioning=loose
ARG SU_EXEC_VERSION=0.3-r0
RUN apk upgrade --no-cache \
 && apk add --no-cache "su-exec=${SU_EXEC_VERSION}" \
 && rm -f /usr/local/bin/gosu \
 && ln -s /sbin/su-exec /usr/bin/gosu \
 && gosu postgres true \
 && gosu postgres id -un

COPY entrypoint.sh /usr/local/bin/doom-entrypoint.sh
RUN chmod +x /usr/local/bin/doom-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/doom-entrypoint.sh"]
CMD ["postgres"]
