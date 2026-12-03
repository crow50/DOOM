# ---------------------------------------------------------------------------
# clamd - antivirus scanning of uploads (ASVS 5.0.0-5.4.3).
#
# Not the official clamav/clamav image: that image publishes no linux/arm64
# manifest for its current tags, and part of this fleet is Raspberry Pi
# hardware. Alpine's own clamav-daemon package is multi-arch, current, and
# keeps this container on the same distro branch as db, cache and caddy.
# ---------------------------------------------------------------------------
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# Take security updates from the pinned Alpine branch before installing
# clamav, the same way app/Dockerfile's runtime stage does, so fixed musl and
# zlib builds reach this image without waiting for a new base digest.
#
# The exact revision is a Renovate-managed pin (renovate.json, custom manager for
# the repology datasource): Alpine's index keeps only the current revision of a
# package, so a stale pin stops resolving and the build fails. alpine_3_24 is
# the Alpine release of the base image above; change it with it. clamav and
# clamav-daemon are released together and share one version.
# renovate: datasource=repology depName=alpine_3_24/clamav versioning=loose
ARG CLAMAV_VERSION=1.4.7-r0
RUN apk upgrade --no-cache \
 && apk add --no-cache clamav=${CLAMAV_VERSION} clamav-daemon=${CLAMAV_VERSION} \
 && mkdir -p /run/clamav \
 && chown clamav:clamav /run/clamav /var/lib/clamav

COPY clamd.conf /etc/clamav/clamd.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# /var/lib/clamav is a named volume at runtime (docker-compose.yml); the
# chown above is what makes the volume come up clamav-owned on first mount,
# the same trick app/Dockerfile uses for the uploads volume.

EXPOSE 3310

ENTRYPOINT ["/entrypoint.sh"]
