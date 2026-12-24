#!/bin/sh
# Populate the signature database before clamd starts - a fresh volume has
# none, and clamd refuses to start without one. `|| true`: some freshclam
# versions exit nonzero when the database is already current, and a
# transient network hiccup on restart should not stop clamd serving whatever
# the volume already has.
set -eu

freshclam --stdout || true

# Keeps the database current for the life of the container. Backgrounded so
# it runs alongside clamd rather than gating it - the scanner does not need
# today's signatures to start, only *a* database.
#
# --foreground: without it freshclam -d forks and the original process exits,
# and that exited child is then adopted by clamd (below), which never wait()s on
# it, so a defunct freshclam sat in the process list forever (#191). Staying in
# the foreground leaves no intermediate process; the compose service also runs
# an init (init: true) so anything that does get orphaned is reaped.
freshclam -d --foreground --stdout &

exec clamd --foreground=true
