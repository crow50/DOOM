"""Which build is running: the commit and date the image was built from.

Both values arrive as environment variables baked into the image at build time
(``BUILD_COMMIT`` and ``BUILD_DATE`` build arguments in ``app/Dockerfile``).
CI supplies them; nobody types them. An image built without them reports
"unknown" rather than a guess, which is the honest answer for a hand-built one.

They are read here and validated rather than rendered raw, so a value that is
not a commit hash or a date cannot reach a page, a log line or a template as
markup.
"""

from __future__ import annotations

import os
import re
from typing import Mapping

_COMMIT = re.compile(r"[0-9a-f]{7,40}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")

SHORT_COMMIT_LENGTH = 7


def build_info(environ: Mapping[str, str] | None = None) -> dict[str, str | None]:
    """The running version, short commit and build date.

    ``commit`` and ``date`` are ``None`` when the image was not built with
    them or the value is malformed.
    """
    # Imported here: the package defines __version__ and imports this module's
    # callers, so a top-level import would be a cycle.
    from . import __version__

    env = os.environ if environ is None else environ
    commit = (env.get("DOOM_BUILD_COMMIT") or "").strip().lower()
    date = (env.get("DOOM_BUILD_DATE") or "").strip()
    return {
        "version": __version__,
        "commit": commit[:SHORT_COMMIT_LENGTH] if _COMMIT.fullmatch(commit) else None,
        "date": date if _DATE.fullmatch(date) else None,
    }
