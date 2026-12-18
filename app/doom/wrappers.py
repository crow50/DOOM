"""The application's request class."""

from __future__ import annotations

from flask import Request

from . import validation as v


class DoomRequest(Request):
    """Gives the multi-file upload routes a larger body limit than the rest.

    Flask reads one MAX_CONTENT_LENGTH for every request.  The upload routes
    take up to UPLOAD_REQUEST_MAX_FILES files of UPLOAD_MAX_BYTES each, so they
    need more; everything else keeps the one-file limit (T-28, #209).

    This is a request class rather than a line in the view because the CSRF
    check reads the form in a before_request hook, before any view code runs,
    and would raise the 413 first.  ``endpoint`` is known by then: the URL is
    matched when the request context is pushed.
    """

    @property
    def max_content_length(self) -> int | None:
        if self._max_content_length is None and self.endpoint in v.UPLOAD_ENDPOINTS:
            return v.UPLOAD_REQUEST_MAX_BYTES
        return super().max_content_length

    @max_content_length.setter
    def max_content_length(self, value: int | None) -> None:
        self._max_content_length = value
