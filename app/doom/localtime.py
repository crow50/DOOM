"""Showing timestamps in the signed-in user's own timezone (#129).

Everything is stored in UTC and stays there: the audit trail, the CSV export
and every column. This module only changes what a person *sees*, and how a
calendar date they typed is turned back into an instant.

A user with no timezone, a name this machine's tz database does not know, or
no signed-in user at all (an anonymous share page) gets UTC.
"""

from __future__ import annotations

from datetime import date, datetime, time, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask_login import current_user

UTC_NAME = "UTC"
DEFAULT_FORMAT = "%Y-%m-%d %H:%M"


def zone_name(name: str | None) -> str:
    """The zone that will actually be used for ``name``."""
    return resolve(name).key if name else UTC_NAME


def resolve(name: str | None) -> ZoneInfo:
    """``name`` as a zone, or UTC when it is blank or unknown.

    The profile form only offers names from the zone database, but a stored
    value can outlive the tzdata that knew it. Falling back keeps a stale
    preference from turning every page into an error.
    """
    if not name:
        return ZoneInfo(UTC_NAME)
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return ZoneInfo(UTC_NAME)


def to_local(moment: datetime, name: str | None) -> datetime:
    """``moment`` expressed in zone ``name``. Naive values are taken as UTC."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(resolve(name))


def end_of_local_day(day: date, name: str | None) -> datetime:
    """The last instant of ``day`` in zone ``name``, as a timezone-aware value.

    A due date means "by the end of that day where the borrower is", so it is
    not overdue until that day has ended locally rather than at 23:59 UTC,
    which is the evening before for anyone west of Greenwich.
    """
    return datetime.combine(day, time.max, tzinfo=resolve(name))


def local_time(moment: datetime | None, fmt: str = DEFAULT_FORMAT) -> str:
    """Jinja filter: format ``moment`` in the signed-in user's timezone."""
    if moment is None:
        return ""
    return to_local(moment, _current_zone_name()).strftime(fmt)


def current_zone_name() -> str:
    """The zone name pages should show next to a time, e.g. ``UTC``."""
    return zone_name(_current_zone_name())


def _current_zone_name() -> str | None:
    """The signed-in user's stored preference, unresolved; None if there is none."""
    if getattr(current_user, "is_authenticated", False):
        return current_user.timezone
    return None
