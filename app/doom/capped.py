"""Lists and uploads that stop at a cap, and say what they left out."""

from __future__ import annotations

from sqlalchemy import func, select

from .extensions import db


def fetch_capped(query, cap: int) -> tuple[list, int]:
    """Up to ``cap`` rows of ``query``, and how many it matches in all."""
    rows = db.session.execute(query.limit(cap)).scalars().all()
    if len(rows) < cap:
        return rows, len(rows)
    total = db.session.scalar(
        select(func.count()).select_from(query.order_by(None).subquery())
    )
    return rows, total


def dropped_notice(offered: int, cap: int) -> str:
    """What to say about the files past ``cap`` in one upload; empty if none."""
    if offered <= cap:
        return ""
    return f"Dropped {offered - cap}: only the first {cap} files are taken at once."
