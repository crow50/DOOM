"""Second-factor helpers: recovery codes, and the rules around them.

TOTP arithmetic lives in :mod:`doom.security.totp`. This module is about the
part that decides whether a second factor is usable in practice rather than
merely present: what happens when the phone is gone.

Recovery codes are credentials and are treated as such - Argon2id hashed, one
row each, shown exactly once, single use. Two properties are worth stating
because both are easy to lose:

* a spent code is **marked**, not deleted, so "this account burned four
  recovery codes last night" survives as evidence. A stolen set looks like
  nothing at all if the rows disappear as they are used;
* verification walks every unspent row rather than stopping at the first
  mismatch, so the time a rejection takes does not depend on how far down the
  list a near-miss sat.
"""

from __future__ import annotations

import logging

from ..extensions import db
from ..models import RecoveryCode, new_code, utcnow
from .passwords import hash_secret, verify_secret

logger = logging.getLogger(__name__)

#: How many codes are issued at a time.
#:
#: Ten. Enough that losing a printout mid-set is not an emergency, few enough
#: that the whole set fits on one line of a wallet card and a user notices if
#: several are already gone.
CODE_COUNT = 10

#: Characters that survive being read off paper. No 0/O, no 1/I; 32 of them,
#: so each carries exactly 5 bits.
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

#: Characters per code, and how many sit in each dash-separated group.
#:
#: Twelve characters from a 32-character alphabet is 60 bits (12 x 5), not the
#: 64 bits an earlier comment here claimed: the code used to be cut from eight
#: random bytes but only ever read twelve base-32 digits out of them. These are
#: rate-limited, server-side, single-use secrets rather than offline-crackable
#: ones, and a code a person has to read off paper and type on a phone has a
#: usability ceiling that 60 bits sits comfortably under.
CODE_LENGTH = 12
_GROUP = 4


def _new_code() -> str:
    """A fresh code, grouped and unambiguous: XXXX-XXXX-XXXX."""
    body = new_code(_ALPHABET, CODE_LENGTH)
    return "-".join(body[i:i + _GROUP] for i in range(0, CODE_LENGTH, _GROUP))


def normalize(candidate: str) -> str:
    """What the user typed, reduced to what was issued.

    Dashes, spaces and case are all things a person adds or drops while copying
    twelve characters off paper, and none of them carries meaning.
    """
    return "".join(
        character for character in (candidate or "").upper()
        if character in _ALPHABET
    )


def issue(user) -> list[str]:
    """Replace this account's recovery codes, returning the new plaintext set.

    Replace, not append: a fresh set means the old ones stop working, which is
    the behaviour somebody regenerating them after a scare is asking for. The
    caller is responsible for showing the returned list once and never storing
    it - it is not recoverable from the database afterwards.
    """
    for existing in list(user.recovery_codes):
        db.session.delete(existing)

    plaintext = [_new_code() for _ in range(CODE_COUNT)]
    for code in plaintext:
        db.session.add(
            RecoveryCode(user_id=user.id, code_hash=hash_secret(normalize(code)))
        )

    logger.info(
        "recovery_codes_issued",
        extra={"extra_fields": {"user_id": str(user.id), "count": len(plaintext)}},
    )
    return plaintext


def remaining(user) -> int:
    """How many unspent codes this account still has."""
    return sum(1 for code in user.recovery_codes if not code.is_spent)


def consume(user, candidate: str) -> bool:
    """Spend one recovery code, or return False.

    Every unspent row is checked even after a match, so the work done does not
    reveal the matching row's position. That costs one Argon2id verification
    per unspent code - ten at most, and only on a path that is already rate
    limited - which is the right price for not leaking it.
    """
    cleaned = normalize(candidate)
    if not cleaned:
        return False

    matched = None
    for row in user.recovery_codes:
        if row.is_spent:
            continue
        # verify_secret tells a wrong guess (silent) from an unreadable stored
        # hash (logged) - the distinction this loop used to draw by hand.
        if verify_secret(row.code_hash, cleaned) and matched is None:
            matched = row

    if matched is None:
        return False

    matched.used_at = utcnow()
    logger.info(
        "recovery_code_consumed",
        extra={"extra_fields": {
            "user_id": str(user.id), "remaining": remaining(user) - 1,
        }},
    )
    return True
