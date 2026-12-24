"""Input validation and password policy.

These pin the limits themselves. If someone later loosens a bound in
validation.py, a test fails rather than the change passing silently.
"""

from __future__ import annotations

import logging

import pytest

from doom import validation as v
from doom.security.passwords import (
    PasswordPolicyError,
    check_policy,
    hash_password,
    hash_secret,
    hash_share_pin,
    needs_rehash,
    verify_password,
    verify_secret,
    verify_share_pin,
)


class TestUsernameNormalisation:
    def test_case_is_folded(self):
        assert v.normalize_username("ALICE") == "alice"

    def test_unicode_lookalikes_collapse_to_ascii(self):
        # Fullwidth characters normalise under NFKC, so a visually identical
        # impostor account cannot be registered alongside the real one.
        assert v.normalize_username("ａdmin") == "admin"

    def test_whitespace_is_stripped(self):
        assert v.normalize_username("  bob  ") == "bob"

    @pytest.mark.parametrize("bad", ["ab", "a" * 33, "has space", "Bad!Chars", ""])
    def test_rejects_invalid(self, bad):
        assert not v.is_valid_username(bad)

    @pytest.mark.parametrize("good", ["alice", "a_b-c.d", "user123"])
    def test_accepts_valid(self, good):
        assert v.is_valid_username(good)


class TestPasswordPolicy:
    def test_minimum_length_enforced(self):
        with pytest.raises(PasswordPolicyError, match="at least"):
            check_policy("a" * (v.PASSWORD_MIN - 1))

    def test_maximum_length_enforced(self):
        # An upper bound is a control: every candidate is hashed at 64 MiB.
        with pytest.raises(PasswordPolicyError):
            check_policy("a" * (v.PASSWORD_MAX + 1))

    def test_breach_list_password_rejected(self):
        with pytest.raises(PasswordPolicyError, match="breach"):
            check_policy("administrator")

    def test_password_containing_username_rejected(self):
        with pytest.raises(PasswordPolicyError, match="username"):
            check_policy("warehouse-is-my-password", username="warehouse")

    def test_long_passphrase_accepted_without_symbols(self):
        # No composition rules, per NIST SP 800-63B.
        check_policy("correct horse battery staple")


class TestHashing:
    def test_uses_argon2id(self):
        assert hash_password("a-long-enough-passphrase").startswith("$argon2id$")

    def test_salted_hashes_differ_for_same_input(self):
        a = hash_password("a-long-enough-passphrase")
        b = hash_password("a-long-enough-passphrase")
        assert a != b

    def test_verify_round_trip(self):
        stored = hash_password("a-long-enough-passphrase")
        assert verify_password(stored, "a-long-enough-passphrase")
        assert not verify_password(stored, "wrong")

    def test_verify_against_missing_hash_returns_false(self):
        # The unknown-user path. Still runs a dummy verify internally so the
        # timing matches a real account (T-02).
        assert not verify_password(None, "anything")

    def test_current_parameters_do_not_need_rehash(self):
        assert not needs_rehash(hash_password("a-long-enough-passphrase"))


class _Captured(logging.Handler):
    """Records what ``doom.security.passwords`` logs, whatever the root logger is doing.

    caplog hangs off the root logger, and the suite builds several apps whose
    logging setup replaces the root handlers. Worse, test_migrations_match_models
    runs alembic's ``fileConfig``, whose default is to *disable* every logger that
    already exists, so from then on ``doom.security.passwords`` drops its records
    and a test that only passes when run alone looks like a failure in a full run.
    This puts a handler on the one logger and switches it back on for the block.
    """

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages: list[str] = []

    def emit(self, record):
        self.messages.append(record.getMessage())

    def __enter__(self):
        self.logger = logging.getLogger("doom.security.passwords")
        self._level, self._disabled = self.logger.level, self.logger.disabled
        self.logger.disabled = False
        self.logger.addHandler(self)
        self.logger.setLevel(logging.DEBUG)
        return self

    def __exit__(self, *exc):
        self.logger.removeHandler(self)
        self.logger.setLevel(self._level)
        self.logger.disabled = self._disabled


class TestOneSecretSeam:
    """Passwords, share PINs and recovery codes are hashed and checked in one place (#104)."""

    def test_the_three_callers_share_the_hash_format(self):
        for stored in (hash_secret("s"), hash_password("s"), hash_share_pin("s")):
            assert stored.startswith("$argon2id$")
            assert verify_secret(stored, "s")
            assert verify_password(stored, "s")
            assert verify_share_pin(stored, "s")

    def test_a_wrong_guess_is_false_and_not_logged(self):
        stored = hash_secret("right")
        with _Captured() as logged:
            assert not verify_secret(stored, "wrong")
        assert logged.messages == []

    @pytest.mark.parametrize("stored", [None, ""])
    def test_a_missing_hash_is_false(self, stored):
        assert not verify_secret(stored, "anything")
        assert not verify_share_pin(stored, "anything")

    @pytest.mark.parametrize("junk", ["not-a-hash", "$argon2id$garbage"])
    def test_an_unreadable_hash_is_false_and_logged_not_raised(self, junk):
        """Corruption is different from a wrong guess, and says so in the log."""
        with _Captured() as logged:
            assert not verify_secret(junk, "anything")
            assert not verify_share_pin(junk, "anything")
            assert not verify_password(junk, "anything")
        assert logged.messages == ["invalid_secret_hash_in_database"] * 3

    def test_only_passwords_module_holds_the_hasher_object(self):
        import pathlib
        import re

        import doom

        offenders = [
            path.name
            for path in pathlib.Path(doom.__file__).parent.rglob("*.py")
            if path.name != "passwords.py" and re.search(r"\b_hasher\b", path.read_text())
        ]
        assert offenders == []
