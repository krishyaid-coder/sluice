"""Unit tests for the dashboard sign-in and token modules.

These tests go through the real SQLite schema in a tmp file so the production
code path is exercised. No external services. No real SMTP.
"""
from __future__ import annotations

import sqlite3

import pytest

from sluice.dashboard import auth, db, tokens


@pytest.fixture
def conn(tmp_path) -> sqlite3.Connection:
    return db.connect(tmp_path / "dashboard.db")


@pytest.fixture
def settings() -> auth.AuthSettings:
    return auth.AuthSettings(
        allowed_emails=(),
        session_lifetime_days=7,
        otp_lifetime_minutes=10,
    )


# ────────── email validation ──────────


@pytest.mark.parametrize(
    "email, ok",
    [
        ("alice@example.com", True),
        ("A.Lice+label@sub.example.co.uk", True),
        ("no-at-sign", False),
        ("spaces in@middle.com", False),
        ("missing-tld@example", False),
        ("", False),
    ],
)
def test_is_valid_email(email: str, ok: bool) -> None:
    assert auth.is_valid_email(auth.normalize_email(email)) is ok


def test_allowlist_empty_is_open() -> None:
    assert auth.is_allowed("anyone@anywhere.com", auth.AuthSettings(allowed_emails=()))


def test_allowlist_matches_case_insensitive() -> None:
    s = auth.AuthSettings(allowed_emails=("Alice@Example.com",))
    assert auth.is_allowed("ALICE@example.COM", s)
    assert not auth.is_allowed("bob@example.com", s)


# ────────── OTP flow ──────────


def test_otp_happy_path(conn, settings) -> None:
    email = "alice@example.com"
    code = auth.issue_code(conn, email, settings)
    assert code.isdigit() and len(code) == 6
    assert auth.verify_code(conn, email, code) is True


def test_otp_cannot_be_used_twice(conn, settings) -> None:
    email = "alice@example.com"
    code = auth.issue_code(conn, email, settings)
    auth.verify_code(conn, email, code)
    with pytest.raises(auth.InvalidCode):
        auth.verify_code(conn, email, code)


def test_otp_rate_limit_per_minute(conn, settings) -> None:
    email = "alice@example.com"
    auth.issue_code(conn, email, settings)
    with pytest.raises(auth.RateLimited):
        auth.issue_code(conn, email, settings)


def test_wrong_code_fails(conn, settings) -> None:
    email = "alice@example.com"
    auth.issue_code(conn, email, settings)
    with pytest.raises(auth.InvalidCode):
        auth.verify_code(conn, email, "000000")


def test_code_for_other_email_fails(conn, settings) -> None:
    code = auth.issue_code(conn, "alice@example.com", settings)
    with pytest.raises(auth.InvalidCode):
        auth.verify_code(conn, "mallory@example.com", code)


def test_hash_code_binds_email_and_code() -> None:
    a = auth.hash_code("alice@example.com", "123456")
    b = auth.hash_code("mallory@example.com", "123456")
    c = auth.hash_code("alice@example.com", "654321")
    assert a != b
    assert a != c
    assert a == auth.hash_code("Alice@Example.com", "123456")  # normalized


# ────────── session cookies ──────────


def test_session_round_trip(conn, settings) -> None:
    token = auth.open_session(conn, "alice@example.com", settings, user_agent="pytest")
    assert auth.resolve_session(conn, token) == "alice@example.com"


def test_signout_invalidates_session(conn, settings) -> None:
    token = auth.open_session(conn, "alice@example.com", settings)
    auth.close_session(conn, token)
    assert auth.resolve_session(conn, token) is None


def test_bad_session_token_returns_none(conn) -> None:
    assert auth.resolve_session(conn, "not-a-real-token") is None
    assert auth.resolve_session(conn, None) is None


# ────────── API tokens ──────────


def test_mint_token_returns_raw_once(conn) -> None:
    issued = tokens.mint(conn, "alice@example.com", "claude-desktop")
    assert issued.raw.startswith(tokens.TOKEN_PREFIX)
    assert len(issued.prefix) == 10
    live = tokens.list_for(conn, "alice@example.com")
    assert len(live) == 1
    # The raw value is NEVER stored. list_for gives prefix + hash, not raw.
    assert "raw" not in live[0]


def test_verify_raw_hits_by_hash(conn) -> None:
    issued = tokens.mint(conn, "alice@example.com", "t")
    found = tokens.verify_raw(conn, issued.raw)
    assert found is not None
    assert found["owner_email"] == "alice@example.com"


def test_verify_raw_rejects_unknown(conn) -> None:
    assert tokens.verify_raw(conn, "slk_nope") is None
    assert tokens.verify_raw(conn, "") is None
    assert tokens.verify_raw(conn, "xyz_notprefix") is None


def test_revoked_token_no_longer_verifies(conn) -> None:
    issued = tokens.mint(conn, "alice@example.com", "t")
    live = tokens.list_for(conn, "alice@example.com")
    tokens.revoke(conn, live[0]["token_hash"], "alice@example.com")
    assert tokens.verify_raw(conn, issued.raw) is None


def test_revoke_only_by_owner(conn) -> None:
    issued = tokens.mint(conn, "alice@example.com", "t")
    th = tokens.list_for(conn, "alice@example.com")[0]["token_hash"]
    ok = tokens.revoke(conn, th, "mallory@example.com")
    assert ok is False
    assert tokens.verify_raw(conn, issued.raw) is not None  # still live


def test_any_live_reflects_state(conn) -> None:
    assert tokens.any_live(conn) is False
    tokens.mint(conn, "alice@example.com", "t")
    assert tokens.any_live(conn) is True
    th = tokens.list_for(conn, "alice@example.com")[0]["token_hash"]
    tokens.revoke(conn, th, "alice@example.com")
    assert tokens.any_live(conn) is False
