from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
from dataclasses import dataclass

from sluice.dashboard import db

SESSION_COOKIE = "sluice_session"
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

OTP_MIN_WINDOW_SECONDS = 60
OTP_MAX_PER_HOUR = 6


@dataclass
class AuthSettings:
    allowed_emails: tuple[str, ...] = ()
    session_lifetime_days: int = 30
    otp_lifetime_minutes: int = 10
    cookie_secure: bool = False


def normalize_email(raw: str) -> str:
    return raw.strip().lower()


def is_valid_email(email: str) -> bool:
    return bool(EMAIL_RE.match(email)) and len(email) <= 254


def is_allowed(email: str, settings: AuthSettings) -> bool:
    if not settings.allowed_emails:
        return True
    needle = normalize_email(email)
    return needle in {normalize_email(e) for e in settings.allowed_emails}


def generate_code() -> str:
    """6-digit numeric OTP. secrets.randbelow is unbiased."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_code(email: str, code: str) -> str:
    """sha256 over email + code. Email binding prevents cross-email replay."""
    h = hashlib.sha256()
    h.update(normalize_email(email).encode("utf-8"))
    h.update(b":")
    h.update(code.encode("utf-8"))
    return h.hexdigest()


def generate_session_token() -> str:
    return secrets.token_urlsafe(48)


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)


class OTPError(Exception):
    pass


class RateLimited(OTPError):
    pass


class InvalidCode(OTPError):
    pass


def issue_code(
    conn: sqlite3.Connection,
    email: str,
    settings: AuthSettings,
) -> str:
    recent = db.recent_otp_count(conn, email, OTP_MIN_WINDOW_SECONDS)
    if recent > 0:
        raise RateLimited("A code was already sent in the last minute.")
    hourly = db.recent_otp_count(conn, email, 3600)
    if hourly >= OTP_MAX_PER_HOUR:
        raise RateLimited("Too many codes requested for this address. Try later.")
    db.upsert_user(conn, email)
    code = generate_code()
    db.insert_otp(conn, email, hash_code(email, code), settings.otp_lifetime_minutes)
    return code


def verify_code(
    conn: sqlite3.Connection,
    email: str,
    code: str,
) -> bool:
    h = hash_code(email, code)
    row = db.find_live_otp(conn, email, h)
    if row is None:
        db.bump_attempts(conn, email)
        raise InvalidCode("That code is wrong or has expired.")
    if int(row["attempts"]) >= 5:
        raise InvalidCode("Too many attempts on this code. Request a new one.")
    db.consume_otp(conn, email, h)
    db.mark_signin(conn, email)
    return True


def open_session(
    conn: sqlite3.Connection,
    email: str,
    settings: AuthSettings,
    user_agent: str = "",
) -> str:
    token = generate_session_token()
    db.create_session(
        conn,
        hash_session_token(token),
        email,
        settings.session_lifetime_days,
        user_agent=user_agent,
    )
    return token


def resolve_session(conn: sqlite3.Connection, token: str | None) -> str | None:
    if not token:
        return None
    row = db.find_session(conn, hash_session_token(token))
    if row is None:
        return None
    db.touch_session(conn, row["token_hash"])
    return str(row["email"])


def close_session(conn: sqlite3.Connection, token: str | None) -> None:
    if not token:
        return
    db.delete_session(conn, hash_session_token(token))
