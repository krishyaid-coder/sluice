from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  email TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  last_signin_at INTEGER
);

CREATE TABLE IF NOT EXISTS otp_codes (
  email TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (email, code_hash)
);
CREATE INDEX IF NOT EXISTS idx_otp_email ON otp_codes(email, expires_at);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen_at INTEGER,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_email ON sessions(email);

CREATE TABLE IF NOT EXISTS api_tokens (
  token_hash TEXT PRIMARY KEY,
  prefix TEXT NOT NULL,
  label TEXT NOT NULL,
  owner_email TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tokens_owner ON api_tokens(owner_email);
"""


def now_ms() -> int:
    return int(time.time() * 1000)


def connect(path: str | Path) -> sqlite3.Connection:
    p = Path(path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p), isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(_SCHEMA)
    return conn


def upsert_user(conn: sqlite3.Connection, email: str) -> None:
    conn.execute(
        "INSERT INTO users(email, created_at) VALUES (?, ?) "
        "ON CONFLICT(email) DO NOTHING",
        (email, now_ms()),
    )


def mark_signin(conn: sqlite3.Connection, email: str) -> None:
    conn.execute("UPDATE users SET last_signin_at=? WHERE email=?", (now_ms(), email))


def insert_otp(
    conn: sqlite3.Connection, email: str, code_hash: str, ttl_minutes: int
) -> None:
    ts = now_ms()
    conn.execute(
        "INSERT INTO otp_codes(email, code_hash, created_at, expires_at) "
        "VALUES (?, ?, ?, ?)",
        (email, code_hash, ts, ts + ttl_minutes * 60_000),
    )


def find_live_otp(conn: sqlite3.Connection, email: str, code_hash: str) -> sqlite3.Row | None:
    row = conn.execute(
        "SELECT * FROM otp_codes WHERE email=? AND code_hash=? "
        "AND consumed_at IS NULL AND expires_at > ?",
        (email, code_hash, now_ms()),
    ).fetchone()
    return row


def consume_otp(conn: sqlite3.Connection, email: str, code_hash: str) -> None:
    conn.execute(
        "UPDATE otp_codes SET consumed_at=? WHERE email=? AND code_hash=?",
        (now_ms(), email, code_hash),
    )


def bump_attempts(conn: sqlite3.Connection, email: str) -> None:
    conn.execute(
        "UPDATE otp_codes SET attempts=attempts+1 "
        "WHERE email=? AND consumed_at IS NULL AND expires_at > ?",
        (email, now_ms()),
    )


def recent_otp_count(conn: sqlite3.Connection, email: str, window_seconds: int) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM otp_codes WHERE email=? AND created_at > ?",
        (email, now_ms() - window_seconds * 1000),
    ).fetchone()
    return int(row["n"] if row else 0)


def create_session(
    conn: sqlite3.Connection,
    token_hash: str,
    email: str,
    lifetime_days: int,
    user_agent: str = "",
) -> None:
    ts = now_ms()
    conn.execute(
        "INSERT INTO sessions(token_hash, email, created_at, expires_at, "
        "last_seen_at, user_agent) VALUES (?, ?, ?, ?, ?, ?)",
        (token_hash, email, ts, ts + lifetime_days * 86_400_000, ts, user_agent),
    )


def find_session(conn: sqlite3.Connection, token_hash: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM sessions WHERE token_hash=? AND expires_at > ?",
        (token_hash, now_ms()),
    ).fetchone()


def touch_session(conn: sqlite3.Connection, token_hash: str) -> None:
    conn.execute(
        "UPDATE sessions SET last_seen_at=? WHERE token_hash=?",
        (now_ms(), token_hash),
    )


def delete_session(conn: sqlite3.Connection, token_hash: str) -> None:
    conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))


def insert_token(
    conn: sqlite3.Connection,
    token_hash: str,
    prefix: str,
    label: str,
    owner_email: str,
) -> None:
    conn.execute(
        "INSERT INTO api_tokens(token_hash, prefix, label, owner_email, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (token_hash, prefix, label, owner_email, now_ms()),
    )


def list_tokens(conn: sqlite3.Connection, owner_email: str) -> Iterator[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM api_tokens WHERE owner_email=? ORDER BY created_at DESC",
        (owner_email,),
    )


def find_live_token(conn: sqlite3.Connection, token_hash: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM api_tokens WHERE token_hash=? AND revoked_at IS NULL",
        (token_hash,),
    ).fetchone()


def mark_token_used(conn: sqlite3.Connection, token_hash: str) -> None:
    conn.execute(
        "UPDATE api_tokens SET last_used_at=? WHERE token_hash=?",
        (now_ms(), token_hash),
    )


def revoke_token(conn: sqlite3.Connection, token_hash: str, owner_email: str) -> int:
    cur = conn.execute(
        "UPDATE api_tokens SET revoked_at=? WHERE token_hash=? AND owner_email=? "
        "AND revoked_at IS NULL",
        (now_ms(), token_hash, owner_email),
    )
    return cur.rowcount


def count_live_tokens(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM api_tokens WHERE revoked_at IS NULL"
    ).fetchone()
    return int(row["n"] if row else 0)
