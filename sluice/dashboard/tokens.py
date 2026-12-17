from __future__ import annotations

import hashlib
import secrets
import sqlite3
from dataclasses import dataclass

from sluice.dashboard import db

TOKEN_PREFIX = "slk_"
TOKEN_BODY_BYTES = 24  # ~32 base64 chars


@dataclass
class IssuedToken:
    raw: str       # shown to user once; never stored
    prefix: str    # first 10 chars, safe to display later
    label: str
    hash: str


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def mint(conn: sqlite3.Connection, owner_email: str, label: str) -> IssuedToken:
    label = (label or "unnamed").strip()[:80] or "unnamed"
    body = secrets.token_urlsafe(TOKEN_BODY_BYTES).rstrip("=")
    raw = f"{TOKEN_PREFIX}{body}"
    prefix = raw[:10]
    h = _hash(raw)
    db.insert_token(conn, h, prefix, label, owner_email.lower())
    return IssuedToken(raw=raw, prefix=prefix, label=label, hash=h)


def list_for(conn: sqlite3.Connection, owner_email: str) -> list[dict]:
    out = []
    for row in db.list_tokens(conn, owner_email.lower()):
        out.append(
            {
                "prefix": row["prefix"],
                "label": row["label"],
                "created_at": row["created_at"],
                "last_used_at": row["last_used_at"],
                "revoked_at": row["revoked_at"],
                "token_hash": row["token_hash"],
            }
        )
    return out


def verify_raw(conn: sqlite3.Connection, raw: str) -> dict | None:
    """Look up a live token by its raw form. Touches last_used_at."""
    if not raw or not raw.startswith(TOKEN_PREFIX):
        return None
    row = db.find_live_token(conn, _hash(raw))
    if row is None:
        return None
    db.mark_token_used(conn, row["token_hash"])
    return {
        "prefix": row["prefix"],
        "label": row["label"],
        "owner_email": row["owner_email"],
    }


def revoke(conn: sqlite3.Connection, token_hash: str, owner_email: str) -> bool:
    return db.revoke_token(conn, token_hash, owner_email.lower()) > 0


def any_live(conn: sqlite3.Connection) -> bool:
    return db.count_live_tokens(conn) > 0
