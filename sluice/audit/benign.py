"""SHA-256 allowlist for high-entropy false positives. Never stores raw values."""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

from sluice.session.provenance import value_hash

_lock = threading.Lock()
_hashes: set[str] = set()
_path: Path | None = None


def configure(db_path: str | Path) -> None:
    global _path
    _path = Path(db_path).expanduser()
    _path.parent.mkdir(parents=True, exist_ok=True)
    _ensure_table()
    reload()


def _connect() -> sqlite3.Connection:
    if _path is None:
        raise RuntimeError("benign store is not configured")
    conn = sqlite3.connect(str(_path))
    return conn


def _ensure_table() -> None:
    if _path is None:
        return
    conn = _connect()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS benign (
                value_hash TEXT PRIMARY KEY,
                first_seen INTEGER NOT NULL,
                event_id INTEGER
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def reload() -> None:
    global _hashes
    if _path is None:
        _hashes = set()
        return
    conn = _connect()
    try:
        rows = conn.execute("SELECT value_hash FROM benign").fetchall()
        with _lock:
            _hashes = {row[0] for row in rows}
    finally:
        conn.close()


def contains_value(value: str) -> bool:
    return contains_hash(value_hash(value))


def contains_hash(digest: str) -> bool:
    with _lock:
        return digest in _hashes


def add_hashes(digests: list[str], event_id: int | None = None) -> int:
    if _path is None:
        raise RuntimeError("benign store is not configured")
    _ensure_table()
    now = int(time.time() * 1000)
    conn = _connect()
    added = 0
    try:
        for digest in digests:
            if not digest:
                continue
            conn.execute(
                "INSERT OR IGNORE INTO benign (value_hash, first_seen, event_id) VALUES (?, ?, ?)",
                (digest, now, event_id),
            )
            added += conn.execute("SELECT changes()").fetchone()[0]
        conn.commit()
    finally:
        conn.close()
    reload()
    return added


def unmark_prefix(prefix: str) -> int:
    if _path is None:
        raise RuntimeError("benign store is not configured")
    prefix = prefix.lower().rstrip("….")
    conn = _connect()
    try:
        rows = conn.execute("SELECT value_hash FROM benign").fetchall()
        victims = [h for (h,) in rows if h.lower().startswith(prefix)]
        for digest in victims:
            conn.execute("DELETE FROM benign WHERE value_hash = ?", (digest,))
        conn.commit()
    finally:
        conn.close()
    reload()
    return len(victims)


def list_entries() -> list[tuple[str, int]]:
    if _path is None:
        return []
    _ensure_table()
    conn = _connect()
    try:
        return list(conn.execute("SELECT value_hash, first_seen FROM benign ORDER BY first_seen"))
    finally:
        conn.close()
