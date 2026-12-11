from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass, field

from sluice.session.normalize import expand_text
from sluice.session.provenance import TaintMark, paths_for_value, value_hash


@dataclass
class TaintStore:
    min_length: int = 12
    max_marks: int = 4096
    min_chunk_length: int = 8
    partial_length: int = 8
    marks: OrderedDict[str, TaintMark | None] = field(default_factory=OrderedDict)
    hashes: dict[str, str] = field(default_factory=dict)


class SessionStore:
    def __init__(
        self,
        min_length: int = 12,
        scope: str = "session",
        provenance: bool = True,
        max_marks: int = 4096,
        min_chunk_length: int = 8,
        partial_length: int = 8,
        decode_depth: int = 2,
    ) -> None:
        self._min_length = min_length
        self._scope = scope
        self._provenance_enabled = provenance
        self._max_marks = max(1, max_marks)
        self._min_chunk_length = min_chunk_length
        self._partial_length = partial_length
        self._decode_depth = decode_depth
        self._sessions: dict[str, TaintStore] = {}
        self._process_store = TaintStore(
            min_length=min_length,
            max_marks=self._max_marks,
            min_chunk_length=min_chunk_length,
            partial_length=partial_length,
        )
        self._lock = threading.Lock()

    def _store_for(self, session_id: str) -> TaintStore:
        if self._scope == "process":
            return self._process_store
        with self._lock:
            if session_id not in self._sessions:
                self._sessions[session_id] = TaintStore(
                    min_length=self._min_length,
                    max_marks=self._max_marks,
                    min_chunk_length=self._min_chunk_length,
                    partial_length=self._partial_length,
                )
            return self._sessions[session_id]

    def _evict_if_needed(self, store: TaintStore) -> None:
        while len(store.marks) > self._max_marks:
            old, _mark = store.marks.popitem(last=False)
            digest = value_hash(old)
            store.hashes.pop(digest, None)

    def mark(
        self,
        session_id: str,
        value: str,
        *,
        json_paths: list[str] | None = None,
        source_tool: str | None = None,
        source_upstream: str | None = None,
        source_method: str | None = None,
    ) -> None:
        if len(value) < self._min_length:
            return
        store = self._store_for(session_id)
        digest = value_hash(value)
        existing = store.marks.get(value)
        paths = json_paths or []
        if existing is not None:
            merged_paths = sorted(set(existing.json_paths + paths))
            mark = TaintMark(
                value=value,
                value_hash=digest,
                json_paths=merged_paths,
                source_tool=existing.source_tool or source_tool,
                source_upstream=existing.source_upstream or source_upstream,
                source_method=existing.source_method or source_method,
            )
        elif self._provenance_enabled:
            mark = TaintMark(
                value=value,
                value_hash=digest,
                json_paths=paths,
                source_tool=source_tool,
                source_upstream=source_upstream,
                source_method=source_method,
            )
        else:
            mark = TaintMark(value=value, value_hash=digest, json_paths=paths)
        if value in store.marks:
            store.marks.move_to_end(value)
        store.marks[value] = mark
        store.hashes[digest] = value
        self._evict_if_needed(store)

    def mark_from_hits(
        self,
        session_id: str,
        values: list[str],
        *,
        raw_json: str | None = None,
        source_tool: str | None = None,
        source_upstream: str | None = None,
        source_method: str | None = None,
    ) -> None:
        parsed = None
        if raw_json and self._provenance_enabled:
            from sluice.session.provenance import parse_json_safe

            parsed = parse_json_safe(raw_json)

        for value in values:
            paths: list[str] = []
            if parsed is not None:
                paths = paths_for_value(parsed, value, self._min_length)
            self.mark(
                session_id,
                value,
                json_paths=paths,
                source_tool=source_tool,
                source_upstream=source_upstream,
                source_method=source_method,
            )

    def _touch(self, store: TaintStore, value: str) -> None:
        if value in store.marks:
            store.marks.move_to_end(value)

    # Below this many marks the naive loop is faster than building a 4-gram
    # index — the breakeven depends on haystack size but ~128 is a safe lower
    # bound for realistic message sizes.
    _NGRAM_FILTER_THRESHOLD = 128
    _NGRAM_SIZE = 4

    def _match_one(
        self,
        value: str,
        haystack: str,
        *,
        haystack_grams: frozenset[str] | None = None,
    ) -> bool:
        # Early rejection: a mark longer than the haystack cannot be a substring
        # and no suffix/prefix/chunk check will find it.
        if len(value) > len(haystack):
            return False

        # Early rejection via 4-gram index: when the index is built, a value
        # that shares no 4-gram with the haystack cannot substring-match. This
        # is the cheap O(len(value)) filter that lets us skip the expensive
        # substring + chunk work for values that have no chance.
        if haystack_grams is not None and len(value) >= self._NGRAM_SIZE:
            n = self._NGRAM_SIZE
            if not any(
                value[i : i + n] in haystack_grams
                for i in range(len(value) - n + 1)
            ):
                return False

        if value in haystack:
            return True
        n = self._partial_length
        if n > 0 and len(value) >= n:
            if value[:n] in haystack or value[-n:] in haystack:
                return True
        chunk = self._min_chunk_length
        if chunk > 0 and len(value) > chunk:
            for i in range(0, len(value) - chunk + 1):
                piece = value[i : i + chunk]
                if piece in haystack:
                    return True
        return False

    def _haystack_grams(self, haystack: str) -> frozenset[str] | None:
        """Build the 4-gram set used for early rejection.

        Returns None when the haystack is too short for the index to fire or
        when there is nothing to filter against.
        """
        n = self._NGRAM_SIZE
        if len(haystack) < n:
            return None
        return frozenset(
            haystack[i : i + n] for i in range(len(haystack) - n + 1)
        )

    def check(self, session_id: str, text: str) -> str | None:
        store = self._store_for(session_id)
        if not store.marks:
            return None
        haystack = expand_text(text, depth=self._decode_depth)
        # Build the 4-gram index once per check when marks are numerous enough
        # for the up-front O(len(haystack)) cost to pay back. Below the
        # threshold the naive loop is cheaper than the index-build.
        grams: frozenset[str] | None = None
        if len(store.marks) >= self._NGRAM_FILTER_THRESHOLD:
            grams = self._haystack_grams(haystack)
        for value in list(store.marks.keys()):
            if self._match_one(value, haystack, haystack_grams=grams):
                self._touch(store, value)
                return value
        return None

    def provenance_for_leak(self, session_id: str, leaked_value: str) -> TaintMark | None:
        store = self._store_for(session_id)
        mark = store.marks.get(leaked_value)
        if mark is not None:
            return mark
        digest = value_hash(leaked_value)
        mapped = store.hashes.get(digest)
        if mapped:
            return store.marks.get(mapped)
        return None

    def list_marks(self, session_id: str) -> list[TaintMark]:
        store = self._store_for(session_id)
        return [m for m in store.marks.values() if m is not None]

    def mark_count(self, session_id: str) -> int:
        store = self._store_for(session_id)
        return len(store.marks)

    def clear(self, session_id: str | None = None) -> None:
        with self._lock:
            if session_id is None:
                self._sessions.clear()
                self._process_store.marks.clear()
                self._process_store.hashes.clear()
            elif session_id in self._sessions:
                del self._sessions[session_id]

    def session_count(self) -> int:
        return len(self._sessions)
