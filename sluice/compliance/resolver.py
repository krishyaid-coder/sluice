from __future__ import annotations

import asyncio
import os
from collections import OrderedDict
from dataclasses import dataclass
from datetime import date
from typing import Literal
from urllib.parse import quote

import httpx
import structlog

log = structlog.get_logger()

UnresolvedReason = Literal[
    "timeout",
    "not_found",
    "unauthorized",
    "missing_token",
    "rate_limited",
    "disabled",
    "error",
]

_CACHE_MAX = 512
_RETRY_CAP_SECONDS = 5.0


@dataclass(frozen=True)
class ResolvedClause:
    key: str
    text: str
    version_label: str | None
    effective_date: str | None


@dataclass(frozen=True)
class Unresolved:
    key: str
    reason: UnresolvedReason


def token_from_env(name: str) -> str | None:
    value = os.environ.get(name, "").strip()
    return value or None


class ClauseResolver:
    """Fetch clause text from DPOLens. One instance lives for one report run."""

    def __init__(
        self,
        url: str,
        token: str | None,
        timeout: float = 3.0,
        workers: int = 8,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._url = url.rstrip("/")
        self._token = token.strip() if token and token.strip() else None
        self._timeout = timeout
        self._workers = workers
        self._transport = transport
        self._cache: OrderedDict[tuple[str, date], ResolvedClause | Unresolved] = OrderedDict()
        self.auth_failed = False

    async def resolve(self, key: str, as_of: date) -> ResolvedClause | Unresolved:
        found = await self.resolve_all([(key, as_of)])
        return found[0]

    async def resolve_all(
        self, pairs: list[tuple[str, date]]
    ) -> list[ResolvedClause | Unresolved]:
        if not self._token:
            return [Unresolved(key, "missing_token") for key, _as_of in pairs]

        missing: list[tuple[str, date]] = []
        seen: set[tuple[str, date]] = set()
        for pair in pairs:
            if pair in self._cache:
                self._cache.move_to_end(pair)
                continue
            if pair not in seen:
                seen.add(pair)
                missing.append(pair)

        if missing:
            async with httpx.AsyncClient(
                timeout=self._timeout, transport=self._transport
            ) as client:
                semaphore = asyncio.Semaphore(self._workers)

                async def fetch(pair: tuple[str, date]) -> None:
                    async with semaphore:
                        self._store(pair, await self._fetch(client, pair[0], pair[1]))

                await asyncio.gather(*(fetch(pair) for pair in missing))

        return [self._cache[pair] for pair in pairs]

    def _store(self, pair: tuple[str, date], value: ResolvedClause | Unresolved) -> None:
        self._cache[pair] = value
        self._cache.move_to_end(pair)
        while len(self._cache) > _CACHE_MAX:
            self._cache.popitem(last=False)

    async def _fetch(self, client: httpx.AsyncClient, key: str, as_of: date) -> ResolvedClause | Unresolved:
        url = f"{self._url}/v1/clauses/{quote(key, safe='')}"
        headers = {"Authorization": f"Bearer {self._token}"}
        params = {"as_of": as_of.isoformat()}
        try:
            response = await client.get(url, params=params, headers=headers)
        except httpx.TransportError as exc:
            log.warning("dpolens_clause_unreachable", key=key, as_of=as_of.isoformat(), error=str(exc))
            return Unresolved(key, "timeout")
        except httpx.HTTPError as exc:
            log.warning("dpolens_clause_error", key=key, as_of=as_of.isoformat(), error=str(exc))
            return Unresolved(key, "error")

        if response.status_code == 429:
            await asyncio.sleep(_retry_after(response))
            try:
                response = await client.get(url, params=params, headers=headers)
            except httpx.TransportError:
                return Unresolved(key, "timeout")
            except httpx.HTTPError:
                return Unresolved(key, "error")
            if response.status_code == 429:
                return Unresolved(key, "rate_limited")

        return self._read(key, as_of, response)

    def _read(self, key: str, as_of: date, response: httpx.Response) -> ResolvedClause | Unresolved:
        if response.status_code == 404:
            log.warning("dpolens_clause_not_found", key=key, as_of=as_of.isoformat())
            return Unresolved(key, "not_found")
        if response.status_code in (401, 403):
            self.auth_failed = True
            log.warning("dpolens_clause_unauthorized", key=key, status=response.status_code)
            return Unresolved(key, "unauthorized")
        if response.status_code != 200:
            log.warning("dpolens_clause_status", key=key, status=response.status_code)
            return Unresolved(key, "error")
        try:
            body = response.json()
        except ValueError:
            return Unresolved(key, "error")
        clause = body.get("clause") if isinstance(body, dict) else None
        if not isinstance(clause, dict):
            return Unresolved(key, "error")
        text = clause.get("text")
        if not isinstance(text, str) or not text.strip():
            return Unresolved(key, "error")
        version = clause.get("version_label")
        effective = clause.get("effective_date")
        return ResolvedClause(
            key=key,
            text=text.strip(),
            version_label=version if isinstance(version, str) and version else None,
            effective_date=effective if isinstance(effective, str) and effective else None,
        )


def _retry_after(response: httpx.Response) -> float:
    raw = response.headers.get("Retry-After", "1")
    try:
        seconds = float(raw)
    except ValueError:
        seconds = 1.0
    return min(max(seconds, 0.0), _RETRY_CAP_SECONDS)
