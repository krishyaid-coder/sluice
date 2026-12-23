from __future__ import annotations

import secrets
import time
from collections import OrderedDict
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sluice.config.schema import SluiceConfig
from sluice.passkit import keys as keymod
from sluice.passkit.token import ReplayCache, mint, verify
from sluice.session import taint


class PassIssuer:
    def __init__(
        self,
        cfg: SluiceConfig,
        key: Ed25519PrivateKey | None = None,
    ) -> None:
        self._cfg = cfg
        self._enabled = bool(cfg.pass_.enabled)
        self._key = key
        self._kid = ""
        if self._enabled:
            if self._key is None:
                self._key = keymod.load_or_create(cfg.pass_.key_path)
            self._kid = keymod.kid_for(self._key.public_key())
        self._replay = ReplayCache(maxsize=cfg.pass_.replay_cache)
        self._stable: OrderedDict[str, dict[str, Any]] = OrderedDict()

    @property
    def enabled(self) -> bool:
        return self._enabled and self._key is not None

    @property
    def kid(self) -> str:
        return self._kid

    def jwks(self) -> dict:
        if not self._key:
            return {"keys": []}
        return keymod.jwks_for(self._key.public_key(), self._kid)

    def enabled_for(self, upstream: str) -> bool:
        if not self.enabled:
            return False
        for item in self._cfg.upstreams:
            if item.name == upstream:
                if item.pass_.enabled is False:
                    return False
                if item.pass_.enabled is True:
                    return True
                break
        return True

    def ttl_for(self, upstream: str) -> int:
        for item in self._cfg.upstreams:
            if item.name == upstream and item.pass_.ttl_seconds is not None:
                return item.pass_.ttl_seconds
        return self._cfg.pass_.default_ttl_seconds

    def mint_for_call(
        self,
        *,
        session_id: str,
        upstream: str,
        method: str | None,
        tool: str | None,
        rule: str,
        action: str,
        now: int | None = None,
    ) -> str | None:
        if not self.enabled_for(upstream):
            return None
        if method != "tools/call":
            return None
        clock = int(time.time()) if now is None else now
        ttl = self.ttl_for(upstream)
        payload = {
            **self._session_half(session_id),
            "aud": upstream,
            "jti": secrets.token_urlsafe(12),
            "iat": clock,
            "exp": clock + ttl,
            "ttl": ttl,
            "tool": tool or "",
            "method": method,
            "rule": rule,
            "action": action,
            "held": self._held(session_id),
        }
        assert self._key is not None
        return mint(payload, self._key, self._kid)

    def verify_token(
        self,
        token: str,
        *,
        once: bool = False,
        audience: str | None = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        if not self._key:
            raise ValueError("pass signing is off")
        payload = verify(
            token,
            self._key.public_key(),
            now=now,
            audience=audience,
        )
        if once:
            jti = payload.get("jti")
            exp = payload.get("exp")
            if not isinstance(jti, str) or not isinstance(exp, int):
                raise ValueError("pass is missing jti")
            if not self._replay.accept(jti, exp, now=now):
                raise ValueError("pass was already used")
        return payload

    def _session_half(self, session_id: str) -> dict[str, Any]:
        cached = self._stable.get(session_id)
        if cached is not None:
            self._stable.move_to_end(session_id)
            return cached
        half = {
            "v": 1,
            "iss": "sluice",
            "sub": session_id,
            "kid": self._kid,
        }
        self._stable[session_id] = half
        if len(self._stable) > 1024:
            self._stable.popitem(last=False)
        return half

    def _held(self, session_id: str) -> list[dict[str, str]]:
        marks = taint.list_marks(session_id)
        cap = self._cfg.pass_.max_held
        out: list[dict[str, str]] = []
        for mark in marks[-cap:]:
            out.append(
                {
                    "h": mark.value_hash[:16],
                    "tool": mark.source_tool or "",
                    "up": mark.source_upstream or "",
                }
            )
        return out


def attach_meta(body: str, token: str) -> str:
    import json

    try:
        obj = json.loads(body)
    except json.JSONDecodeError:
        return body
    if not isinstance(obj, dict):
        return body
    params = obj.get("params")
    if params is None:
        params = {}
        obj["params"] = params
    if not isinstance(params, dict):
        return body
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        meta = {}
        params["_meta"] = meta
    meta["sluice/pass"] = token
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def token_from_params(params: dict | None) -> str | None:
    if not isinstance(params, dict):
        return None
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        return None
    raw = meta.get("sluice/pass")
    return raw if isinstance(raw, str) and raw else None
