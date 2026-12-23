from __future__ import annotations

import base64
import json
import threading
import time
from collections import OrderedDict
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sluice.passkit.canonical import dumps

HEADER = {"alg": "EdDSA", "typ": "SLUICE-PASS"}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def mint(payload: dict[str, Any], key: Ed25519PrivateKey, kid: str) -> str:
    header = {**HEADER, "kid": kid}
    head_b = b64url(dumps(header))
    pay_b = b64url(dumps(payload))
    signing = f"{head_b}.{pay_b}".encode("ascii")
    sig = b64url(key.sign(signing))
    return f"{head_b}.{pay_b}.{sig}"


class VerifyError(ValueError):
    pass


def verify(
    token: str,
    public: Ed25519PublicKey,
    *,
    now: int | None = None,
    audience: str | None = None,
) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise VerifyError("token is not a three-part pass")
    head_b, pay_b, sig_b = parts
    try:
        header = json.loads(b64url_decode(head_b))
        payload = json.loads(b64url_decode(pay_b))
        sig = b64url_decode(sig_b)
    except (ValueError, json.JSONDecodeError) as exc:
        raise VerifyError("token is not readable") from exc
    if header.get("alg") != "EdDSA":
        raise VerifyError("unexpected alg")
    try:
        public.verify(sig, f"{head_b}.{pay_b}".encode("ascii"))
    except InvalidSignature as exc:
        raise VerifyError("signature is not valid") from exc
    if not isinstance(payload, dict):
        raise VerifyError("payload is not an object")
    clock = int(time.time()) if now is None else now
    exp = payload.get("exp")
    if not isinstance(exp, int) or clock >= exp:
        raise VerifyError("pass has expired")
    iat = payload.get("iat")
    if isinstance(iat, int) and iat - 30 > clock:
        raise VerifyError("pass is from the future")
    if audience is not None and payload.get("aud") != audience:
        raise VerifyError("audience does not match")
    return payload


class ReplayCache:
    """In-memory single-use tracker. Size is capped to the TTL window, not a DB."""

    def __init__(self, maxsize: int = 4096) -> None:
        self._maxsize = max(32, maxsize)
        self._seen: OrderedDict[str, int] = OrderedDict()
        self._lock = threading.Lock()

    def accept(self, jti: str, exp: int, now: int | None = None) -> bool:
        clock = int(time.time()) if now is None else now
        with self._lock:
            self._evict(clock)
            if jti in self._seen:
                return False
            self._seen[jti] = exp
            if len(self._seen) > self._maxsize:
                self._seen.popitem(last=False)
            return True

    def _evict(self, clock: int) -> None:
        dead = [k for k, exp in self._seen.items() if exp <= clock]
        for k in dead:
            del self._seen[k]
