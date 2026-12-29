"""Verify an ADAP receipt body signed by the authority.

The signature is Ed25519 over the RFC 8785 canonical JSON form of the
receipt body with the ``signature`` field removed. The public key is pinned
by path in config and cached after first load. Returns ``(ok, reason)``
where ``reason`` is the first check that failed, or ``"ok"`` on success.
"""

from __future__ import annotations

import hashlib
import os
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_CACHE: dict[str, Ed25519PublicKey] = {}


def load_public_key(path: str) -> Ed25519PublicKey:
    cached = _CACHE.get(path)
    if cached is not None:
        return cached
    if not os.path.isfile(path) or not os.access(path, os.R_OK):
        raise ValueError(f"adap.public_key_path is not readable: {path}")
    try:
        with open(path, "rb") as fh:
            key = serialization.load_pem_public_key(fh.read())
    except Exception as exc:
        raise ValueError(f"adap.public_key_path is not a PEM public key: {path}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"adap.public_key_path is not an Ed25519 key: {path}")
    _CACHE[path] = key
    return key


def public_key_fingerprint(key: Ed25519PublicKey) -> str:
    """Match adap-core 0.2.0's convention: sha256 over the SPKI base64url string.

    adap-core writes the SPKI DER bytes as base64url, then hashes the ASCII
    text of that encoding. Hashing the raw 32-byte Ed25519 key would produce a
    different fingerprint and reject every real receipt.
    """

    import base64

    spki_der = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_b64url = base64.urlsafe_b64encode(spki_der).rstrip(b"=").decode("ascii")
    return "ed25519:" + hashlib.sha256(spki_b64url.encode("ascii")).hexdigest()[:32]


def _canonical(body: dict[str, Any]) -> bytes:
    stripped = {k: v for k, v in body.items() if k != "signature"}
    raw = rfc8785.dumps(stripped)
    return raw if isinstance(raw, bytes) else raw.encode("utf-8")


def verify_receipt(
    body: dict[str, Any],
    signature: str,
    issuer_key_id: str,
    key: Ed25519PublicKey,
) -> tuple[bool, str]:
    if not signature:
        return False, "missing_signature"
    expected_kid = public_key_fingerprint(key)
    if issuer_key_id != expected_kid:
        return False, "wrong_key"
    try:
        sig_bytes = bytes.fromhex(signature)
    except ValueError:
        return False, "malformed_signature"
    try:
        key.verify(sig_bytes, _canonical(body))
    except InvalidSignature:
        return False, "bad_signature"
    return True, "ok"
