from __future__ import annotations

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sluice.passkit.token import b64url, b64url_decode


def generate() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def kid_for(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def to_pem(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def from_pem(data: bytes) -> Ed25519PrivateKey:
    loaded = serialization.load_pem_private_key(data, password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError("pass key is not Ed25519")
    return loaded


def load_or_create(path: str | Path) -> Ed25519PrivateKey:
    dest = Path(path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        return from_pem(dest.read_bytes())
    key = generate()
    dest.write_bytes(to_pem(key))
    dest.chmod(0o600)
    return key


def jwks_for(public: Ed25519PublicKey, kid: str) -> dict:
    raw = public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": "EdDSA",
                "use": "sig",
                "kid": kid,
                "x": b64url(raw),
            }
        ]
    }


def public_from_jwks(doc: dict, kid: str | None = None) -> Ed25519PublicKey:
    keys = doc.get("keys") or []
    chosen = None
    for entry in keys:
        if kid is None or entry.get("kid") == kid:
            chosen = entry
            break
    if not chosen or chosen.get("crv") != "Ed25519":
        raise ValueError("jwks has no Ed25519 key")
    raw = b64url_decode(str(chosen["x"]))
    return Ed25519PublicKey.from_public_bytes(raw)
