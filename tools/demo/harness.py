"""The fake authority (ADAP side of the demo).

Generates an Ed25519 keypair on first run, then mints signed receipts for
MCP calls. The real ADAP service does far more than this — but for the
Sluice-side simulation, the only thing that matters is producing a
request body that passes the four-check chain inside
``sluice/adap/ingress.py``.

One invocation:

    from tools.demo.harness import Authority
    auth = Authority(keydir="tools/demo/keys", principal="user:alice",
                     agent="agent:claude", policy_hash="sha256:" + "ab"*32)
    body = auth.wrap_call(
        method="tools/call",
        params={"name": "filesystem.read_file", "arguments": {"path": ".env"}},
        call_id="call_01",
    )
    # POST json=body to Sluice
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _canonical_bytes(obj: Any) -> bytes:
    raw = rfc8785.dumps(obj)
    return raw if isinstance(raw, bytes) else raw.encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _spki_fingerprint(private: Ed25519PrivateKey) -> str:
    import base64

    spki_der = private.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_b64url = base64.urlsafe_b64encode(spki_der).rstrip(b"=").decode("ascii")
    return "ed25519:" + hashlib.sha256(spki_b64url.encode("ascii")).hexdigest()[:32]


@dataclass
class Authority:
    keydir: str
    principal: str
    agent: str
    policy_hash: str
    agent_role: str = "writer"
    actor_type: str = "non_human_agent"
    tool_def_hash: str = "sha256:" + "ab" * 32
    decision: str = "ALLOW"

    def __post_init__(self) -> None:
        keydir = Path(self.keydir)
        keydir.mkdir(parents=True, exist_ok=True)
        priv_path = keydir / "adap-private.pem"
        pub_path = keydir / "adap-public.pem"
        if not priv_path.exists():
            priv = Ed25519PrivateKey.generate()
            priv_path.write_bytes(
                priv.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            pub_path.write_bytes(
                priv.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
        self._private = serialization.load_pem_private_key(
            priv_path.read_bytes(), password=None
        )
        assert isinstance(self._private, Ed25519PrivateKey)
        self.public_key_path = str(pub_path.resolve())
        self.issuer_key_id = _spki_fingerprint(self._private)

    def wrap_call(
        self,
        *,
        method: str,
        params: dict[str, Any],
        call_id: str | None = None,
        decision: str | None = None,
    ) -> dict[str, Any]:
        """Mint a signed receipt and attach it + the ten-field extract."""
        call_id = call_id or f"call_{secrets.token_hex(6)}"
        receipt_id = f"rcpt_{secrets.token_hex(6)}"
        intent_hash = _sha256_hex(_canonical_bytes(params))

        extract = {
            "receipt_id": receipt_id,
            "principal_id": self.principal,
            "agent_id": self.agent,
            "agent_role": self.agent_role,
            "actor_type": self.actor_type,
            "delegation_chain": [self.agent],
            "tool_definition_hash": self.tool_def_hash,
            "intent_hash": intent_hash,
            "policy_content_hash": self.policy_hash,
            "call_id": call_id,
        }
        body_unsigned = {
            "kind": "adap.receipt",
            "receiptId": receipt_id,
            "issuerKeyId": self.issuer_key_id,
            "decision": decision or self.decision,
            "identity": {
                "principalId": self.principal,
                "agentId": self.agent,
                "callId": call_id,
                "delegationChain": [self.agent],
            },
            "intentHash": intent_hash,
            "policyContentHash": self.policy_hash,
        }
        sig = self._private.sign(_canonical_bytes(body_unsigned)).hex()
        receipt = dict(body_unsigned)
        receipt["signature"] = sig

        return {
            "jsonrpc": "2.0",
            "id": secrets.randbelow(1 << 30),
            "method": method,
            "params": params,
            "_adap": extract,
            "_adap_receipt": receipt,
        }


if __name__ == "__main__":
    # Smoke test: build one wrapped call and dump it.
    a = Authority(
        keydir="tools/demo/keys",
        principal="user:alice",
        agent="agent:claude",
        policy_hash="sha256:" + "00" * 32,
    )
    print(f"public_key_path: {a.public_key_path}")
    print(f"issuer_key_id:   {a.issuer_key_id}")
    body = a.wrap_call(
        method="tools/call",
        params={"name": "filesystem.read_file", "arguments": {"path": ".env"}},
    )
    print(json.dumps(body, indent=2))
