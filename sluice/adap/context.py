"""Parse the ``_adap`` extract on an MCP request into a typed context.

Every field in the ten-field extract has a slot. Missing a required field,
or passing a non-dict, yields ``None``: the call is treated as unsigned
and the audit row's ``adap`` column stays null.

The binding fields the egress trace needs ride through unchanged: the raw
``delegation_chain``, ``policy_content_hash``, and optional ``policy_uri``
from the receipt. ``delegation_chain_hash`` is derived here from the
canonical form of the chain so the audit row carries a stable key.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

_REQUIRED = (
    "receipt_id",
    "principal_id",
    "agent_id",
    "agent_role",
    "actor_type",
    "delegation_chain",
    "tool_definition_hash",
    "intent_hash",
    "policy_content_hash",
    "call_id",
)


@dataclass(frozen=True)
class AdapContext:
    receipt_id: str
    principal_id: str
    agent_id: str
    agent_role: str
    actor_type: str
    delegation_chain: tuple[str, ...]
    tool_definition_hash: str
    intent_hash: str
    policy_content_hash: str
    call_id: str
    policy_uri: str | None = None
    delegation_chain_hash: str = field(default="")

    def __post_init__(self) -> None:
        if not self.delegation_chain_hash:
            raw = json.dumps(list(self.delegation_chain), separators=(",", ":"), sort_keys=False)
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            object.__setattr__(self, "delegation_chain_hash", f"sha256:{digest}")

    def to_audit(self, verified: bool | str, reason: str | None = None) -> dict[str, Any]:
        """Flatten to the dict the audit sink stores.

        ``verified`` is True, False, or the string ``"unverified"`` when
        verification was on but a signature failed under fail-open. ``reason``
        is set only when verification was attempted and rejected; it names
        which check failed so the trace tells the truth about why.
        """

        row: dict[str, Any] = {
            "receipt_id": self.receipt_id,
            "principal_id": self.principal_id,
            "agent_id": self.agent_id,
            "agent_role": self.agent_role,
            "actor_type": self.actor_type,
            "delegation_chain": list(self.delegation_chain),
            "delegation_chain_hash": self.delegation_chain_hash,
            "tool_definition_hash": self.tool_definition_hash,
            "intent_hash": self.intent_hash,
            "policy_content_hash": self.policy_content_hash,
            "call_id": self.call_id,
            "verified": verified,
        }
        if self.policy_uri is not None:
            row["policy_uri"] = self.policy_uri
        if reason is not None:
            row["verify_reason"] = reason
        return row


def parse_adap_context(raw: str | dict[str, Any] | None) -> AdapContext | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return None
    else:
        payload = raw
    if not isinstance(payload, dict):
        return None
    extract = payload.get("_adap")
    if not isinstance(extract, dict):
        return None
    for key in _REQUIRED:
        if key not in extract:
            return None
    chain = extract.get("delegation_chain")
    if not isinstance(chain, list) or not all(isinstance(x, str) for x in chain):
        return None
    policy_uri = extract.get("policy_uri")
    if policy_uri is not None and not isinstance(policy_uri, str):
        return None
    return AdapContext(
        receipt_id=str(extract["receipt_id"]),
        principal_id=str(extract["principal_id"]),
        agent_id=str(extract["agent_id"]),
        agent_role=str(extract["agent_role"]),
        actor_type=str(extract["actor_type"]),
        delegation_chain=tuple(chain),
        tool_definition_hash=str(extract["tool_definition_hash"]),
        intent_hash=str(extract["intent_hash"]),
        policy_content_hash=str(extract["policy_content_hash"]),
        call_id=str(extract["call_id"]),
        policy_uri=policy_uri,
    )
