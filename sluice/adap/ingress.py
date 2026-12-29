"""Resolve the ADAP receipt on an inbound MCP request.

The ingress step runs before any detector or policy rule. It parses the
``_adap`` extract, optionally verifies the ``_adap_receipt`` signature,
then runs the chain of binding checks Apostolos asked for: decision is
``ALLOW``, the receipt ``intent_hash`` matches the canonical hash of the
call params, and the extract fields match the signed receipt body.

A failed check either blocks the call (fail-closed) or downgrades to
``verified = "unverified"`` with a ``verify_reason`` so the audit row
tells the truth about why.

The ``_adap`` and ``_adap_receipt`` siblings are stripped from the
forwarded request so downstream tool servers never see Sluice's
verification artefacts.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any

import rfc8785
import structlog

from sluice.adap.context import AdapContext, parse_adap_context
from sluice.adap.verifier import load_public_key, verify_receipt
from sluice.config.schema import AdapConfig
from sluice.proxy.models import PolicyViolation

log = structlog.get_logger()


@dataclass(frozen=True)
class AdapBinding:
    raw: str
    match: AdapContext | None
    audit: dict[str, Any] | None
    block: PolicyViolation | None


def _call_intent_hash(payload: dict[str, Any]) -> str:
    params = payload.get("params")
    if params is None:
        return ""
    raw = rfc8785.dumps(params)
    body = raw if isinstance(raw, bytes) else raw.encode("utf-8")
    return "sha256:" + hashlib.sha256(body).hexdigest()


def _receipt_field(receipt: dict[str, Any], *keys: str) -> Any:
    """Look up a field in a receipt body, trying each candidate key.

    ADAP writes fields in camelCase on the canonical body. Sluice accepts
    either shape so an older receipt with snake_case keys still reconciles.
    """

    for key in keys:
        if key in receipt:
            return receipt[key]
        if "." in key:
            cursor: Any = receipt
            ok = True
            for part in key.split("."):
                if isinstance(cursor, dict) and part in cursor:
                    cursor = cursor[part]
                else:
                    ok = False
                    break
            if ok:
                return cursor
    return None


def _normalize_sha256(value: Any) -> str:
    """Return the ``sha256:`` prefixed form of a hash value.

    adap-core 0.2.0 stores content hashes as bare hex inside ``execution``
    and ``policy``. The gateway prepends ``sha256:`` when writing the
    ``_adap`` extract. Normalize both sides before comparing so the match
    check does not false-mismatch on a prefix difference.
    """

    text = str(value).strip() if value is not None else ""
    if not text:
        return ""
    return text if text.startswith("sha256:") else f"sha256:{text}"


def _match_extract_to_receipt(
    extract: AdapContext, receipt: dict[str, Any]
) -> str | None:
    """Return the first mismatch between extract and receipt, else None.

    adap-core 0.2.0 nests the content hashes inside the ``execution`` and
    ``policy`` blocks. Legacy top-level and snake_case keys still reconcile
    for older fixtures. Hash fields are compared under a prefix-normalised
    form so the gateway's ``sha256:`` tag and the receipt's bare hex line up.
    """

    plain_pairs = (
        ("receipt_id", _receipt_field(receipt, "receiptId", "receipt_id")),
        (
            "principal_id",
            _receipt_field(
                receipt, "identity.principalId", "principalId", "principal_id"
            ),
        ),
        (
            "agent_id",
            _receipt_field(receipt, "identity.agentId", "agentId", "agent_id"),
        ),
        ("call_id", _receipt_field(receipt, "callId", "call_id")),
        (
            "policy_uri",
            _receipt_field(receipt, "policy.uri", "policyUri", "policy_uri"),
        ),
    )
    hash_pairs = (
        (
            "intent_hash",
            _receipt_field(
                receipt, "execution.intentHash", "intentHash", "intent_hash"
            ),
        ),
        (
            "policy_content_hash",
            _receipt_field(
                receipt,
                "policy.contentHash",
                "policyContentHash",
                "policy_content_hash",
            ),
        ),
        (
            "tool_definition_hash",
            _receipt_field(
                receipt,
                "execution.toolDefinitionHash",
                "toolDefinitionHash",
                "tool_definition_hash",
            ),
        ),
    )
    for name, got in plain_pairs:
        if got is None:
            continue
        want = getattr(extract, name, None)
        if want is None:
            continue
        if str(got) != str(want):
            return f"extract_mismatch:{name}"
    for name, got in hash_pairs:
        if got is None:
            continue
        want = getattr(extract, name, None)
        if want is None:
            continue
        if _normalize_sha256(got) != _normalize_sha256(want):
            return f"extract_mismatch:{name}"
    return None


def _block(rule: str, detail: str) -> PolicyViolation:
    return PolicyViolation(
        rule=rule,
        detail=detail,
        action="block",
        detectors=["adap"],
    )


def _strip_adap(raw: str, payload: dict[str, Any]) -> str:
    """Drop ``_adap`` and ``_adap_receipt`` from the forwarded body."""

    if "_adap" not in payload and "_adap_receipt" not in payload:
        return raw
    cleaned = {k: v for k, v in payload.items() if k not in ("_adap", "_adap_receipt")}
    return json.dumps(cleaned, separators=(",", ":"))


def resolve_adap_ingress(raw: str, cfg: AdapConfig) -> AdapBinding:
    if not cfg.enabled:
        return AdapBinding(raw=raw, match=None, audit=None, block=None)

    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return AdapBinding(raw=raw, match=None, audit=None, block=None)
    if not isinstance(payload, dict):
        return AdapBinding(raw=raw, match=None, audit=None, block=None)

    extract = parse_adap_context(payload)
    if extract is None:
        return AdapBinding(raw=raw, match=None, audit=None, block=None)

    forwarded = _strip_adap(raw, payload)

    if not cfg.verify_signatures:
        return AdapBinding(
            raw=forwarded,
            match=extract,
            audit=extract.to_audit(False),
            block=None,
        )

    receipt = payload.get("_adap_receipt")
    if not isinstance(receipt, dict):
        return _downgrade_or_block(
            cfg, forwarded, extract, reason="missing_receipt"
        )

    try:
        key = load_public_key(cfg.public_key_path or "")
    except ValueError:
        return _downgrade_or_block(
            cfg, forwarded, extract, reason="key_unavailable"
        )

    signature = str(receipt.get("signature", ""))
    issuer_kid = str(receipt.get("issuerKeyId") or receipt.get("issuer_key_id") or "")
    ok, reason = verify_receipt(receipt, signature, issuer_kid, key)
    if not ok:
        return _downgrade_or_block(cfg, forwarded, extract, reason=reason)

    if cfg.require_allow:
        # ADAP receipts carry the verdict at ``decision.action`` (ALLOW / BLOCK
        # / REQUIRE_HUMAN / DEFER / SIMULATE). Accept legacy shapes that stored
        # just a string at ``decision`` as a fallback. A receipt without a
        # decision fails closed: no action means no authorisation.
        decision_block = _receipt_field(receipt, "decision")
        if isinstance(decision_block, dict):
            action = decision_block.get("action")
        else:
            action = decision_block
        if action is None:
            return _downgrade_or_block(
                cfg, forwarded, extract, reason="missing_decision"
            )
        if str(action).upper() != "ALLOW":
            return _downgrade_or_block(cfg, forwarded, extract, reason="not_allow")

    if cfg.bind_intent_hash:
        wanted = _call_intent_hash(payload)
        if wanted and wanted != extract.intent_hash:
            return _downgrade_or_block(
                cfg, forwarded, extract, reason="intent_hash_mismatch"
            )

    mismatch = _match_extract_to_receipt(extract, receipt)
    if mismatch is not None:
        return _downgrade_or_block(cfg, forwarded, extract, reason=mismatch)

    return AdapBinding(
        raw=forwarded,
        match=extract,
        audit=extract.to_audit(True),
        block=None,
    )


def _downgrade_or_block(
    cfg: AdapConfig,
    raw: str,
    extract: AdapContext,
    *,
    reason: str,
) -> AdapBinding:
    if cfg.fail_closed_on_verify:
        return AdapBinding(
            raw=raw,
            match=extract,
            audit=extract.to_audit(False, reason=reason),
            block=_block("adap.signature", f"ADAP verification failed: {reason}"),
        )
    log.warning(
        "adap_verify_failed_fail_open",
        reason=reason,
        receipt_id=extract.receipt_id,
    )
    # Fail-open keeps the extract in the audit trail but hides it from policy.
    # Identity-scoped rules must not honor an unverified principal claim.
    return AdapBinding(
        raw=raw,
        match=None,
        audit=extract.to_audit("unverified", reason=reason),
        block=None,
    )


def authority_hop_blocked(cfg: AdapConfig, headers: dict[str, str] | None) -> str | None:
    """Return a reason if the request did not come through the authority hop.

    ``None`` when the check is off, or the call carried the expected header
    value. A reason string when the hop is required and the check failed.
    """

    if cfg.trusted_hop_header is None or cfg.trusted_hop_secret_env is None:
        return None
    expected = os.environ.get(cfg.trusted_hop_secret_env, "").strip()
    if not expected:
        return "trusted_hop_secret_missing"
    header = cfg.trusted_hop_header
    got = ""
    if headers is not None:
        got = headers.get(header) or headers.get(header.lower()) or ""
    if got.strip() != expected:
        return "trusted_hop_header_missing"
    return None
