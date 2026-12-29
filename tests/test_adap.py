"""ADAP receipt-extract: parse it, key rules on it, stamp the audit with it."""

from __future__ import annotations

import json

import pytest

from sluice.adap.context import parse_adap_context
from sluice.adap.verifier import load_public_key, public_key_fingerprint, verify_receipt
from sluice.audit.report import build_session_report
from sluice.audit.sqlite import SqliteAuditConfig, SqliteSink
from sluice.cli.report import format_human
from sluice.config.schema import (
    AdapConfig,
    AuditConfig,
    DetectorsConfig,
    DetectorToggle,
    PolicyConfig,
    PolicyMatch,
    PolicyRule,
    SluiceConfig,
    SupplyChainDetectorConfig,
    TaintConfig,
    UpstreamConfig,
)
from sluice.proxy.pipeline import Pipeline

EMAIL = "teammate@example.com"


def _adap(principal: str) -> dict:
    return {
        "receipt_id": "rcpt_test",
        "principal_id": principal,
        "agent_id": "agent:writer",
        "agent_role": "writer",
        "actor_type": "non_human_agent",
        "delegation_chain": ["agent:writer"],
        "tool_definition_hash": "sha256:" + "ab" * 32,
        "intent_hash": "sha256:" + "cd" * 32,
        "policy_content_hash": "sha256:" + "ef" * 32,
        "call_id": "call_test",
    }


def _request(principal: str | None, body: str = "hello") -> str:
    payload: dict = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "gmail.send",
            "arguments": {"to": EMAIL, "body": body},
        },
    }
    if principal is not None:
        payload["_adap"] = _adap(principal)
    return json.dumps(payload)


def _cfg(rules: list[PolicyRule]) -> SluiceConfig:
    return SluiceConfig(
        upstreams=[UpstreamConfig(name="echo", transport="http", url="http://127.0.0.1:9")],
        detectors=DetectorsConfig(
            tool_poisoning=DetectorToggle(enabled=False),
            prompt_injection=DetectorToggle(enabled=False),
            supply_chain=SupplyChainDetectorConfig(enabled=False),
        ),
        policy=PolicyConfig(rules=rules, default_action="pass"),
        taint=TaintConfig(enabled=False),
        audit=AuditConfig(sink="stdout"),
        adap=AdapConfig(enabled=True),
    )


def test_parse_adap_present():
    ctx = parse_adap_context(_request("user:alice"))
    assert ctx is not None
    assert ctx.principal_id == "user:alice"
    assert ctx.agent_role == "writer"
    assert ctx.delegation_chain == ("agent:writer",)
    assert ctx.actor_type == "non_human_agent"
    assert ctx.call_id == "call_test"
    assert ctx.to_audit(False)["receipt_id"] == "rcpt_test"
    assert ctx.to_audit(False)["verified"] is False


def test_parse_adap_absent_never_raises():
    assert parse_adap_context(_request(None)) is None
    assert parse_adap_context("not json") is None
    assert parse_adap_context('{"_adap": "nope"}') is None
    assert parse_adap_context(None) is None


@pytest.mark.asyncio
async def test_alice_writer_email_allowed_bob_writer_blocked():
    cfg = _cfg(
        [
            PolicyRule(
                detector="pii.email",
                action="pass",
                tool="gmail.send",
                match=PolicyMatch(principal_id="user:alice", agent_role="writer"),
            ),
            PolicyRule(detector="pii.*", action="block", tool="gmail.send"),
        ]
    )
    pipe = Pipeline(cfg)
    _, alice = await pipe.inspect_request(_request("user:alice"), session_id="s", upstream="echo")
    _, bob = await pipe.inspect_request(_request("user:bob"), session_id="s", upstream="echo")
    assert alice is None or alice.action != "block"
    assert bob is not None
    assert bob.action == "block"


@pytest.mark.asyncio
async def test_rule_without_match_still_applies_to_everyone():
    cfg = _cfg([PolicyRule(detector="pii.*", action="block", tool="gmail.send")])
    pipe = Pipeline(cfg)
    _, alice = await pipe.inspect_request(_request("user:alice"), session_id="s", upstream="echo")
    _, anon = await pipe.inspect_request(_request(None), session_id="s", upstream="echo")
    assert alice is not None and alice.action == "block"
    assert anon is not None and anon.action == "block"


@pytest.mark.asyncio
async def test_audit_event_carries_receipt_or_null(tmp_path):
    sink = SqliteSink(SqliteAuditConfig(path=str(tmp_path / "audit.db")))
    cfg = _cfg(
        [
            PolicyRule(
                detector="pii.email",
                action="pass",
                tool="gmail.send",
                match=PolicyMatch(principal_id="user:alice", agent_role="writer"),
            ),
            PolicyRule(detector="pii.*", action="block", tool="gmail.send"),
        ]
    )
    pipe = Pipeline(cfg, audit=sink)
    await pipe.inspect_request(_request("user:alice"), session_id="sess-adap", upstream="echo")
    await pipe.inspect_request(_request(None), session_id="sess-adap", upstream="echo")
    events = await sink.events_for_session("sess-adap")
    await sink.close()

    assert events[0].adap is not None
    assert events[0].adap["receipt_id"] == "rcpt_test"
    assert events[0].adap["call_id"] == "call_test"
    assert events[0].adap["tool_definition_hash"].startswith("sha256:")
    assert events[0].adap["intent_hash"].startswith("sha256:")
    assert events[0].adap["verified"] is False
    assert events[1].adap is None
    dumped = json.loads(events[0].model_dump_json())
    assert dumped["adap"]["receipt_id"] == "rcpt_test"
    assert json.loads(events[1].model_dump_json())["adap"] is None

    report = build_session_report("sess-adap", events)
    text = format_human(report)
    assert "Receipt: rcpt_test Principal: user:alice Agent: agent:writer Verified: no" in text
    assert text.count("Receipt:") == 1
    assert "ADAP receipts observed: 1" in text
    assert "ADAP verified: 0 / 1" in text
    assert "ADAP unverified: 0" in text


def test_parse_missing_required_field_is_absent():
    payload = json.loads(_request("user:alice"))
    del payload["_adap"]["receipt_id"]
    assert parse_adap_context(payload) is None


def test_verify_signatures_requires_a_real_key(tmp_path):
    missing = tmp_path / "missing.pem"
    with pytest.raises(ValueError, match="not readable"):
        SluiceConfig(
            upstreams=[UpstreamConfig(name="echo", transport="http", url="http://127.0.0.1:9")],
            adap=AdapConfig(enabled=True, verify_signatures=True, public_key_path=str(missing)),
        )
    SluiceConfig(
        upstreams=[UpstreamConfig(name="echo", transport="http", url="http://127.0.0.1:9")],
        adap=AdapConfig(enabled=True, verify_signatures=False, public_key_path=str(missing)),
    )


def _signed_receipt(tmp_path, *, tamper: bool = False, wrong_key: bool = False):
    import rfc8785
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path = tmp_path / "adap-public.pem"
    path.write_bytes(public_pem)
    from sluice.adap import verifier as verifier_mod

    verifier_mod._CACHE.pop(str(path), None)
    body = {
        "kind": "adap.receipt",
        "receiptId": "rcpt_signed",
        "issuerKeyId": public_key_fingerprint(load_public_key(path)),
        "identity": {"agentId": "agent:writer"},
    }
    if tamper:
        signed_body = dict(body)
        signed_body["receiptId"] = "rcpt_tampered_preimage"
        raw = rfc8785.dumps(signed_body)
        payload = raw if isinstance(raw, bytes) else raw.encode()
        signature = private.sign(payload).hex()
        body["receiptId"] = "rcpt_signed"
    else:
        raw = rfc8785.dumps(body)
        payload = raw if isinstance(raw, bytes) else raw.encode()
        signer = other if wrong_key else private
        signature = signer.sign(payload).hex()
        if wrong_key:
            body["issuerKeyId"] = public_key_fingerprint(other.public_key())
    body["signature"] = signature
    return path, body


def _request_with_receipt(principal: str, receipt: dict | None) -> str:
    payload = json.loads(_request(principal))
    if receipt is not None:
        payload["_adap_receipt"] = receipt
    return json.dumps(payload)


def test_verifier_accepts_a_real_signature_and_rejects_the_rest(tmp_path):
    path, receipt = _signed_receipt(tmp_path)
    key = load_public_key(path)
    assert verify_receipt(receipt, receipt["signature"], receipt["issuerKeyId"], key) == (True, "ok")

    tampered = dict(receipt)
    tampered["receiptId"] = "rcpt_other"
    assert verify_receipt(tampered, receipt["signature"], receipt["issuerKeyId"], key)[0] is False

    _path, wrong = _signed_receipt(tmp_path, wrong_key=True)
    ok, reason = verify_receipt(wrong, wrong["signature"], wrong["issuerKeyId"], key)
    assert ok is False
    assert reason == "wrong_key"
    assert verify_receipt(receipt, "", receipt["issuerKeyId"], key) == (False, "missing_signature")


@pytest.mark.asyncio
async def test_fail_closed_blocks_a_bad_signature(tmp_path):
    path, receipt = _signed_receipt(tmp_path, tamper=True)
    cfg = _cfg(
        [PolicyRule(detector="pii.*", action="block", tool="gmail.send")]
    )
    cfg = cfg.model_copy(
        update={
            "adap": AdapConfig(
                enabled=True,
                verify_signatures=True,
                public_key_path=str(path),
                fail_closed_on_verify=True,
            )
        }
    )
    pipe = Pipeline(cfg)
    _body, violation = await pipe.inspect_request(
        _request_with_receipt("user:alice", receipt),
        session_id="s",
        upstream="echo",
    )
    assert violation is not None
    assert violation.action == "block"
    assert violation.rule == "adap.signature"


@pytest.mark.asyncio
async def test_fail_open_downgrades_a_bad_signature(tmp_path):
    path, receipt = _signed_receipt(tmp_path, tamper=True)
    rules = [
        PolicyRule(
            detector="pii.email",
            action="pass",
            tool="gmail.send",
            match=PolicyMatch(principal_id="user:alice", agent_role="writer"),
        ),
        PolicyRule(detector="pii.*", action="block", tool="gmail.send"),
    ]
    cfg = _cfg(rules).model_copy(
        update={
            "adap": AdapConfig(
                enabled=True,
                verify_signatures=True,
                public_key_path=str(path),
                fail_closed_on_verify=False,
            ),
            "audit": AuditConfig(sink="stdout"),
        }
    )
    sink = SqliteSink(SqliteAuditConfig(path=str(tmp_path / "audit.db")))
    pipe = Pipeline(cfg, audit=sink)
    _body, violation = await pipe.inspect_request(
        _request_with_receipt("user:alice", receipt),
        session_id="sess-open",
        upstream="echo",
    )
    events = await sink.events_for_session("sess-open")
    await sink.close()
    assert violation is not None and violation.action == "block"
    assert events[0].adap is not None
    assert events[0].adap["verified"] == "unverified"
    assert events[0].adap["verify_reason"] == "bad_signature"


def _well_formed_receipt(tmp_path, *, overrides: dict | None = None):
    """Mint a signed receipt whose fields match the Alice extract used by _request."""

    import rfc8785
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path = tmp_path / "adap-public.pem"
    path.write_bytes(public_pem)
    from sluice.adap import verifier as verifier_mod

    verifier_mod._CACHE.pop(str(path), None)

    extract = _adap("user:alice")
    payload = json.loads(_request("user:alice"))
    import hashlib as _hashlib
    canonical_params = rfc8785.dumps(payload["params"])
    param_bytes = canonical_params if isinstance(canonical_params, bytes) else canonical_params.encode()
    intent_hash = "sha256:" + _hashlib.sha256(param_bytes).hexdigest()
    body = {
        "kind": "adap.receipt",
        "receiptId": extract["receipt_id"],
        "issuerKeyId": public_key_fingerprint(load_public_key(path)),
        "principalId": extract["principal_id"],
        "agentId": extract["agent_id"],
        "callId": extract["call_id"],
        "intentHash": intent_hash,
        "policyContentHash": extract["policy_content_hash"],
        "decision": "ALLOW",
    }
    if overrides:
        body.update(overrides)
    raw = rfc8785.dumps({k: v for k, v in body.items() if k != "signature"})
    signed = raw if isinstance(raw, bytes) else raw.encode()
    body["signature"] = private.sign(signed).hex()
    payload["_adap"]["intent_hash"] = intent_hash
    return path, body, json.dumps(payload)


@pytest.mark.asyncio
async def test_require_allow_blocks_a_signed_deny_receipt(tmp_path):
    path, receipt, raw = _well_formed_receipt(tmp_path, overrides={"decision": "DENY"})
    cfg = _cfg([]).model_copy(
        update={
            "adap": AdapConfig(
                enabled=True,
                verify_signatures=True,
                public_key_path=str(path),
                fail_closed_on_verify=True,
                require_allow=True,
            ),
        }
    )
    payload = json.loads(raw)
    payload["_adap_receipt"] = receipt
    pipe = Pipeline(cfg)
    _body, violation = await pipe.inspect_request(
        json.dumps(payload), session_id="s", upstream="echo"
    )
    assert violation is not None
    assert violation.action == "block"
    assert violation.rule == "adap.signature"


@pytest.mark.asyncio
async def test_intent_hash_mismatch_blocks_a_replay_with_swapped_body(tmp_path):
    path, receipt, raw = _well_formed_receipt(tmp_path)
    tampered = json.loads(raw)
    tampered["params"]["arguments"]["body"] = "different body than the one authorized"
    tampered["_adap_receipt"] = receipt
    cfg = _cfg([]).model_copy(
        update={
            "adap": AdapConfig(
                enabled=True,
                verify_signatures=True,
                public_key_path=str(path),
                fail_closed_on_verify=True,
                bind_intent_hash=True,
            ),
        }
    )
    pipe = Pipeline(cfg)
    _body, violation = await pipe.inspect_request(
        json.dumps(tampered), session_id="s", upstream="echo"
    )
    assert violation is not None and violation.action == "block"


@pytest.mark.asyncio
async def test_extract_receipt_mismatch_blocks_a_swapped_principal(tmp_path):
    path, receipt, raw = _well_formed_receipt(tmp_path)
    payload = json.loads(raw)
    payload["_adap"]["principal_id"] = "user:eve"
    payload["_adap_receipt"] = receipt
    cfg = _cfg([]).model_copy(
        update={
            "adap": AdapConfig(
                enabled=True,
                verify_signatures=True,
                public_key_path=str(path),
                fail_closed_on_verify=True,
            ),
        }
    )
    pipe = Pipeline(cfg)
    _body, violation = await pipe.inspect_request(
        json.dumps(payload), session_id="s", upstream="echo"
    )
    assert violation is not None and violation.action == "block"


@pytest.mark.asyncio
async def test_good_receipt_passes_all_four_checks(tmp_path):
    path, receipt, raw = _well_formed_receipt(tmp_path)
    payload = json.loads(raw)
    payload["_adap_receipt"] = receipt
    cfg = _cfg([]).model_copy(
        update={
            "adap": AdapConfig(
                enabled=True,
                verify_signatures=True,
                public_key_path=str(path),
                fail_closed_on_verify=True,
            ),
            "audit": AuditConfig(sink="stdout"),
        }
    )
    sink = SqliteSink(SqliteAuditConfig(path=str(tmp_path / "audit.db")))
    pipe = Pipeline(cfg, audit=sink)
    _body, violation = await pipe.inspect_request(
        json.dumps(payload), session_id="sess-good", upstream="echo"
    )
    events = await sink.events_for_session("sess-good")
    await sink.close()
    assert violation is None or violation.action == "pass"
    assert events[0].adap is not None
    assert events[0].adap["verified"] is True
    assert "delegation_chain_hash" in events[0].adap


def test_delegation_chain_hash_is_deterministic():
    ctx = parse_adap_context(_request("user:alice"))
    assert ctx is not None
    again = parse_adap_context(_request("user:alice"))
    assert again is not None
    assert ctx.delegation_chain_hash == again.delegation_chain_hash
    assert ctx.delegation_chain_hash.startswith("sha256:")


def test_authority_hop_header_locks_the_proxy(monkeypatch):
    from sluice.adap.ingress import authority_hop_blocked

    cfg = AdapConfig(
        enabled=True,
        trusted_hop_header="X-Sluice-Authority",
        trusted_hop_secret_env="SLUICE_HOP_SECRET",
    )
    monkeypatch.setenv("SLUICE_HOP_SECRET", "s3cret")

    assert authority_hop_blocked(cfg, {"X-Sluice-Authority": "s3cret"}) is None
    assert authority_hop_blocked(cfg, {}) == "trusted_hop_header_missing"
    assert authority_hop_blocked(cfg, {"X-Sluice-Authority": "wrong"}) == "trusted_hop_header_missing"

    off = AdapConfig(enabled=True)
    assert authority_hop_blocked(off, None) is None
