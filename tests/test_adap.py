"""ADAP receipt-extract: parse it, key rules on it, stamp the audit with it."""

from __future__ import annotations

import json

import pytest

from sluice.adap.context import parse_adap_context
from sluice.audit.report import build_session_report
from sluice.audit.sqlite import SqliteAuditConfig, SqliteSink
from sluice.cli.report import format_human
from sluice.adap.verifier import load_public_key, public_key_fingerprint, verify_receipt
from sluice.config.schema import (
    AdapConfig,
    AuditConfig,
    DetectorToggle,
    DetectorsConfig,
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
