from __future__ import annotations

import json
import time

import pytest

from sluice.config.schema import PassConfig, PolicyConfig, PolicyRule, SluiceConfig, TaintConfig
from sluice.passkit.canonical import dumps
from sluice.passkit.issuer import PassIssuer, token_from_params
from sluice.passkit.keys import generate
from sluice.passkit.token import ReplayCache, VerifyError, mint, verify
from sluice.proxy.pipeline import Pipeline
from sluice.session import taint
from sluice.session.provenance import value_hash


def _cfg(tmp_path, enabled=True, ttl=60, upstream_ttl=None) -> SluiceConfig:
    up = {
        "name": "gmail",
        "transport": "http",
        "url": "http://127.0.0.1:9",
        "pass": {"ttl_seconds": upstream_ttl} if upstream_ttl else {},
    }
    return SluiceConfig(
        upstreams=[up],
        policy=PolicyConfig(
            rules=[PolicyRule(detector="secrets.*", action="flag")],
            default_action="pass",
        ),
        taint=TaintConfig(enabled=True, min_length=8),
        pass_=PassConfig(
            enabled=enabled,
            key_path=str(tmp_path / "pass.ed25519"),
            default_ttl_seconds=ttl,
        ),
    )


def test_canonical_sorts_keys():
    a = dumps({"b": 1, "a": 2})
    b = dumps({"a": 2, "b": 1})
    assert a == b == b'{"a":2,"b":1}'


def test_canonical_rejects_float():
    with pytest.raises(TypeError):
        dumps({"n": 1.5})


def test_mint_verify_roundtrip():
    key = generate()
    pub = key.public_key()
    now = 1_700_000_000
    token = mint({"aud": "gmail", "jti": "abc", "iat": now, "exp": now + 60, "v": 1}, key, "kid1")
    payload = verify(token, pub, now=now + 1, audience="gmail")
    assert payload["jti"] == "abc"


def test_expired_rejected():
    key = generate()
    now = 1_700_000_000
    token = mint({"jti": "x", "iat": now, "exp": now + 10}, key, "k")
    with pytest.raises(VerifyError, match="expired"):
        verify(token, key.public_key(), now=now + 11)


def test_replay_cache_once():
    cache = ReplayCache(maxsize=8)
    assert cache.accept("a", exp=100, now=50) is True
    assert cache.accept("a", exp=100, now=50) is False
    assert cache.accept("a", exp=100, now=101) is True


@pytest.mark.asyncio
async def test_pipeline_attaches_pass_without_raw_secret(tmp_path):
    secret = "AKIAIOSFODNN7EXAMPLE"
    cfg = _cfg(tmp_path, ttl=60, upstream_ttl=90)
    pipe = Pipeline(cfg, audit=None)
    taint.mark(
        "sess-1",
        secret,
        source_tool="read_file",
        source_upstream="fs",
        source_method="tools/call",
    )
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "send_email", "arguments": {"to": "a@b.c", "body": "hello"}},
        }
    )
    forwarded, violation = await pipe.inspect_request(
        body, session_id="sess-1", upstream="gmail"
    )
    assert violation is None or violation.action != "block"
    rpc = json.loads(forwarded)
    token = token_from_params(rpc["params"])
    assert token
    claims = pipe.pass_issuer.verify_token(token, audience="gmail")
    assert claims["ttl"] == 90
    assert claims["tool"] == "send_email"
    assert claims["sub"] == "sess-1"
    assert secret not in forwarded
    assert secret not in json.dumps(claims)
    digest = value_hash(secret)[:16]
    assert any(item["h"] == digest for item in claims["held"])
    assert any(item["tool"] == "read_file" for item in claims["held"])
    taint.clear()


@pytest.mark.asyncio
async def test_pass_off_by_default(tmp_path):
    cfg = _cfg(tmp_path, enabled=False)
    pipe = Pipeline(cfg, audit=None)
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": {}},
        }
    )
    forwarded, _ = await pipe.inspect_request(body, session_id="s", upstream="gmail")
    rpc = json.loads(forwarded)
    assert token_from_params(rpc.get("params")) is None


@pytest.mark.asyncio
async def test_verify_once_rejects_second_use(tmp_path):
    cfg = _cfg(tmp_path)
    pipe = Pipeline(cfg, audit=None)
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": {}},
        }
    )
    forwarded, _ = await pipe.inspect_request(body, session_id="s", upstream="gmail")
    token = token_from_params(json.loads(forwarded)["params"])
    pipe.pass_issuer.verify_token(token, once=True)
    with pytest.raises(ValueError, match="already used"):
        pipe.pass_issuer.verify_token(token, once=True)


def test_issuer_mint_under_budget(tmp_path):
    cfg = _cfg(tmp_path)
    issuer = PassIssuer(cfg)
    samples = []
    for i in range(40):
        t0 = time.perf_counter_ns()
        token = issuer.mint_for_call(
            session_id="s",
            upstream="gmail",
            method="tools/call",
            tool="ping",
            rule="default",
            action="pass",
        )
        samples.append((time.perf_counter_ns() - t0) / 1000)
        assert token
    samples.sort()
    p95 = samples[int(0.95 * (len(samples) - 1))]
    # CI machines vary. Fail only on an obviously broken mint path (10 ms).
    assert p95 < 10_000
