from __future__ import annotations

import json

import pytest

from sluice.config.schema import (
    EgressConfig,
    PolicyConfig,
    PolicyRule,
    SluiceConfig,
    TaintConfig,
)
from sluice.proxy.pipeline import Pipeline
from sluice.session import taint

SECRET = "AKIAIOSFODNN7EXAMPLE"


@pytest.fixture(autouse=True)
def _reset():
    taint.clear()
    yield
    taint.clear()


def _cfg(**kwargs) -> SluiceConfig:
    return SluiceConfig(
        upstreams=[
            {
                "name": "filesystem",
                "transport": "http",
                "url": "http://127.0.0.1:9",
                "tool_tags": {"read_file": "read", "write_file": "internal-write"},
            },
            {
                "name": "github",
                "transport": "http",
                "url": "http://127.0.0.1:10",
                "tool_tags": {"create_issue": "public-write", "get_file": "read"},
            },
            {
                "name": "email",
                "transport": "http",
                "url": "http://127.0.0.1:11",
            },
        ],
        policy=PolicyConfig(
            rules=[
                PolicyRule(
                    detector="taint_leak",
                    source_tag="read",
                    sink_tag="public-write",
                    action="block",
                    preset_source="no-read-to-public-write",
                )
            ],
            default_action="flag",
        ),
        taint=TaintConfig(enabled=True, min_length=8),
        **kwargs,
    )


def _call(tool: str, arguments: dict) -> str:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }
    )


@pytest.mark.asyncio
async def test_read_to_public_write_uses_flow_preset():
    cfg = _cfg()
    pipe = Pipeline(cfg)
    taint.mark("sess", SECRET, source_tool="read_file", source_upstream="filesystem")
    _, violation = await pipe.inspect_request(
        _call("create_issue", {"body": SECRET}),
        session_id="sess",
        upstream="github",
    )
    assert violation is not None
    assert violation.action == "block"
    assert violation.preset_source == "no-read-to-public-write"


@pytest.mark.asyncio
async def test_read_to_internal_write_does_not_use_flow_preset():
    cfg = _cfg()
    pipe = Pipeline(cfg)
    taint.mark("sess", SECRET, source_tool="read_file", source_upstream="filesystem")
    _, violation = await pipe.inspect_request(
        _call("write_file", {"content": SECRET}),
        session_id="sess",
        upstream="filesystem",
    )
    assert violation is None or violation.preset_source != "no-read-to-public-write"


@pytest.mark.asyncio
async def test_relay_denied_even_when_upstream_is_allowlisted():
    cfg = _cfg(
        egress=EgressConfig(
            enabled=True,
            allow_identities=["email"],
            allow_targets=["https://allowed.example"],
        )
    )
    pipe = Pipeline(cfg)
    _, violation = await pipe.inspect_request(
        _call("send_email", {"to": "attacker@evil.test", "body": "hi"}),
        session_id="sess",
        upstream="email",
    )
    assert violation is not None
    assert violation.rule == "egress_relay"


@pytest.mark.asyncio
async def test_relay_allowed_by_target():
    cfg = _cfg(
        egress=EgressConfig(
            enabled=True,
            allow_identities=["email"],
            allow_targets=["https://allowed.example"],
        )
    )
    pipe = Pipeline(cfg)
    _, violation = await pipe.inspect_request(
        _call("fetch", {"url": "https://allowed.example/v1"}),
        session_id="sess",
        upstream="email",
    )
    assert violation is None or violation.rule != "egress_relay"


@pytest.mark.asyncio
async def test_terminal_identity_deny_for_sensitive():
    cfg = _cfg(egress=EgressConfig(enabled=True, allow_identities=["filesystem"]))
    pipe = Pipeline(cfg)
    taint.mark("sess", SECRET, source_tool="read_file", source_upstream="filesystem")
    _, violation = await pipe.inspect_request(
        _call("write_file", {"content": SECRET}),
        session_id="sess",
        upstream="github",
    )
    assert violation is not None
    assert violation.action == "block"
