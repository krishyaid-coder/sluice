from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import httpx
import pytest
import yaml
from pydantic import ValidationError

from sluice.audit.report import build_session_report
from sluice.audit.sqlite import SqliteSink
from sluice.cli.report import format_human
from sluice.compliance.citations import attach_citations
from sluice.compliance.resolver import ClauseResolver
from sluice.config.loader import load_config
from sluice.config.schema import PolicyConfig, PolicyRule, SluiceConfig, SqliteAuditConfig
from sluice.detectors.base import ScanContext
from sluice.policy.engine import bootstrap_detectors, evaluate
from sluice.proxy.models import AuditEvent

EMAIL_KEY = "sample-data-protection:6.1"
LAW_KEY = "gdpr:art-32:para-1:pt-a"
EMAIL = "ada@acme.example"
WHEN = int(datetime(2026, 12, 14, 9, 0, tzinfo=UTC).timestamp() * 1000)


def _upstream() -> list[dict[str, str]]:
    return [{"name": "demo", "transport": "http", "url": "http://127.0.0.1:9"}]


def _email_rule(**overrides: object) -> PolicyRule:
    data: dict[str, object] = {"detector": "pii.email", "action": "block", "cite": [EMAIL_KEY, LAW_KEY]}
    data.update(overrides)
    return PolicyRule.model_validate(data)


def _clause_body(key: str, text: str, version: str = "1") -> dict[str, object]:
    return {
        "clause": {
            "key": key,
            "text": text,
            "version_label": version,
            "effective_date": "2026-01-01",
        },
        "breadcrumb": [],
        "children": [],
        "cross_references": [],
        "in_selected_laws": True,
    }


def test_rule_without_cite_loads() -> None:
    rule = PolicyRule(detector="pii.email", action="redact")
    assert rule.cite == []


def test_rule_accepts_dpolens_keys() -> None:
    rule = _email_rule()
    assert rule.cite == [EMAIL_KEY, LAW_KEY]


def test_malformed_cite_rejected_at_load() -> None:
    with pytest.raises(ValidationError, match="canonical key"):
        PolicyRule(detector="pii.email", action="block", cite=["not a key"])


def test_compliance_disabled_ignores_a_bad_url() -> None:
    cfg = SluiceConfig(
        upstreams=_upstream(),
        compliance={"enabled": False, "dpolens_url": "not-a-url"},
    )
    assert cfg.compliance.enabled is False


def test_compliance_enabled_rejects_a_bad_url() -> None:
    with pytest.raises(ValidationError, match="dpolens_url"):
        SluiceConfig(
            upstreams=_upstream(),
            compliance={"enabled": True, "dpolens_url": "ftp://dpolens.example"},
        )


def test_compliance_enabled_starts_without_a_token(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("DPOLENS_TOKEN", raising=False)
    path = tmp_path / "config.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "upstreams": _upstream(),
                "compliance": {"enabled": True, "dpolens_url": "http://localhost:8080/"},
            }
        )
    )
    cfg = load_config(path, write_migration=False)
    assert cfg.compliance.enabled is True
    assert cfg.compliance.dpolens_url == "http://localhost:8080"


def test_email_block_stores_keys_and_does_not_need_the_network() -> None:
    bootstrap_detectors()
    cfg = SluiceConfig(
        upstreams=_upstream(),
        policy=PolicyConfig(rules=[_email_rule()]),
    )
    _body, violation, _hits = evaluate(
        f"mail {EMAIL} before you log it",
        ScanContext("request", "tools/call", "send_message", "demo"),
        cfg,
    )
    assert violation is not None
    assert violation.action == "block"
    assert violation.rule == "pii.email"
    assert violation.cite == [EMAIL_KEY, LAW_KEY]


def test_rule_without_cite_leaves_the_audit_field_empty() -> None:
    bootstrap_detectors()
    cfg = SluiceConfig(
        upstreams=_upstream(),
        policy=PolicyConfig(rules=[PolicyRule(detector="pii.email", action="block")]),
    )
    _body, violation, _hits = evaluate(
        f"mail {EMAIL}",
        ScanContext("request", "tools/call", "send_message", "demo"),
        cfg,
    )
    assert violation is not None
    assert violation.cite == []


@pytest.mark.asyncio
async def test_sqlite_round_trip_keeps_cite_null_when_absent(tmp_path) -> None:
    sink = SqliteSink(SqliteAuditConfig(path=str(tmp_path / "audit.db")))
    await sink.write(
        AuditEvent(
            session_id="sess-plain",
            upstream="demo",
            direction="request",
            action="block",
            detectors=["pii.email"],
            rule="pii.email",
        )
    )
    events = await sink.events_for_session("sess-plain")
    await sink.close()
    assert events[0].cite is None
    report = build_session_report("sess-plain", events)
    assert "Citations" not in format_human(report)


@pytest.mark.asyncio
async def test_sqlite_round_trip_stores_the_cite_array(tmp_path) -> None:
    sink = SqliteSink(SqliteAuditConfig(path=str(tmp_path / "audit.db")))
    await sink.write(
        AuditEvent(
            session_id="sess-cited",
            upstream="demo",
            direction="request",
            action="block",
            detectors=["pii.email"],
            rule="pii.email",
            cite=[EMAIL_KEY, LAW_KEY],
        )
    )
    events = await sink.events_for_session("sess-cited")
    await sink.close()
    assert events[0].cite == [EMAIL_KEY, LAW_KEY]


def _resolver(handler) -> ClauseResolver:
    return ClauseResolver(
        "http://dpolens.test",
        "dpol_test",
        transport=httpx.MockTransport(handler),
    )


@pytest.mark.asyncio
async def test_resolver_reads_clause_text_from_the_nested_envelope() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        assert request.headers["Authorization"] == "Bearer dpol_test"
        key = request.url.path.rsplit("/", 1)[-1]
        text = "Logs must not contain passwords." if "6.1" in key else "pseudonymisation"
        return httpx.Response(200, json=_clause_body(key, text))

    resolver = _resolver(handler)
    found = await resolver.resolve(EMAIL_KEY, date(2026, 12, 14))
    assert found.text == "Logs must not contain passwords."
    assert found.version_label == "1"
    assert "as_of=2026-12-14" in seen[0]
    assert "sample-data-protection" in seen[0]


@pytest.mark.asyncio
async def test_resolver_cache_is_per_key_and_date() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json=_clause_body(EMAIL_KEY, "same words"))

    resolver = _resolver(handler)
    day = date(2026, 12, 14)
    first = await resolver.resolve(EMAIL_KEY, day)
    second = await resolver.resolve(EMAIL_KEY, day)
    other = await resolver.resolve(EMAIL_KEY, day + timedelta(days=1))
    assert first is second
    assert other is not first
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_resolver_404_and_timeout() -> None:
    def missing(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"title": "No such clause"})

    missed = await _resolver(missing).resolve(EMAIL_KEY, date(2026, 12, 14))
    assert missed.reason == "not_found"

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    failed = await _resolver(down).resolve(EMAIL_KEY, date(2026, 12, 14))
    assert failed.reason == "timeout"


@pytest.mark.asyncio
async def test_resolver_without_a_token_makes_no_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("network was used")

    resolver = ClauseResolver("http://dpolens.test", None, transport=httpx.MockTransport(handler))
    found = await resolver.resolve(EMAIL_KEY, date(2026, 12, 14))
    assert found.reason == "missing_token"


@pytest.mark.asyncio
async def test_report_renders_text_when_dpolens_answers() -> None:
    texts = {
        EMAIL_KEY: "Logs must not contain passwords, payment card numbers or government identity numbers.",
        LAW_KEY: "the pseudonymisation and encryption of personal data;",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        chosen = EMAIL_KEY if "6.1" in request.url.path else LAW_KEY
        version = "1" if chosen == EMAIL_KEY else "2026.2"
        return httpx.Response(200, json=_clause_body(chosen, texts[chosen], version))

    report = build_session_report("sess-cited", [_event()])
    await attach_citations(
        report,
        [_event()],
        enabled=True,
        url="http://dpolens.test",
        token="dpol_test",
        token_env="DPOLENS_TOKEN",
        resolver=_resolver(handler),
    )
    text = format_human(report)
    assert "blocked: pii.email  (as of 2026-12-14)" in text
    assert texts[EMAIL_KEY] in text
    assert texts[LAW_KEY] in text
    assert "Citations resolved: 2 / 2" in text
    assert "unresolved" not in text


@pytest.mark.asyncio
async def test_report_renders_keys_when_dpolens_is_down() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    report = build_session_report("sess-cited", [_event()])
    await attach_citations(
        report,
        [_event()],
        enabled=True,
        url="http://dpolens.test",
        token="dpol_test",
        token_env="DPOLENS_TOKEN",
        resolver=_resolver(handler),
    )
    text = format_human(report)
    assert f"{EMAIL_KEY}  [unresolved: timeout]" in text
    assert f"{LAW_KEY}  [unresolved: timeout]" in text
    assert "Citations unresolved: 2 (timeout: 2)" in text
    assert "No citations resolved" in text


@pytest.mark.asyncio
async def test_report_with_compliance_disabled_does_not_call_dpolens() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("network was used")

    report = build_session_report("sess-cited", [_event()])
    await attach_citations(
        report,
        [_event()],
        enabled=False,
        url="http://dpolens.test",
        token="dpol_test",
        token_env="DPOLENS_TOKEN",
        resolver=_resolver(handler),
    )
    text = format_human(report)
    assert "[unresolved: disabled]" in text
    assert "compliance.enabled is false" in text


def _event() -> AuditEvent:
    return AuditEvent(
        session_id="sess-cited",
        upstream="demo",
        direction="request",
        action="block",
        detectors=["pii.email"],
        rule="pii.email",
        cite=[EMAIL_KEY, LAW_KEY],
        ts=WHEN,
    )
