from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import typer

from sluice.audit import build_audit_sink
from sluice.audit.report import (
    InvalidSessionId,
    SensitiveValue,
    SessionReport,
    build_session_report,
    report_to_json_dict,
    sqlite_sink,
    validate_session_id,
)
from sluice.compliance.citations import attach_citations
from sluice.compliance.resolver import token_from_env
from sluice.config.loader import find_config, load_config

FormatName = Literal["human", "markdown", "json"]

_LABEL_WIDTH = 22
_FOLLOW_LABEL_WIDTH = 9
_OUTCOME_VERB = {
    "block": "blocked",
    "redact": "redacted",
    "flag": "flagged",
}


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _format_duration(seconds: int) -> str:
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    parts: list[str] = []
    if hours:
        parts.append(f"{hours}h")
    if minutes or hours:
        parts.append(f"{minutes}m")
    parts.append(f"{secs}s")
    return " ".join(parts)


def _tool_label(upstream: str, tool: str | None) -> str:
    return f"{upstream}/{tool or '-'}"


def _clock(ts: str) -> str:
    dt = _parse_iso(ts)
    if not dt:
        return "--:--:--"
    return dt.strftime("%H:%M:%S")


def _header_times(report: SessionReport) -> str:
    start = _parse_iso(report.started_at)
    end = _parse_iso(report.ended_at)
    if not start or not end:
        return ""
    start_s = start.strftime("%Y-%m-%d %H:%M:%S")
    if start.date() == end.date():
        end_s = end.strftime("%H:%M:%S")
    else:
        end_s = end.strftime("%Y-%m-%d %H:%M:%S")
    duration = _format_duration(report.duration_seconds)
    upstreams = ", ".join(report.upstreams) if report.upstreams else "-"
    return f"{start_s} → {end_s}  ({duration})  •  upstreams: {upstreams}"


def _actions_phrase(report: SessionReport) -> str:
    counts = report.summary.actions
    parts = [f"{counts.blocked} blocked", f"{counts.redacted} redacted"]
    if counts.pseudonymized:
        parts.append(f"{counts.pseudonymized} pseudonymized")
    if counts.flagged:
        parts.append(f"{counts.flagged} flagged")
    parts.append(f"{counts.passed} passed")
    return ", ".join(parts)


def _outcome_line(item: SensitiveValue) -> str | None:
    if item.outcome is None:
        return "         no reuse observed"
    verb = _OUTCOME_VERB.get(item.outcome.action, item.outcome.action)
    label = item.outcome.action.upper()
    if item.outcome.action == "block":
        label = "BLOCKED"
    elif item.outcome.action == "redact":
        label = "REDACTED"
    elif item.outcome.action == "flag":
        label = "FLAGGED"
    rule = f" ({item.outcome.rule})" if item.outcome.rule else ""
    loc = _tool_label(item.outcome.attempted_at.upstream, item.outcome.attempted_at.tool)
    return (
        f"         {verb.ljust(_FOLLOW_LABEL_WIDTH)} "
        f"{_clock(item.outcome.attempted_at.ts)}  {loc}  →  {label}{rule}"
    )


def _verified_word(value: object) -> str:
    if value is True:
        return "yes"
    if value == "unverified":
        return "unverified"
    return "no"


def _adap_lines(report: SessionReport) -> list[str]:
    if not report.adap_events:
        return []
    lines = []
    for item in report.adap_events:
        lines.append(
            f"Receipt: {item.get('receipt_id')} "
            f"Principal: {item.get('principal_id')} "
            f"Agent: {item.get('agent_id')} "
            f"Verified: {_verified_word(item.get('verified'))}"
        )
    observed = len(report.adap_events)
    verified = sum(1 for item in report.adap_events if item.get("verified") is True)
    reasons: dict[str, int] = {}
    for item in report.adap_events:
        if item.get("verified") == "unverified":
            reason = str(item.get("verify_reason") or "unspecified")
            reasons[reason] = reasons.get(reason, 0) + 1
    unverified = sum(reasons.values())
    lines.append("")
    lines.append(f"ADAP receipts observed: {observed}")
    lines.append(f"ADAP verified: {verified} / {observed}")
    if unverified:
        detail = ", ".join(f"{name}: {count}" for name, count in sorted(reasons.items()))
        lines.append(f"ADAP unverified: {unverified} ({detail})")
    else:
        lines.append("ADAP unverified: 0")
    lines.append("")
    return lines


def format_human(report: SessionReport) -> str:
    if report.empty:
        return f"Session {report.session_id} has no events."

    lines = [
        f"Sluice session report — {report.session_id}",
        _header_times(report),
        "",
        "Summary",
        f"  {'Requests inspected'.ljust(_LABEL_WIDTH)}{report.summary.requests_inspected}",
        f"  {'Sensitive values seen'.ljust(_LABEL_WIDTH)}{report.summary.sensitive_values_seen}",
        f"  {'Actions taken'.ljust(_LABEL_WIDTH)}{_actions_phrase(report)}",
        "",
        "Traffic (counts, not usefulness)",
        f"  {'Tool calls'.ljust(_LABEL_WIDTH)}{report.traffic.tool_calls}",
        f"  {'Blocked by Sluice'.ljust(_LABEL_WIDTH)}{report.traffic.blocked}",
        f"  {'Tool errors'.ljust(_LABEL_WIDTH)}{report.traffic.tool_errors}",
        f"  {'Immediate retries'.ljust(_LABEL_WIDTH)}{report.traffic.retries}",
        f"  {'Orphan reads'.ljust(_LABEL_WIDTH)}{report.traffic.orphan_reads}",
        "",
    ]
    lines.extend(_adap_lines(report))

    if report.sensitive_values:
        lines.append("Sensitive values (hashes only)")
        for item in report.sensitive_values:
            shown = f"{item.hash_prefix}…"
            loc = _tool_label(item.first_seen.upstream, item.first_seen.tool)
            lines.append(
                f"  {shown.ljust(6)}  {'first seen'.ljust(_FOLLOW_LABEL_WIDTH)} "
                f"{_clock(item.first_seen.ts)}  {loc}"
            )
            follow = _outcome_line(item)
            if follow:
                lines.append(follow)
        lines.append("")
    else:
        lines.append("No sensitive values seen in this session.")
        lines.append("")

    if report.detectors_fired:
        lines.append("Detectors that fired")
        width = max(len(name) for name in report.detectors_fired)
        for name, count in report.detectors_fired.items():
            lines.append(f"  {name.ljust(width)}      {count}")
        lines.append("")
    else:
        lines.append("No detectors fired.")
        lines.append("")

    if report.injections_detected:
        lines.append(f"Injections detected: {report.injections_detected}")
    else:
        lines.append("No injections detected in this session.")
    _append_citations(lines, report)
    lines.append("")
    lines.append(f"Full detail: sluice logs --session {report.session_id}")
    return "\n".join(lines)


def format_markdown(report: SessionReport) -> str:
    if report.empty:
        return f"Session {report.session_id} has no events."

    lines = [
        f"## Sluice session report — {report.session_id}",
        "",
        _header_times(report),
        "",
        "### Summary",
        "",
        f"- Requests inspected: {report.summary.requests_inspected}",
        f"- Sensitive values seen: {report.summary.sensitive_values_seen}",
        f"- Actions taken: {_actions_phrase(report)}",
        f"- Tool calls: {report.traffic.tool_calls}",
        f"- Tool errors: {report.traffic.tool_errors}",
        f"- Immediate retries: {report.traffic.retries}",
        f"- Orphan reads: {report.traffic.orphan_reads}",
        "",
    ]
    lines.extend(_adap_lines(report))

    if report.sensitive_values:
        lines.append("### Sensitive values (hashes only)")
        lines.append("")
        for item in report.sensitive_values:
            loc = _tool_label(item.first_seen.upstream, item.first_seen.tool)
            lines.append(f"- `{item.hash_prefix}…`")
            lines.append(f"  - first seen {_clock(item.first_seen.ts)} {loc}")
            if item.outcome is None:
                lines.append("  - no reuse observed")
            else:
                verb = _OUTCOME_VERB.get(item.outcome.action, item.outcome.action)
                label = item.outcome.action.upper()
                if item.outcome.action == "block":
                    label = "BLOCKED"
                elif item.outcome.action == "redact":
                    label = "REDACTED"
                elif item.outcome.action == "flag":
                    label = "FLAGGED"
                rule = f" ({item.outcome.rule})" if item.outcome.rule else ""
                oloc = _tool_label(item.outcome.attempted_at.upstream, item.outcome.attempted_at.tool)
                lines.append(
                    f"  - {verb} {_clock(item.outcome.attempted_at.ts)} {oloc} → {label}{rule}"
                )
        lines.append("")
    else:
        lines.append("No sensitive values seen in this session.")
        lines.append("")

    if report.detectors_fired:
        lines.append("### Detectors that fired")
        lines.append("")
        lines.append("| Detector | Count |")
        lines.append("| --- | --- |")
        for name, count in report.detectors_fired.items():
            lines.append(f"| {name} | {count} |")
        lines.append("")
    else:
        lines.append("No detectors fired.")
        lines.append("")

    if report.injections_detected:
        lines.append(f"Injections detected: {report.injections_detected}")
    else:
        lines.append("No injections detected in this session.")
    _append_citations(lines, report, markdown=True)
    lines.append("")
    lines.append(f"Full detail: `sluice logs --session {report.session_id}`")
    return "\n".join(lines)


def format_json(reports: list[SessionReport], as_array: bool) -> str:
    payload: object
    if as_array:
        payload = [report_to_json_dict(r) for r in reports]
    elif reports:
        payload = report_to_json_dict(reports[0])
    else:
        payload = []
    return json.dumps(payload, indent=2)


def _append_citations(lines: list[str], report: SessionReport, *, markdown: bool = False) -> None:
    block = report.citation_report
    if block is None:
        return
    lines.append("")
    if block.auth_note:
        lines.append(block.auth_note)
        lines.append("")
    lines.append("### Citations" if markdown else "Citations")
    if markdown:
        lines.append("")
    for item in block.events:
        lines.append(f"  {item.action}: {item.rule}  (as of {item.as_of})")
        for line in item.lines:
            if line.text:
                version = f"  (version {line.version_label})" if line.version_label else ""
                lines.append(f"    {line.key}{version}")
                for paragraph in line.text.splitlines():
                    lines.append(f"      {paragraph}")
            else:
                lines.append(f"    {line.key}  [unresolved: {line.reason}]")
    lines.append("")
    total = block.resolved + block.unresolved
    lines.append(f"Citations resolved: {block.resolved} / {total}")
    if block.unresolved:
        reasons = ", ".join(f"{reason}: {count}" for reason, count in sorted(block.reasons.items()))
        lines.append(f"Citations unresolved: {block.unresolved} ({reasons})")
    if block.hint:
        lines.append(block.hint)


def render(reports: list[SessionReport], fmt: FormatName, as_array: bool) -> str:
    if fmt == "json":
        return format_json(reports, as_array=as_array)
    if not reports:
        return "No sessions."
    formatter = format_markdown if fmt == "markdown" else format_human
    return "\n\n".join(formatter(r) for r in reports)


def register(app: typer.Typer) -> None:
    app.command("report")(report_cmd)


def report_cmd(
    session: str | None = typer.Option(
        None, "--session", help="Specific session ID. Mutually exclusive with --last."
    ),
    last: int = typer.Option(1, "--last", help="N most recent sessions. Ignored if --session is set."),
    fmt: str = typer.Option("human", "--format", help="human, markdown, or json"),
    config: Path | None = typer.Option(None, "--config", help="Path to config.yaml"),
    log_level: str = typer.Option("info", "--log-level"),
) -> None:
    """Summarize what Sluice caught in one or more sessions."""
    del log_level  # accepted for CLI consistency with serve/stdio
    fmt_norm = fmt.strip().lower()
    if fmt_norm not in {"human", "markdown", "json"}:
        typer.echo(f"invalid format: {fmt}", err=True)
        raise typer.Exit(2)
    if session is None and last < 1:
        typer.echo("--last must be >= 1", err=True)
        raise typer.Exit(2)

    config_path = find_config(str(config) if config else None)
    try:
        cfg = load_config(config_path)
    except FileNotFoundError as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(1) from e
    except Exception as e:
        typer.echo(f"config error: {e}", err=True)
        raise typer.Exit(1) from e

    audit = build_audit_sink(cfg)
    sink = sqlite_sink(audit)
    if sink is None:
        typer.echo("No audit sink configured", err=True)
        raise typer.Exit(1)

    async def _one(session_id: str) -> SessionReport:
        session_id = validate_session_id(session_id)
        events = await sink.events_for_session(session_id)
        built = build_session_report(session_id, events)
        await attach_citations(
            built,
            events,
            enabled=cfg.compliance.enabled,
            url=cfg.compliance.dpolens_url,
            token=token_from_env(cfg.compliance.dpolens_token_env) if cfg.compliance.enabled else None,
            token_env=cfg.compliance.dpolens_token_env,
        )
        return built

    async def _run() -> list[SessionReport]:
        try:
            if session is not None:
                return [await _one(session)]
            ids = await sink.recent_session_ids(last)
            return [await _one(session_id) for session_id in ids]
        finally:
            await sink.close()
            if audit is not None:
                await audit.close()

    try:
        reports = asyncio.run(_run())
    except InvalidSessionId as e:
        typer.echo(str(e), err=True)
        raise typer.Exit(2) from e
    except (OSError, sqlite3.OperationalError) as e:
        typer.echo(f"audit database unreachable: {e}", err=True)
        raise typer.Exit(1) from e
    except Exception as e:
        typer.echo(f"query error: {e}", err=True)
        raise typer.Exit(2) from e

    as_array = session is None
    typer.echo(render(reports, fmt_norm, as_array=as_array))  # type: ignore[arg-type]
