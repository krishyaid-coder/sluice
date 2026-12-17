"""Session workmap: ordered inspect steps for debugging, hashed only."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from sluice.audit.traffic import READ_NAMES, TrafficReport, build_traffic
from sluice.proxy.models import AuditEvent

_MAX_STEPS = 200


@dataclass
class MapStep:
    seq: int
    ts_label: str
    kind: str
    label: str
    upstream: str
    action: str
    direction: str
    hint: str | None = None
    detectors: list[str] = field(default_factory=list)
    rule: str | None = None


@dataclass
class Workmap:
    session_id: str
    steps: list[MapStep]
    traffic: TrafficReport
    marks: int
    truncated: bool = False


def _ts_label(ts: int | None) -> str:
    if not ts:
        return ""
    return datetime.fromtimestamp(ts / 1000, tz=UTC).strftime("%H:%M:%S")


def _kind(event: AuditEvent) -> str:
    if event.rpc_error or event.rule == "tool_error":
        return "error"
    if event.method == "initialize":
        return "handshake"
    if event.method == "tools/call":
        tool = event.tool or ""
        if tool in READ_NAMES:
            return "read"
        if event.rule == "memory_poison" or "memor" in tool.lower():
            return "memory"
        return "call"
    if event.direction == "response":
        return "response"
    return "inspect"


def _label(event: AuditEvent) -> str:
    if event.tool:
        return event.tool
    if event.method:
        return event.method
    return event.direction


def build_workmap(session_id: str, events: list[AuditEvent], marks: int) -> Workmap:
    traffic = build_traffic(events)
    trimmed = events[:_MAX_STEPS]
    steps: list[MapStep] = []
    prev_tool: str | None = None
    for i, event in enumerate(trimmed, start=1):
        hint = None
        if event.action == "block":
            hint = "blocked"
        elif event.rpc_error or event.rule == "tool_error":
            hint = "error"
        elif event.method == "tools/call" and event.tool and event.tool == prev_tool:
            hint = "retry"
        if event.method == "tools/call":
            prev_tool = event.tool
        else:
            prev_tool = None
        steps.append(
            MapStep(
                seq=i,
                ts_label=_ts_label(event.ts),
                kind=_kind(event),
                label=_label(event),
                upstream=event.upstream,
                action=event.action,
                direction=event.direction,
                hint=hint,
                detectors=list(event.detectors),
                rule=event.rule,
            )
        )

    if traffic.orphan_reads and steps:
        seen_write = False
        for step in reversed(steps):
            if step.kind not in {"read", "call", "memory"}:
                continue
            if step.kind in {"call", "memory"}:
                seen_write = True
            elif step.kind == "read" and not seen_write and step.hint is None:
                step.hint = "orphan read"

    return Workmap(
        session_id=session_id,
        steps=steps,
        traffic=traffic,
        marks=marks,
        truncated=len(events) > _MAX_STEPS,
    )
