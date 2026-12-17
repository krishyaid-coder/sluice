"""Call counts and cheap reuse heuristics. Not a usefulness score."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from sluice.proxy.models import AuditEvent


@dataclass
class ToolRow:
    tool: str
    calls: int
    blocked: int
    tool_errors: int
    retries: int


@dataclass
class TrafficReport:
    requests: int = 0
    tool_calls: int = 0
    blocked: int = 0
    tool_errors: int = 0
    passed: int = 0
    by_method: dict[str, int] = field(default_factory=dict)
    by_upstream: dict[str, int] = field(default_factory=dict)
    by_tool: list[ToolRow] = field(default_factory=list)
    retries: int = 0
    orphan_reads: int = 0


_READ_NAMES = frozenset(
    {
        "read_file",
        "read_text_file",
        "read_media_file",
        "read_multiple_files",
        "get_file_contents",
        "get_file",
        "search_nodes",
        "open_nodes",
    }
)


def _is_rpc_error(event: AuditEvent) -> bool:
    if event.rpc_error:
        return True
    return event.rule == "tool_error"


def build_traffic(events: list[AuditEvent]) -> TrafficReport:
    requests = [e for e in events if e.direction == "request"]
    methods: Counter[str] = Counter()
    upstreams: Counter[str] = Counter()
    tool_calls: Counter[str] = Counter()
    tool_blocked: Counter[str] = Counter()
    tool_err: Counter[str] = Counter()
    tool_retry: Counter[str] = Counter()

    blocked = 0
    errors = 0
    passed = 0
    retries = 0
    prev_key: tuple[str, str | None] | None = None

    for event in requests:
        methods[event.method or "-"] += 1
        upstreams[event.upstream] += 1
        if event.action == "block":
            blocked += 1
        elif event.action == "pass":
            passed += 1
        if event.method == "tools/call":
            name = event.tool or "-"
            tool_calls[name] += 1
            if event.action == "block":
                tool_blocked[name] += 1
            key = (event.upstream, event.tool)
            if prev_key == key:
                retries += 1
                tool_retry[name] += 1
            prev_key = key
        else:
            prev_key = None

    for event in events:
        if event.direction == "response" and _is_rpc_error(event):
            errors += 1
            tool_err[event.tool or "-"] += 1

    read_tools = [e.tool for e in requests if e.method == "tools/call" and e.tool in _READ_NAMES]
    later_tools = {
        e.tool
        for e in requests
        if e.method == "tools/call" and e.tool and e.tool not in _READ_NAMES
    }
    orphan = 0
    if read_tools and not later_tools:
        orphan = len(read_tools)
    elif read_tools:
        # A read with no later non-read call in the remainder of the session.
        seen_write = False
        for event in reversed(requests):
            if event.method != "tools/call":
                continue
            if event.tool and event.tool not in _READ_NAMES:
                seen_write = True
            elif event.tool in _READ_NAMES and not seen_write:
                orphan += 1

    rows = []
    for name, count in tool_calls.most_common():
        rows.append(
            ToolRow(
                tool=name,
                calls=count,
                blocked=tool_blocked.get(name, 0),
                tool_errors=tool_err.get(name, 0),
                retries=tool_retry.get(name, 0),
            )
        )

    return TrafficReport(
        requests=len(requests),
        tool_calls=sum(tool_calls.values()),
        blocked=blocked,
        tool_errors=errors,
        passed=passed,
        by_method=dict(methods),
        by_upstream=dict(upstreams),
        by_tool=rows,
        retries=retries,
        orphan_reads=orphan,
    )
