from __future__ import annotations

from datetime import UTC, date, datetime

from sluice.audit.report import SessionReport
from sluice.compliance.resolver import ClauseResolver, ResolvedClause, Unresolved
from sluice.compliance.view import CitationEvent, CitationLine, CitationReport
from sluice.proxy.models import AuditEvent

_ACTION = {
    "block": "blocked",
    "redact": "redacted",
    "flag": "flagged",
    "pseudonymize": "pseudonymized",
    "pass": "passed",
}


def block_date(ts_ms: int | None) -> date | None:
    if ts_ms is None:
        return None
    return datetime.fromtimestamp(ts_ms / 1000, tz=UTC).date()


async def attach_citations(
    report: SessionReport,
    events: list[AuditEvent],
    *,
    enabled: bool,
    url: str,
    token: str | None,
    token_env: str,
    resolver: ClauseResolver | None = None,
) -> None:
    """Fill ``report.citation_report``. No network calls when compliance is off or the token is missing."""
    cited = [event for event in events if event.cite]
    if not cited:
        return

    lines_by_event: list[tuple[AuditEvent, date | None, list[tuple[str, ResolvedClause | Unresolved]]]] = []
    lookups: list[tuple[str, date]] = []
    for event in cited:
        as_of = block_date(event.ts)
        pairs: list[tuple[str, ResolvedClause | Unresolved]] = []
        for key in event.cite or []:
            if as_of is None:
                pairs.append((key, Unresolved(key, "error")))
            else:
                lookups.append((key, as_of))
                pairs.append((key, Unresolved(key, "error")))
        lines_by_event.append((event, as_of, pairs))

    resolved_by: dict[tuple[str, date], ResolvedClause | Unresolved] = {}
    auth_failed = False
    if not enabled:
        for key, as_of in lookups:
            resolved_by[(key, as_of)] = Unresolved(key, "disabled")
    elif not token:
        for key, as_of in lookups:
            resolved_by[(key, as_of)] = Unresolved(key, "missing_token")
    else:
        active = resolver or ClauseResolver(url, token)
        fetched = await active.resolve_all(lookups)
        for pair, found in zip(lookups, fetched, strict=True):
            resolved_by[pair] = found
        auth_failed = active.auth_failed

    view_events: list[CitationEvent] = []
    resolved_count = 0
    unresolved_count = 0
    reasons: dict[str, int] = {}
    for event, as_of, pairs in lines_by_event:
        lines: list[CitationLine] = []
        for key, placeholder in pairs:
            found: ResolvedClause | Unresolved
            if as_of is None:
                found = placeholder
            else:
                found = resolved_by[(key, as_of)]
            if isinstance(found, ResolvedClause):
                resolved_count += 1
                lines.append(
                    CitationLine(
                        key=key,
                        text=found.text,
                        reason=None,
                        version_label=found.version_label,
                        where=found.where,
                        in_force=found.in_force,
                        in_force_from=found.in_force_from,
                    )
                )
            else:
                unresolved_count += 1
                reasons[found.reason] = reasons.get(found.reason, 0) + 1
                lines.append(CitationLine(key=key, text=None, reason=found.reason))
        rule = event.rule or (event.detectors[0] if event.detectors else "-")
        view_events.append(
            CitationEvent(
                action=_ACTION.get(event.action, event.action),
                rule=rule,
                as_of=as_of.isoformat() if as_of else "unknown date",
                lines=lines,
            )
        )

    total = resolved_count + unresolved_count
    hint = None
    auth_note = None
    if auth_failed:
        auth_note = f"DPOLens refused the token in {token_env}."
    if reasons.get("law_not_selected"):
        hint = (
            "A cited law is not selected on this DPOLens instance, or no law has been chosen yet."
        )
    elif reasons.get("rate_limited"):
        hint = (
            "DPOLens rate-limited this report. Retry, or raise the instance setting "
            "rate_limit_per_minute."
        )
    elif total and unresolved_count == total:
        if not enabled:
            hint = "Citations were not fetched because compliance.enabled is false."
        else:
            hint = (
                f"No citations resolved. Check {token_env} and compliance.dpolens_url ({url})."
            )
    report.citation_report = CitationReport(
        events=view_events,
        resolved=resolved_count,
        unresolved=unresolved_count,
        reasons=reasons,
        auth_note=auth_note,
        hint=hint,
    )
