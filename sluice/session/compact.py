"""Replace remembered secrets with stable markers before a summarizer runs."""

from __future__ import annotations

from sluice.session import taint
from sluice.session.provenance import value_hash

MARKER_PREFIX = "SLUICE_TAINT_"


def marker_for(value: str) -> str:
    return f"{MARKER_PREFIX}{value_hash(value)[:8].upper()}"


def compact_text(session_id: str, text: str) -> tuple[str, int]:
    """Redact tainted spans and remember the markers as aliases.

    The summarizer never sees the real secret. Later tool calls that copy a
    marker still hit taint_leak.
    """
    marks = taint.list_marks(session_id)
    if not marks:
        return text, 0
    ordered = sorted(
        (m.value for m in marks if m.value),
        key=len,
        reverse=True,
    )
    body = text
    replaced = 0
    for value in ordered:
        if value not in body:
            continue
        token = marker_for(value)
        body = body.replace(value, token)
        taint.mark(session_id, token, source_method="compact")
        replaced += 1
    return body, replaced
