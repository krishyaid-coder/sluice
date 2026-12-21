from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class CitationLine:
    key: str
    text: str | None
    reason: str | None
    version_label: str | None = None
    where: str | None = None
    in_force: bool = True
    in_force_from: str | None = None


@dataclass
class CitationEvent:
    action: str
    rule: str
    as_of: str
    lines: list[CitationLine] = field(default_factory=list)


@dataclass
class CitationReport:
    events: list[CitationEvent]
    resolved: int
    unresolved: int
    reasons: dict[str, int]
    auth_note: str | None = None
    hint: str | None = None
