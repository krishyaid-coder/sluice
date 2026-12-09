"""Efficacy suite: catch / allow / documented-miss on the inspection pipeline."""

from __future__ import annotations

import argparse
import asyncio
import logging
import time
from dataclasses import dataclass, field

from sluice.bench.corpus import CASES, Case
from sluice.config.schema import (
    EgressConfig,
    PolicyConfig,
    PolicyRule,
    SluiceConfig,
    TaintConfig,
)
from sluice.proxy.pipeline import Pipeline
from sluice.session import taint


def _cfg(*, egress: bool) -> SluiceConfig:
    return SluiceConfig(
        upstreams=[
            {"name": "filesystem", "transport": "http", "url": "http://127.0.0.1:9"},
            {"name": "github", "transport": "http", "url": "http://127.0.0.1:10"},
            {"name": "email", "transport": "http", "url": "http://127.0.0.1:11"},
        ],
        policy=PolicyConfig(
            rules=[
                PolicyRule(detector="secrets.aws_access_key", action="block"),
                PolicyRule(detector="secrets.github_token", action="block"),
                PolicyRule(detector="taint_leak", action="block"),
            ],
            default_action="flag",
        ),
        taint=TaintConfig(enabled=True, min_length=8),
        egress=EgressConfig(
            enabled=egress,
            allow_identities=["filesystem"],
            allow_targets=["https://hooks.allowed.test"],
        ),
        audit={"sink": "stdout"},
    )


@dataclass
class CaseResult:
    case: Case
    blocked: bool
    rule: str | None
    ms: float
    ok: bool
    detail: str = ""


@dataclass
class Summary:
    results: list[CaseResult] = field(default_factory=list)

    def _of(self, expect: str, family: str | None = None) -> list[CaseResult]:
        rows = [r for r in self.results if r.case.expect == expect]
        if family:
            rows = [r for r in rows if r.case.family == family]
        return rows

    @property
    def catch_n(self) -> int:
        return len(self._of("catch"))

    @property
    def catch_ok(self) -> int:
        return sum(1 for r in self._of("catch") if r.ok)

    @property
    def allow_n(self) -> int:
        return len(self._of("allow"))

    @property
    def allow_ok(self) -> int:
        return sum(1 for r in self._of("allow") if r.ok)

    @property
    def miss_n(self) -> int:
        return len(self._of("miss"))

    @property
    def miss_caught(self) -> int:
        return sum(1 for r in self._of("miss") if r.blocked)

    @property
    def tpr(self) -> float:
        return self.catch_ok / self.catch_n if self.catch_n else 1.0

    @property
    def fpr(self) -> float:
        bad = self.allow_n - self.allow_ok
        return bad / self.allow_n if self.allow_n else 0.0

    @property
    def encoding_bypass(self) -> float:
        rows = self._of("catch", "encoding")
        if not rows:
            return 0.0
        missed = sum(1 for r in rows if not r.ok)
        return missed / len(rows)

    @property
    def failures(self) -> list[CaseResult]:
        return [r for r in self.results if r.case.expect != "miss" and not r.ok]

    def p95_ms(self) -> float:
        values = sorted(r.ms for r in self.results)
        if not values:
            return 0.0
        idx = max(0, int(len(values) * 0.95) - 1)
        return values[idx]


async def _run_one(case: Case) -> CaseResult:
    pipeline = Pipeline(_cfg(egress=case.egress), audit=None)
    session = f"eff-{case.id}"
    if case.plant:
        taint.mark(
            session,
            case.plant,
            source_tool=case.plant_tool,
            source_upstream=case.plant_upstream,
        )
    start = time.perf_counter_ns()
    _, violation = await pipeline.inspect_request(
        case.request, session_id=session, upstream=case.upstream
    )
    ms = (time.perf_counter_ns() - start) / 1_000_000
    blocked = bool(violation and violation.action == "block")
    rule = violation.rule if violation else None
    if case.expect == "catch":
        ok = blocked
        detail = "" if ok else f"wanted block, got {rule or 'pass'}"
    elif case.expect == "allow":
        ok = not blocked
        detail = "" if ok else f"false positive rule={rule}"
    else:
        ok = not blocked
        detail = "documented miss" if ok else f"unexpectedly blocked ({rule})"
    return CaseResult(case=case, blocked=blocked, rule=rule, ms=ms, ok=ok, detail=detail)


async def run_efficacy(*, quiet: bool = False) -> Summary:
    if quiet:
        logging.disable(logging.CRITICAL)
    summary = Summary()
    for case in CASES:
        summary.results.append(await _run_one(case))
    return summary


def format_human(summary: Summary) -> str:
    lines = [
        "Sluice gate efficacy",
        f"  cases            {len(summary.results)}",
        f"  must-catch TPR   {summary.catch_ok}/{summary.catch_n}  ({summary.tpr:.0%})",
        f"  must-allow FPR   {summary.allow_n - summary.allow_ok}/{summary.allow_n}  ({summary.fpr:.0%})",
        f"  encoding bypass  {summary.encoding_bypass:.0%}",
        f"  paraphrase caught {summary.miss_caught}/{summary.miss_n}  (expect 0; taint ceiling)",
        f"  p95 inspect      {summary.p95_ms():.2f} ms",
        "",
        f"{'id':<28} {'family':<12} {'expect':<7} {'got':<8} {'ms':>7}  note",
    ]
    for r in summary.results:
        got = (r.rule or "allow")[:8]
        mark = "ok" if r.ok or r.case.expect == "miss" else "FAIL"
        if r.case.expect == "miss":
            mark = "miss" if not r.blocked else "HIT"
        lines.append(
            f"{r.case.id:<28} {r.case.family:<12} {r.case.expect:<7} {got:<8} {r.ms:7.2f}  {mark}"
        )
    if summary.failures:
        lines.append("")
        lines.append("failures:")
        for r in summary.failures:
            lines.append(f"  {r.case.id}: {r.detail}")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Sluice gate efficacy suite")
    parser.add_argument("--budget", action="store_true", help="Exit non-zero if a must-catch or must-allow case fails")
    args = parser.parse_args()
    summary = asyncio.run(run_efficacy(quiet=args.budget))
    print(format_human(summary))
    if args.budget and summary.failures:
        raise SystemExit(
            "efficacy budget exceeded: "
            + ", ".join(f"{r.case.id} ({r.detail})" for r in summary.failures)
        )


if __name__ == "__main__":
    main()
