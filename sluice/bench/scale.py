"""Scale latency: taint store size, body size, expand_text. Gates on p95."""

from __future__ import annotations

import argparse
import statistics
import time

from sluice.session.normalize import expand_text
from sluice.session.store import SessionStore

BUDGET_MS = {
    "taint_100_p95": 20.0,
    "taint_1000_p95": 40.0,
    "expand_50kb_p95": 25.0,
}


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(len(ordered) * 0.95) - 1
    return ordered[max(0, idx)]


def _time(fn, n: int = 25, warmup: int = 5) -> list[float]:
    for _ in range(warmup):
        fn()
    out: list[float] = []
    for _ in range(n):
        start = time.perf_counter_ns()
        fn()
        out.append((time.perf_counter_ns() - start) / 1_000_000)
    return out


def _haystack(size: int) -> str:
    chunk = "lorem ipsum dolor sit amet "
    return (chunk * (size // len(chunk) + 1))[:size]


def run_scale() -> dict[str, float]:
    hay = _haystack(2000)
    results: dict[str, float] = {}
    for nmarks, key in ((100, "taint_100"), (1000, "taint_1000")):
        store = SessionStore(min_length=12, max_marks=10000)
        for i in range(nmarks):
            store.mark("sess", f"MARK{i:05d}-unique-token-value")
        samples = _time(lambda: store.check("sess", hay))
        results[f"{key}_p50"] = statistics.median(samples)
        results[f"{key}_p95"] = _p95(samples)

    blob = _haystack(50_000)
    samples = _time(lambda: expand_text(blob, depth=2), n=15, warmup=3)
    results["expand_50kb_p50"] = statistics.median(samples)
    results["expand_50kb_p95"] = _p95(samples)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Sluice scale latency benchmark")
    parser.add_argument("--budget", action="store_true")
    args = parser.parse_args()
    results = run_scale()
    print("Sluice scale latency (ms)")
    print(f"  taint 100 marks  p50={results['taint_100_p50']:.2f}  p95={results['taint_100_p95']:.2f}")
    print(f"  taint 1000 marks p50={results['taint_1000_p50']:.2f}  p95={results['taint_1000_p95']:.2f}")
    print(f"  expand 50KB      p50={results['expand_50kb_p50']:.2f}  p95={results['expand_50kb_p95']:.2f}")
    if args.budget:
        failed = []
        for key, limit in BUDGET_MS.items():
            if results[key] > limit:
                failed.append(f"{key} {results[key]:.2f}ms > {limit}ms")
        if failed:
            raise SystemExit("budget exceeded: " + "; ".join(failed))


if __name__ == "__main__":
    main()
