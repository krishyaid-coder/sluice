from __future__ import annotations

import asyncio

from sluice.bench.corpus import CASES
from sluice.bench.efficacy import run_efficacy


def test_corpus_has_each_family():
    families = {c.family for c in CASES}
    for needed in ("first_seen", "leak", "encoding", "split", "paraphrase", "benign", "relay"):
        assert needed in families
    assert any(c.expect == "miss" for c in CASES)
    assert any(c.expect == "catch" for c in CASES)
    assert any(c.expect == "allow" for c in CASES)


def test_efficacy_budget():
    summary = asyncio.run(run_efficacy(quiet=True))
    assert summary.catch_n >= 12
    assert summary.allow_n >= 6
    assert summary.failures == [], [f"{r.case.id}: {r.detail}" for r in summary.failures]
    assert summary.tpr == 1.0
    assert summary.fpr == 0.0
    assert summary.miss_caught == 0
