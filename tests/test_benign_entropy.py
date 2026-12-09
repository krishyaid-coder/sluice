from __future__ import annotations

from sluice.audit import benign
from sluice.detectors.base import ScanContext
from sluice.detectors.secrets import SecretsDetector
from sluice.session.provenance import value_hash

NOISY = "aB3dE9fG2hJ5kL8mN1pQ4rS7tU0vW"


def test_entropy_suppressed_after_benign_hash(tmp_path):
    db = tmp_path / "audit.db"
    benign.configure(db)
    det = SecretsDetector()
    ctx = ScanContext("request", "tools/call", "x", "test")
    hits = det.scan(f"id {NOISY}", ctx)
    entropy = [h for h in hits if h.detector_id == "secrets.high_entropy_string"]
    assert entropy
    benign.add_hashes([value_hash(NOISY)])
    hits2 = det.scan(f"id {NOISY}", ctx)
    assert not any(h.detector_id == "secrets.high_entropy_string" for h in hits2)
    prefixes = [h[:8] for h, _ in benign.list_entries()]
    assert value_hash(NOISY)[:8] in prefixes
    assert NOISY not in str(benign.list_entries())
