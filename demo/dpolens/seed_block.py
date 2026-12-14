"""Write one email block into the demo audit database.

Run from the Sluice repository root:

    python demo/dpolens/seed_block.py
    sluice report --session demo-email --config demo/dpolens/config.yaml
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
sys.path.insert(0, str(REPO))

from sluice.audit.sqlite import SqliteSink  # noqa: E402
from sluice.config.loader import load_config  # noqa: E402
from sluice.config.schema import SqliteAuditConfig  # noqa: E402
from sluice.detectors.base import ScanContext  # noqa: E402
from sluice.policy.engine import bootstrap_detectors, evaluate  # noqa: E402
from sluice.proxy.models import AuditEvent  # noqa: E402

SESSION = "demo-email"


async def main() -> None:
    bootstrap_detectors()
    cfg = load_config(ROOT / "config.yaml", write_migration=False)
    raw = (ROOT / "seed.json").read_text(encoding="utf-8")
    _body, violation, _hits = evaluate(
        raw,
        ScanContext("request", "tools/call", "send_message", "demo", SESSION),
        cfg,
    )
    if violation is None or violation.action != "block":
        raise SystemExit("seed message did not produce an email block")

    db_path = Path(cfg.audit.sqlite.path)
    if not db_path.is_absolute():
        db_path = Path.cwd() / db_path
    if db_path.exists():
        db_path.unlink()
    sink = SqliteSink(SqliteAuditConfig(path=str(db_path), retention_days=cfg.audit.sqlite.retention_days))
    await sink.write(
        AuditEvent(
            session_id=SESSION,
            upstream="demo",
            direction="request",
            method="tools/call",
            tool="send_message",
            action=violation.action,
            detectors=list(violation.detectors),
            rule=violation.rule,
            cite=list(violation.cite) or None,
        )
    )
    await sink.close()
    print(f"session: {SESSION}")
    print(f"audit:   {db_path}")
    print(f"cite:    {violation.cite}")


if __name__ == "__main__":
    asyncio.run(main())
