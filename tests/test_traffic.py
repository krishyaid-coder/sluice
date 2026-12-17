from sluice.audit.report import build_session_report
from sluice.audit.traffic import build_traffic
from sluice.proxy.models import AuditEvent


def _ev(**kwargs) -> AuditEvent:
    base = dict(
        session_id="s1",
        upstream="fs",
        direction="request",
        method="tools/call",
        tool="read_file",
        action="pass",
        ts=1,
    )
    base.update(kwargs)
    return AuditEvent(**base)


def test_retry_and_orphan_counts():
    events = [
        _ev(ts=1, tool="read_file"),
        _ev(ts=2, tool="read_file"),
        _ev(ts=3, tool="read_file"),
    ]
    traffic = build_traffic(events)
    assert traffic.tool_calls == 3
    assert traffic.retries == 2
    assert traffic.orphan_reads == 3


def test_write_after_read_is_not_all_orphans():
    events = [
        _ev(ts=1, tool="read_file"),
        _ev(ts=2, tool="write_file"),
    ]
    traffic = build_traffic(events)
    assert traffic.orphan_reads == 0


def test_report_includes_traffic_json():
    events = [_ev(ts=1, tool="read_file"), _ev(ts=2, action="block", tool="send_email")]
    report = build_session_report("s1", events)
    assert report.traffic.tool_calls == 2
    assert report.traffic.blocked == 1
