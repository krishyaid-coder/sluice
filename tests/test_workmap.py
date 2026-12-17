from sluice.dashboard.workmap import build_workmap
from sluice.proxy.models import AuditEvent


def test_workmap_orders_and_tags_retry_and_block():
    events = [
        AuditEvent(
            session_id="s1",
            upstream="fs",
            direction="request",
            method="tools/call",
            tool="read_file",
            action="pass",
            ts=1_000,
        ),
        AuditEvent(
            session_id="s1",
            upstream="fs",
            direction="request",
            method="tools/call",
            tool="read_file",
            action="pass",
            ts=2_000,
        ),
        AuditEvent(
            session_id="s1",
            upstream="mail",
            direction="request",
            method="tools/call",
            tool="send_email",
            action="block",
            detectors=["taint"],
            rule="taint_egress",
            ts=3_000,
        ),
    ]
    wm = build_workmap("s1", events, marks=1)
    assert [s.label for s in wm.steps] == ["read_file", "read_file", "send_email"]
    assert wm.steps[0].kind == "read"
    assert wm.steps[1].hint == "retry"
    assert wm.steps[2].hint == "blocked"
    assert wm.marks == 1
    assert wm.traffic.retries == 1
