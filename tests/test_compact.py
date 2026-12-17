from sluice.config.schema import TaintConfig
from sluice.session import taint
from sluice.session.compact import compact_text, marker_for

SECRET = "AKIAIOSFODNN7EXAMPLE"


def setup_function() -> None:
    taint.clear()
    taint.configure(TaintConfig(enabled=True, min_length=8))


def test_compact_replaces_and_keeps_marker_tainted():
    taint.mark("s", SECRET)
    body, n = compact_text("s", f"notes: {SECRET} and more")
    assert n == 1
    assert SECRET not in body
    token = marker_for(SECRET)
    assert token in body
    assert taint.check("s", f"email {token}") == token
