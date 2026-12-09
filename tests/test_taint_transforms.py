from __future__ import annotations

import base64
import json
from urllib.parse import quote

import pytest

from sluice.config.schema import TaintConfig
from sluice.session import taint

SECRET = "AKIAIOSFODNN7EXAMPLE"


@pytest.fixture(autouse=True)
def _taint():
    taint.clear()
    taint.configure(TaintConfig(enabled=True, min_length=8, max_marks=4, min_chunk_length=8, partial_length=8))
    yield
    taint.clear()


def test_exact_still_matches():
    taint.mark("s", SECRET)
    assert taint.check("s", json.dumps({"body": SECRET})) == SECRET


def test_base64_variant():
    taint.mark("s", SECRET)
    encoded = base64.b64encode(SECRET.encode()).decode()
    assert taint.check("s", json.dumps({"body": encoded})) == SECRET


def test_url_encoded_variant():
    taint.mark("s", "secret value/plus12")
    encoded = quote("secret value/plus12", safe="")
    assert encoded != "secret value/plus12"
    assert taint.check("s", json.dumps({"body": encoded})) == "secret value/plus12"


def test_nested_base64():
    taint.mark("s", SECRET)
    inner = base64.b64encode(SECRET.encode()).decode()
    outer = base64.b64encode(inner.encode()).decode()
    assert taint.check("s", json.dumps({"blob": outer})) == SECRET


def test_line_wrapped():
    taint.mark("s", SECRET)
    wrapped = SECRET[:10] + "\n" + SECRET[10:]
    assert taint.check("s", wrapped) == SECRET


def test_in_call_split_two_fields():
    taint.mark("s", SECRET)
    body = json.dumps({"a": SECRET[:12], "b": SECRET[12:]})
    assert SECRET not in body
    assert taint.check("s", body) == SECRET


def test_short_common_chunk_does_not_fire():
    taint.mark("s", SECRET)
    assert taint.check("s", json.dumps({"note": "AKIA"})) is None


def test_clean_body_passes():
    taint.mark("s", SECRET)
    assert taint.check("s", json.dumps({"body": "hello, thanks"})) is None


def test_lru_evicts_oldest_unless_rehit():
    taint.configure(TaintConfig(enabled=True, min_length=8, max_marks=2))
    taint.mark("s", "value-aaaaaaa")
    taint.mark("s", "value-bbbbbbb")
    assert taint.check("s", "value-aaaaaaa") == "value-aaaaaaa"
    taint.mark("s", "value-ccccccc")
    assert taint.check("s", "value-bbbbbbb") is None
    assert taint.check("s", "value-aaaaaaa") == "value-aaaaaaa"
    assert taint.check("s", "value-ccccccc") == "value-ccccccc"


def test_error_message_body_is_inspected():
    taint.mark("s", SECRET)
    err = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": f"token {SECRET} invalid"}}
    )
    assert taint.check("s", err) == SECRET
