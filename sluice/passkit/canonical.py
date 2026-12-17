"""Deterministic JSON for receipts. Integers, strings, lists, objects, bools, null.

Key order is sorted. No insignificant whitespace. UTF-8. Floats are rejected so
the encoder never has to pick a number format.
"""

from __future__ import annotations

import json
from typing import Any


def dumps(obj: Any) -> bytes:
    return _encode(obj).encode("utf-8")


def _encode(obj: Any) -> str:
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False)
    if isinstance(obj, list):
        return "[" + ",".join(_encode(x) for x in obj) + "]"
    if isinstance(obj, dict):
        parts = []
        for key in sorted(obj.keys()):
            if not isinstance(key, str):
                raise TypeError("object keys must be strings")
            parts.append(json.dumps(key, ensure_ascii=False) + ":" + _encode(obj[key]))
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"cannot canonicalize {type(obj).__name__}")
