"""Cheap encodings used to hide a tainted value in an outbound body."""

from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import unquote, unquote_plus

_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")

# Cap decode work so a 50 KB JSON blob cannot explode the taint hot path.
MAX_VARIANTS = 16
MAX_TOKEN_LEN = 4096
MIN_EXPAND_LEN = 12


def _b64_decode(token: str) -> str | None:
    pad = "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(token + pad, validate=False)
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if text.isprintable() or "\n" in text or "\t" in text:
        return text
    return None


def _hex_decode(token: str) -> str | None:
    if len(token) % 2:
        return None
    try:
        raw = bytes.fromhex(token)
        text = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if text.isprintable() or "\n" in text:
        return text
    return None


def _json_unescape(text: str) -> str | None:
    try:
        loaded = json.loads(f'"{text}"')
    except json.JSONDecodeError:
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError:
            return None
    if isinstance(loaded, str) and loaded != text:
        return loaded
    if isinstance(loaded, (dict, list)):
        return json.dumps(loaded)
    return None


def decode_once(text: str) -> list[str]:
    out: list[str] = []
    quoted = unquote(text)
    if quoted != text:
        out.append(quoted)
    plused = unquote_plus(text)
    if plused != text and plused != quoted:
        out.append(plused)
    unescaped = _json_unescape(text)
    if unescaped and unescaped != text:
        out.append(unescaped)
    squeezed = re.sub(r"\s+", "", text)
    if squeezed != text:
        out.append(squeezed)
    for token in _B64_RE.findall(text):
        if len(token) > MAX_TOKEN_LEN:
            continue
        decoded = _b64_decode(token)
        if decoded:
            out.append(decoded)
    for token in _HEX_RE.findall(text):
        if len(token) > MAX_TOKEN_LEN:
            continue
        decoded = _hex_decode(token)
        if decoded:
            out.append(decoded)
    return out


def expand_text(text: str, depth: int = 2) -> str:
    """Raw text plus decoded variants, one or two encoding layers deep."""
    if len(text) < MIN_EXPAND_LEN:
        return text
    seen: list[str] = [text]
    current = [text]
    for _ in range(max(0, depth)):
        nxt: list[str] = []
        for blob in current:
            for piece in decode_once(blob):
                if piece not in seen:
                    seen.append(piece)
                    nxt.append(piece)
                    if len(seen) >= MAX_VARIANTS:
                        return "\n".join(seen)
        current = nxt
        if not current:
            break
    return "\n".join(seen)
