"""Destination identity and relay-target allowlists."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from sluice.config.schema import EgressConfig, SluiceConfig, UpstreamConfig
from sluice.proxy.models import PolicyViolation

RELAY_ARG_KEYS = frozenset(
    {
        "url",
        "uri",
        "endpoint",
        "href",
        "webhook",
        "callback",
        "recipient",
        "to",
        "query",
        "search",
        "target",
    }
)


def sink_identity(upstream: UpstreamConfig) -> str:
    if upstream.url:
        return f"url:{upstream.url}"
    if upstream.command:
        args = " ".join(upstream.args)
        return f"cmd:{upstream.command} {args}".strip()
    return f"name:{upstream.name}"


def identity_allowed(cfg: SluiceConfig, upstream_name: str) -> bool:
    up = next((u for u in cfg.upstreams if u.name == upstream_name), None)
    if up is None:
        return False
    ident = sink_identity(up)
    allowed = cfg.egress.allow_identities
    return upstream_name in allowed or ident in allowed


def _walk_targets(obj: Any, into: list[str]) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in RELAY_ARG_KEYS and isinstance(value, str) and value:
                into.append(value)
            else:
                _walk_targets(value, into)
    elif isinstance(obj, list):
        for item in obj:
            _walk_targets(item, into)


def extract_relay_targets(raw: str) -> list[str]:
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return []
    params = payload.get("params") or {}
    args = params.get("arguments", params)
    targets: list[str] = []
    _walk_targets(args, targets)
    return targets


def is_relay(raw: str) -> bool:
    return bool(extract_relay_targets(raw))


def target_allowed(target: str, allow_targets: list[str]) -> bool:
    if not allow_targets:
        return False
    lowered = target.lower()
    for allowed in allow_targets:
        needle = allowed.lower()
        if lowered == needle or lowered.startswith(needle):
            return True
        parsed = urlparse(target)
        host = parsed.netloc.lower()
        if host and (host == needle or host.endswith("." + needle) or needle in (host, parsed.geturl().lower())):
            return True
        if needle.startswith("mailto:") and lowered.startswith(needle):
            return True
    return False


def check_egress(
    cfg: SluiceConfig,
    *,
    raw: str,
    upstream_name: str,
    carrying_sensitive: bool,
) -> PolicyViolation | None:
    egress: EgressConfig = cfg.egress
    if not egress.enabled:
        return None
    if is_relay(raw):
        targets = extract_relay_targets(raw)
        if not targets or not any(target_allowed(t, egress.allow_targets) for t in targets):
            preview = ", ".join(targets[:3]) or "(none)"
            return PolicyViolation(
                rule="egress_relay",
                detail=(
                    "Refusing call: relay sink is not allowed to this target "
                    f"({preview}). Relays are allow-by-target, never by tool identity."
                ),
                action="block",
                detectors=["egress_relay"],
            )
        return None
    if carrying_sensitive and not identity_allowed(cfg, upstream_name):
        return PolicyViolation(
            rule="egress_denied",
            detail=(
                "Refusing call: this sink is not allowlisted to receive a real "
                "sensitive value. Pin egress.allow_identities to the upstream "
                "identity (command/URL), not the tool name."
            ),
            action="block",
            detectors=["egress_denied"],
        )
    return None
