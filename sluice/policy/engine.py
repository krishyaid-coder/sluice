from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import TYPE_CHECKING

import structlog

from sluice.config.schema import SluiceConfig
from sluice.detectors import (
    pii,  # noqa: F401 — register detector
    prompt_injection,  # noqa: F401 — register detector
    secrets,  # noqa: F401 — register detector
    supply_chain,  # noqa: F401 — register detector
    tool_poisoning,  # noqa: F401 — register detector
)
from sluice.detectors.base import (
    Hit,
    ScanContext,
    get_registry,
    load_entry_point_detectors,
    scan_all,
)
from sluice.proxy.models import PolicyViolation
from sluice.session import pseudonym as pseudonym_session

if TYPE_CHECKING:
    from sluice.adap.context import AdapContext

log = structlog.get_logger()


@dataclass(frozen=True)
class ResolvedAction:
    action: str
    rule_detector: str
    preset_source: str | None
    hits: list[Hit]
    cite: tuple[str, ...] = ()


def _enabled_categories(cfg: SluiceConfig) -> set[str]:
    enabled: set[str] = set()
    if cfg.detectors.secrets.enabled:
        enabled.add("secrets")
    if cfg.detectors.pii.enabled:
        enabled.add("pii")
    if cfg.detectors.tool_poisoning.enabled:
        enabled.add("tool_poisoning")
    if cfg.detectors.prompt_injection.enabled:
        enabled.add("prompt_injection")
    if cfg.detectors.supply_chain.enabled:
        enabled.add("supply_chain")
    return enabled


def _filter_hits(hits: list[Hit], enabled: set[str]) -> list[Hit]:
    return [h for h in hits if h.detector_id.split(".", 1)[0] in enabled]


def _match_rule(
    rule,
    hit: Hit,
    upstream: str,
    tool: str | None,
    cfg: SluiceConfig,
    source_tool: str | None = None,
    source_upstream: str | None = None,
    adap: AdapContext | None = None,
) -> bool:
    from sluice.detectors.base import match_detector_pattern
    from sluice.policy.tags import tool_tag

    if not match_detector_pattern(rule.detector, hit.detector_id):
        return False
    if rule.upstream and not fnmatch.fnmatch(upstream, rule.upstream):
        return False
    if rule.tool and tool and not fnmatch.fnmatch(tool, rule.tool):
        return False
    if rule.source_tag:
        actual = tool_tag(cfg, source_upstream, source_tool)
        if actual != rule.source_tag:
            return False
    if rule.sink_tag:
        actual_sink = tool_tag(cfg, upstream, tool)
        if actual_sink != rule.sink_tag:
            return False
    if rule.match is not None:
        if adap is None:
            return False
        if rule.match.principal_id and adap.principal_id != rule.match.principal_id:
            return False
        if rule.match.agent_role and adap.agent_role != rule.match.agent_role:
            return False
    return True


def resolve_action(
    hits: list[Hit],
    cfg: SluiceConfig,
    upstream: str,
    tool: str | None,
    source_tool: str | None = None,
    source_upstream: str | None = None,
    adap: AdapContext | None = None,
) -> ResolvedAction | None:
    if not hits:
        return None

    for rule in cfg.policy.rules:
        matching = [
            h
            for h in hits
            if _match_rule(
                rule,
                h,
                upstream,
                tool,
                cfg,
                source_tool=source_tool,
                source_upstream=source_upstream,
                adap=adap,
            )
        ]
        if matching:
            return ResolvedAction(
                action=rule.action,
                rule_detector=rule.detector,
                preset_source=rule.preset_source,
                hits=matching,
                cite=tuple(rule.cite),
            )

    return ResolvedAction(
        action=cfg.policy.default_action,
        rule_detector="default",
        preset_source=None,
        hits=hits,
    )


def evaluate(
    raw: str,
    context: ScanContext,
    cfg: SluiceConfig,
    adap: AdapContext | None = None,
) -> tuple[str, PolicyViolation | None, list[Hit]]:
    enabled = _enabled_categories(cfg)
    hits = _filter_hits(scan_all(raw, context), enabled)
    if not hits:
        return raw, None, []

    resolved = resolve_action(hits, cfg, context.upstream, context.tool, adap=adap)
    if resolved is None:
        return raw, None, []

    cite = list(resolved.cite)
    if resolved.action == "block":
        primary = resolved.hits[0]
        log.warning(
            "policy_block",
            detector=primary.detector_id,
            upstream=context.upstream,
            tool=context.tool,
        )
        return raw, PolicyViolation(
            rule=primary.detector_id,
            detail=f"Refusing call: matched {primary.label} during {context.method or context.direction}.",
            action="block",
            detectors=[h.detector_id for h in resolved.hits],
            preset_source=resolved.preset_source,
            cite=cite,
        ), hits

    if resolved.action == "redact":
        # Single unified pass, sorted by start descending, so each replacement
        # only shifts bytes we've already processed. Prior two-pass (secrets
        # then pii) corrupted output when a secret preceded a pii match in the
        # same message — the pii offsets were stale against the mutated body.
        redactable = [
            h for h in hits if h.detector_id.split(".", 1)[0] in ("secrets", "pii")
        ]
        body = raw
        for h in sorted(redactable, key=lambda x: (x.start, -x.end), reverse=True):
            tag = h.detector_id.split(".")[-1].upper()
            body = body[: h.start] + f"[REDACTED-{tag}]" + body[h.end :]
        log.info("policy_redact", detectors=[h.detector_id for h in hits], upstream=context.upstream)
        return body, PolicyViolation(
            rule="redacted",
            detail=f"Removed sensitive fragments before forwarding ({context.method or context.direction}).",
            action="redact",
            detectors=[h.detector_id for h in hits],
            preset_source=resolved.preset_source,
            cite=cite,
        ), hits

    if resolved.action == "pseudonymize":
        # Pseudonymize is a response-direction action. On requests, the reverse
        # pass in the pipeline has already substituted any pseudonyms back to
        # real values that the tool needs. Any PII hit that remains in an
        # outbound request is AI-authored — coerce to flag so it's audited but
        # not re-pseudonymized (which would either loop or break the tool call).
        if context.direction == "request":
            log.warning(
                "pseudonymize_on_request_coerced_to_flag",
                detectors=[h.detector_id for h in hits],
                upstream=context.upstream,
            )
            return raw, PolicyViolation(
                rule=resolved.hits[0].detector_id,
                detail=(
                    f"PII observed in outbound request "
                    f"({context.method or context.direction}); "
                    f"pseudonymize is response-direction only, flagged."
                ),
                action="flag",
                detectors=[h.detector_id for h in hits],
                preset_source=resolved.preset_source,
                cite=cite,
            ), hits

        # Response direction: PII hits get a stable per-session pseudonym;
        # anything else that's sensitive (secrets) still goes through redact
        # in the same pass so a mixed message doesn't quietly leak a secret.
        # Uses the same sort-by-start-descending pattern as the redact path.
        body = raw
        substitutable = [
            h for h in hits if h.detector_id.split(".", 1)[0] in ("secrets", "pii")
        ]
        replaced_pii = 0
        for h in sorted(substitutable, key=lambda x: (x.start, -x.end), reverse=True):
            category = h.detector_id.split(".", 1)[0]
            if category == "pii":
                replacement = pseudonym_session.assign(
                    context.session_id, h.matched, h.detector_id
                )
                if replacement is None:
                    # Pseudonymization is disabled but the rule still fired.
                    # Fall back to redaction so the value never leaves in the clear.
                    tag = h.detector_id.split(".")[-1].upper()
                    replacement = f"[REDACTED-{tag}]"
                else:
                    replaced_pii += 1
            else:
                tag = h.detector_id.split(".")[-1].upper()
                replacement = f"[REDACTED-{tag}]"
            body = body[: h.start] + replacement + body[h.end :]
        log.info(
            "policy_pseudonymize",
            detectors=[h.detector_id for h in hits],
            upstream=context.upstream,
            replaced_pii=replaced_pii,
        )
        return body, PolicyViolation(
            rule="pseudonymized",
            detail=f"Replaced PII with pseudonyms before forwarding ({context.method or context.direction}).",
            action="pseudonymize",
            detectors=[h.detector_id for h in hits],
            preset_source=resolved.preset_source,
            cite=cite,
        ), hits

    if resolved.action == "flag":
        log.info("policy_flag", detectors=[h.detector_id for h in hits], upstream=context.upstream)
        return raw, PolicyViolation(
            rule=resolved.hits[0].detector_id,
            detail=f"Flagged '{resolved.hits[0].label}' in {context.method or context.direction}.",
            action="flag",
            detectors=[h.detector_id for h in hits],
            preset_source=resolved.preset_source,
            cite=cite,
        ), hits

    return raw, None, hits


def bootstrap_detectors() -> None:
    load_entry_point_detectors()
    _ = get_registry()
