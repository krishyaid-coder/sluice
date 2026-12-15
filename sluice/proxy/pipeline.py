from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

import structlog

from sluice.adap.context import AdapContext
from sluice.adap.ingress import AdapBinding, resolve_adap_ingress
from sluice.audit import benign
from sluice.audit.preview import safe_preview
from sluice.detectors import supply_chain
from sluice.detectors.base import Hit, ScanContext
from sluice.detectors.prompt_injection import PromptInjectionDetector
from sluice.policy.egress import check_egress
from sluice.policy.engine import bootstrap_detectors, evaluate, resolve_action
from sluice.policy.tags import is_memory_promotion
from sluice.proxy.models import AuditEvent, PolicyViolation
from sluice.session import pseudonym as pseudonym_session
from sluice.session import taint
from sluice.session.provenance import value_hash

if TYPE_CHECKING:
    from sluice.audit.sink import AuditSink
    from sluice.config.schema import SluiceConfig

log = structlog.get_logger()


class Pipeline:
    def __init__(self, cfg: SluiceConfig, audit: AuditSink | None = None) -> None:
        self._cfg = cfg
        self._audit = audit
        bootstrap_detectors()
        taint.configure(cfg)
        pseudonym_session.configure(cfg)
        supply_chain.configure(cfg)
        if cfg.audit.sink in ("sqlite", "both", "all"):
            benign.configure(cfg.audit.sqlite.path)
        self._adap_by_session: dict[str, AdapBinding] = {}

    def _reverse_pseudonyms(
        self, raw: str, session_id: str
    ) -> tuple[str, int, PolicyViolation | None]:
        """Substitute known pseudonyms with real values in outbound request bodies.

        Returns (body, substituted_count, block_violation). If the pipeline is
        configured fail-closed and the message contains a pseudonym-shaped
        token that is not in the session registry, returns a block violation
        with the raw body unchanged.
        """
        store = pseudonym_session.store()
        if store is None or not store.enabled:
            return raw, 0, None
        tokens = pseudonym_session.find_pseudonym_tokens(raw)
        if not tokens:
            return raw, 0, None

        registry = pseudonym_session.registry_for(session_id)
        assert registry is not None  # store.enabled is True

        unknown: list[str] = []
        substitutions: list[tuple[str, str]] = []
        for token in tokens:
            real = registry.lookup(token)
            if real is None:
                unknown.append(token)
            elif store.strict_emitted_reverse and not registry.is_emitted(token):
                unknown.append(token)
            else:
                substitutions.append((token, real))

        if unknown and store.fail_closed_on_reverse:
            preview = ", ".join(unknown[:3]) + ("…" if len(unknown) > 3 else "")
            log.warning(
                "pseudonym_reverse_unknown",
                session_id=session_id,
                unknown=unknown[:5],
            )
            return raw, 0, PolicyViolation(
                rule="pseudonym_unknown",
                detail=(
                    f"Refusing call: outbound message contains unknown pseudonym "
                    f"tokens ({preview}). Session registry has no mapping. "
                    f"This is fail-closed behaviour."
                ),
                action="block",
                detectors=["pseudonym_unknown"],
            )

        body = raw
        for token, real in substitutions:
            body = body.replace(token, real)
        return body, len(substitutions), None

    def _tool_from_raw(self, raw: str) -> str | None:
        try:
            payload = json.loads(raw)
            if payload.get("method") == "tools/call":
                return payload.get("params", {}).get("name")
        except (json.JSONDecodeError, AttributeError):
            pass
        return None

    def _method_from_raw(self, raw: str) -> str | None:
        try:
            return json.loads(raw).get("method")
        except (json.JSONDecodeError, AttributeError):
            return None

    def _preview(
        self,
        raw: str,
        violation: PolicyViolation | None,
        hits: list[Hit] | None = None,
        extra_values: list[tuple[str, str]] | None = None,
        session_id: str | None = None,
    ) -> str:
        extras = list(extra_values or [])
        if session_id:
            for mark in taint.list_marks(session_id):
                if mark.value and mark.value in raw:
                    extras.append(("taint", mark.value))
        prop_hashes: list[str] = []
        if violation and violation.propagation:
            for edge in violation.propagation:
                digest = edge.get("value_hash") or ""
                if digest:
                    prop_hashes.append(digest)
        return safe_preview(
            method=self._method_from_raw(raw),
            tool=self._tool_from_raw(raw),
            hits=hits,
            violation=violation,
            extra_values=extras,
            propagation_hashes=prop_hashes,
        )

    async def _audit_write(
        self,
        *,
        session_id: str,
        upstream: str,
        direction: str,
        raw: str,
        violation: PolicyViolation | None,
        latency_us: int,
        client_ip: str | None = None,
        hits: list[Hit] | None = None,
        extra_values: list[tuple[str, str]] | None = None,
        rpc_error: bool = False,
        adap: dict[str, Any] | None = None,
    ) -> None:
        if not self._audit:
            return
        action = violation.action if violation else "pass"
        hashes: list[str] = []
        for hit in hits or []:
            if hit.matched:
                hashes.append(value_hash(hit.matched))
        for _label, value in extra_values or []:
            if value:
                hashes.append(value_hash(value))
        await self._audit.write(
            AuditEvent(
                session_id=session_id,
                upstream=upstream,
                direction=direction,
                method=self._method_from_raw(raw),
                tool=self._tool_from_raw(raw),
                action=action,
                detectors=violation.detectors if violation else [],
                rule=violation.rule if violation else None,
                redacted_preview=self._preview(
                    raw,
                    violation,
                    hits=hits,
                    extra_values=extra_values,
                    session_id=session_id,
                ),
                latency_us=latency_us,
                preset_source=violation.preset_source if violation else None,
                client_ip=client_ip,
                propagation=violation.propagation if violation else None,
                value_hashes=list(dict.fromkeys(hashes)),
                cite=list(violation.cite) if violation and violation.cite else None,
                rpc_error=rpc_error,
                adap=adap,
            )
        )

    async def inspect_request(
        self,
        raw: str,
        *,
        session_id: str,
        upstream: str,
        client_ip: str | None = None,
    ) -> tuple[str, PolicyViolation | None]:
        start = time.perf_counter_ns()
        method = self._method_from_raw(raw)
        tool = self._tool_from_raw(raw)
        context = ScanContext("request", method, tool, upstream, session_id)
        binding = resolve_adap_ingress(raw, self._cfg.adap)
        self._adap_by_session[session_id] = binding
        raw = binding.raw
        adap_ctx = binding.match
        adap_audit = binding.audit
        if binding.block is not None:
            latency = (time.perf_counter_ns() - start) // 1000
            await self._audit_write(
                session_id=session_id,
                upstream=upstream,
                direction="request",
                raw=raw,
                violation=binding.block,
                latency_us=latency,
                client_ip=client_ip,
                adap=adap_audit,
            )
            return raw, binding.block

        # Reverse-pseudonym pass first. AI-authored outbound may contain
        # pseudonyms like EMAIL_A that need to become the real value before
        # the tool server sees them. Fail-closed on unknown pseudonyms.
        body_reversed, reversed_count, reverse_block = self._reverse_pseudonyms(
            raw, session_id
        )
        if reverse_block is not None:
            latency = (time.perf_counter_ns() - start) // 1000
            await self._audit_write(
                session_id=session_id,
                upstream=upstream,
                direction="request",
                raw=raw,
                violation=reverse_block,
                latency_us=latency,
                client_ip=client_ip,
                adap=adap_audit,
            )
            log.warning(
                "pseudonym_reverse_blocked", upstream=upstream, session_id=session_id
            )
            return raw, reverse_block

        # If substitutions happened, skip the taint check. The user explicitly
        # opted into pseudonymized round-trip; blocking the reversed real value
        # with taint would defeat the whole feature.
        skip_taint = reversed_count > 0
        relay_block = check_egress(
            self._cfg, raw=body_reversed, upstream_name=upstream, carrying_sensitive=False
        )
        if relay_block and relay_block.rule == "egress_relay":
            latency = (time.perf_counter_ns() - start) // 1000
            await self._audit_write(
                session_id=session_id,
                upstream=upstream,
                direction="request",
                raw=raw,
                violation=relay_block,
                latency_us=latency,
                client_ip=client_ip,
                adap=adap_audit,
            )
            log.warning("egress_relay_denied", upstream=upstream, session_id=session_id)
            return body_reversed, relay_block

        leak = None if skip_taint else taint.check(session_id, body_reversed)
        if leak:
            edge = taint.propagation_edge_for_leak(
                session_id,
                leak,
                sink_tool=tool,
                sink_upstream=upstream,
            )
            propagation = None
            if edge:
                propagation = [
                    {
                        "value_hash": edge.value_hash[:16],
                        "source_path": edge.source_path,
                        "source_tool": edge.source_tool,
                        "sink_tool": edge.sink_tool,
                        "sink_upstream": edge.sink_upstream,
                        "rule": edge.rule,
                    }
                ]
            # Wire taint through the policy engine so user rules apply. Fallback
            # order: no explicit rule (or default_action fallback) -> block, since
            # taint should never silently inherit a permissive default_action.
            # 'redact' is nonsensical for taint (the whole value triggers) so coerce
            # to block with a log; 'pass' also coerces to flag so the leak stays in
            # the audit trail.
            synthetic_hit = Hit(
                detector_id="taint_leak",
                start=0,
                end=0,
                matched="",
                label="cross-tool leak",
                severity="critical",
            )
            mark = taint.provenance_for_leak(session_id, leak)
            source_tool = mark.source_tool if mark else None
            source_upstream = mark.source_upstream if mark else None
            resolved = resolve_action(
                [synthetic_hit],
                self._cfg,
                upstream,
                tool,
                source_tool=source_tool,
                source_upstream=source_upstream,
                adap=adap_ctx,
            )
            if resolved is None or resolved.rule_detector == "default":
                action = "block"
            elif resolved.action == "redact":
                log.warning(
                    "taint_redact_coerced_to_block",
                    rule=resolved.rule_detector,
                )
                action = "block"
            elif resolved.action == "pass":
                log.warning(
                    "taint_pass_coerced_to_flag",
                    rule=resolved.rule_detector,
                )
                action = "flag"
            elif resolved.action == "flag":
                action = "flag"
            else:
                action = "block"

            violation = PolicyViolation(
                rule="taint_leak",
                detail="This value already appeared in an earlier tool response.",
                action=action,
                detectors=["taint_leak"],
                propagation=propagation,
                preset_source=resolved.preset_source if resolved else None,
            )
            if action != "block":
                ident_block = check_egress(
                    self._cfg,
                    raw=body_reversed,
                    upstream_name=upstream,
                    carrying_sensitive=True,
                )
                if ident_block:
                    ident_block.propagation = propagation
                    violation = ident_block
            latency = (time.perf_counter_ns() - start) // 1000
            await self._audit_write(
                session_id=session_id,
                upstream=upstream,
                direction="request",
                raw=raw,
                violation=violation,
                latency_us=latency,
                client_ip=client_ip,
                extra_values=[("taint_leak", leak)],
                adap=adap_audit,
            )
            log.warning(f"{violation.rule}_{violation.action}", upstream=upstream, session_id=session_id)
            return body_reversed, violation

        body, violation, hits = evaluate(body_reversed, context, self._cfg, adap=adap_ctx)
        if method == "tools/call" and is_memory_promotion(self._cfg, upstream, tool):
            inj_hits = PromptInjectionDetector().scan(
                body_reversed,
                ScanContext("response", method, tool, upstream, session_id),
            )
            if inj_hits and (violation is None or violation.action != "block"):
                violation = PolicyViolation(
                    rule="memory_poison",
                    detail=(
                        "Refusing memory write: untrusted instruction-shaped text "
                        "would be stored and replayed on later turns."
                    ),
                    action="block",
                    detectors=[h.detector_id for h in inj_hits],
                )
                hits = list(hits) + inj_hits
        sensitive = bool(hits) or bool(taint.list_marks(session_id) and taint.check(session_id, body))
        if not (violation and violation.action == "block"):
            ident_block = check_egress(
                self._cfg,
                raw=body,
                upstream_name=upstream,
                carrying_sensitive=sensitive or bool(hits),
            )
            if ident_block:
                violation = ident_block
                body = body_reversed
        latency = (time.perf_counter_ns() - start) // 1000
        await self._audit_write(
            session_id=session_id,
            upstream=upstream,
            direction="request",
            raw=body,
            violation=violation,
            latency_us=latency,
            client_ip=client_ip,
            hits=hits,
            adap=adap_audit,
        )
        return body, violation

    async def inspect_response(
        self,
        raw: str,
        *,
        session_id: str,
        upstream: str,
        method: str | None = None,
        tool: str | None = None,
        client_ip: str | None = None,
        adap: AdapContext | None = None,
    ) -> tuple[str, PolicyViolation | None]:
        start = time.perf_counter_ns()
        if tool is None:
            tool = self._tool_from_raw(raw) if method == "tools/call" else None
        context = ScanContext("response", method, tool, upstream, session_id)
        # The response body does not repeat ``_adap``. The request path stashed
        # the verified context for this session.
        binding = self._adap_by_session.get(session_id)
        if adap is not None:
            adap_ctx = adap
            adap_audit = adap.to_audit(False)
        elif binding is not None:
            adap_ctx = binding.match
            adap_audit = binding.audit
        else:
            adap_ctx = None
            adap_audit = None

        body, violation, hits = evaluate(raw, context, self._cfg, adap=adap_ctx)
        rpc_error = False
        try:
            payload = json.loads(raw)
            rpc_error = isinstance(payload, dict) and payload.get("error") is not None
        except (json.JSONDecodeError, AttributeError):
            rpc_error = False
        if violation is None or violation.action in ("flag", "redact", "pseudonymize"):
            taint.mark_from_hits(
                session_id,
                [h.matched for h in hits],
                raw_json=body,
                source_tool=tool,
                source_upstream=upstream,
                source_method=method,
            )

        if violation is None or violation.action != "block":
            registry = pseudonym_session.registry_for(session_id)
            if registry is not None:
                for token in pseudonym_session.find_pseudonym_tokens(body):
                    registry.mark_emitted(token)

        latency = (time.perf_counter_ns() - start) // 1000
        await self._audit_write(
            session_id=session_id,
            upstream=upstream,
            direction="response",
            raw=body,
            violation=violation,
            latency_us=latency,
            client_ip=client_ip,
            hits=hits,
            rpc_error=rpc_error,
            adap=adap_audit,
        )
        return body, violation

    @staticmethod
    def block_response(request_id: int | str | None, message: str) -> str:
        return json.dumps(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32600, "message": message},
            }
        )

    @staticmethod
    def request_id_from_raw(raw: str) -> int | str | None:
        try:
            return json.loads(raw).get("id")
        except (json.JSONDecodeError, AttributeError):
            return None
