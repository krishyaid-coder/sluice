from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

# DPOLens canonical keys are colon-separated segments, for example
# ``sample-data-protection:6.1`` and ``gdpr:art-32:para-1:pt-a``.
_CITE_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?::[A-Za-z0-9][A-Za-z0-9._-]*)+$")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ProxyConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 4444


class UpstreamConfig(BaseModel):
    name: str
    transport: Literal["stdio", "http", "streamable_http"] = "http"
    url: str | None = None
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    tool_tags: dict[str, str] = Field(default_factory=dict)
    # memory: writes into a diary/note store that is replayed on later turns.
    kind: Literal["tools", "memory"] = "tools"

    @field_validator("name")
    @classmethod
    def valid_name(cls, v: str) -> str:
        if not v.replace("-", "").replace("_", "").isalnum():
            raise ValueError("upstream name must be alphanumeric with - or _")
        return v


class RoutingConfig(BaseModel):
    default: str = "default"


class DetectorToggle(BaseModel):
    enabled: bool = True
    redaction: bool = True
    severity_threshold: Literal["low", "medium", "high", "critical"] = "medium"


class SupplyChainDetectorConfig(DetectorToggle):
    """Install-call rubric. Offline by default; network lookups are opt-in."""

    use_osv: bool = False
    use_github_advisories: bool = False
    typosquat_distance: int = 1
    min_package_age_days: int = 0
    check_maintainers: bool = False
    check_install_hooks: bool = False
    allowlist: list[str] = Field(default_factory=list)
    denylist: list[str] = Field(default_factory=list)


class DetectorsConfig(BaseModel):
    secrets: DetectorToggle = Field(default_factory=DetectorToggle)
    pii: DetectorToggle = Field(default_factory=DetectorToggle)
    tool_poisoning: DetectorToggle = Field(default_factory=DetectorToggle)
    prompt_injection: DetectorToggle = Field(default_factory=DetectorToggle)
    supply_chain: SupplyChainDetectorConfig = Field(default_factory=SupplyChainDetectorConfig)


class PolicyMatch(BaseModel):
    """Optional identity constraints. Absent fields match any caller.

    A rule with either field set fires only when the call's ``_adap`` block
    carries the same value. A rule with no ``match`` block is unchanged.
    """

    principal_id: str | None = None
    agent_role: str | None = None


class PolicyRule(BaseModel):
    detector: str
    action: Literal["block", "redact", "pseudonymize", "flag", "pass"]
    upstream: str | None = None
    tool: str | None = None
    source_tag: str | None = None
    sink_tag: str | None = None
    preset_source: str | None = None
    match: PolicyMatch | None = None
    # DPOLens canonical keys stored on the audit row when this rule fires.
    # Text is fetched later, by ``sluice report``, not on the block path.
    cite: list[str] = Field(default_factory=list)

    @field_validator("cite")
    @classmethod
    def valid_cite_keys(cls, keys: list[str]) -> list[str]:
        cleaned: list[str] = []
        for key in keys:
            if not isinstance(key, str) or _CITE_KEY.fullmatch(key) is None:
                raise ValueError(
                    f"cite key {key!r} is not a DPOLens canonical key. "
                    "Use colon-separated segments such as "
                    "'sample-data-protection:6.1' or 'gdpr:art-32:para-1:pt-a'."
                )
            if key not in cleaned:
                cleaned.append(key)
        return cleaned


_TAINT_RULE_PATTERNS = frozenset({"taint_leak", "taint.*", "taint_*"})
_TAINT_INCOMPATIBLE_ACTIONS = frozenset({"redact", "pseudonymize"})


def _is_supply_chain_rule(detector: str) -> bool:
    return detector == "supply_chain" or detector.startswith("supply_chain.")


class PolicyConfig(BaseModel):
    rules: list[PolicyRule] = Field(default_factory=list)
    default_action: Literal["block", "redact", "pseudonymize", "flag", "pass"] = "flag"

    @model_validator(mode="after")
    def reject_partial_actions_for_taint(self) -> PolicyConfig:
        for i, rule in enumerate(self.rules):
            if (
                rule.action in _TAINT_INCOMPATIBLE_ACTIONS
                and rule.detector in _TAINT_RULE_PATTERNS
            ):
                raise ValueError(
                    f"policy.rules[{i}]: action {rule.action!r} is not valid for detector "
                    f"{rule.detector!r}. A taint leak is triggered by the whole flagged "
                    f"value; partial masking or pseudonymization is not meaningful. "
                    f"Use 'block' or 'flag'."
                )
            if rule.action in _TAINT_INCOMPATIBLE_ACTIONS and _is_supply_chain_rule(
                rule.detector
            ):
                raise ValueError(
                    f"policy.rules[{i}]: action {rule.action!r} is not valid for detector "
                    f"{rule.detector!r}. Supply-chain hits are whole install calls, not "
                    f"substrings to mask. Use 'block', 'flag', or 'pass'."
                )
        return self


class TaintConfig(BaseModel):
    enabled: bool = True
    min_length: int = 12
    scope: Literal["session", "process"] = "session"
    provenance: bool = True
    # Hard cap on remembered values. Raising this lengthens recall span and
    # per-request taint check time. 4096 is the product default.
    max_marks: int = 4096
    min_chunk_length: int = 8
    partial_length: int = 8
    decode_depth: int = 2


class PseudonymConfig(BaseModel):
    """Consistent PII pseudonymization with per-session round-trip.

    When a policy rule fires with ``action: pseudonymize`` on a PII hit, the
    matched value is replaced with a stable placeholder like ``EMAIL_A``. The
    same value gets the same placeholder for the rest of the session. On any
    outbound tool call whose arguments carry that placeholder, Sluice reverse-
    translates it back to the real value before the call reaches the tool
    server. Only PII is pseudonymized; secrets follow the redact path.
    """

    enabled: bool = True
    # Fail-closed on the reverse pass: if the outbound message contains a
    # pseudonym-shaped token that is NOT in the session registry, block the
    # call rather than let something ambiguous through.
    fail_closed_on_reverse: bool = True
    strict_emitted_reverse: bool = True
    # Prefix pattern used for the placeholder. TYPE_A style is human-readable.
    # Distinctive-enough uppercase-and-underscore shape reduces collision with
    # real content that might happen to contain the same token.
    scheme: Literal["type_alpha"] = "type_alpha"


class EgressConfig(BaseModel):
    """Allow real values out only to pinned sink identities; relays by target."""

    enabled: bool = False
    allow_identities: list[str] = Field(default_factory=list)
    allow_targets: list[str] = Field(default_factory=list)


class StreamableHttpConfig(BaseModel):
    session_buffer: int = 512
    session_idle_seconds: int = 300


class TransportsConfig(BaseModel):
    streamable_http: StreamableHttpConfig = Field(default_factory=StreamableHttpConfig)


class DashboardAuthConfig(BaseModel):
    """Email + OTP sign-in for the dashboard.

    When enabled, dashboard pages demand a signed session cookie. When an API
    token has been minted by a signed-in user, POST / (JSON-RPC) requires a
    Bearer token on every call. Before the first token is minted
    the proxy stays open so initial setup works out of the box.
    """

    enabled: bool = False
    allowed_emails: list[str] = Field(default_factory=list)
    session_lifetime_days: int = 30
    otp_lifetime_minutes: int = 10
    cookie_secure: bool = False
    state_db: str = "~/.sluice/dashboard.db"


class DashboardSmtpConfig(BaseModel):
    """SMTP for sign-in codes.

    Everything is overridable by env (SLUICE_SMTP_HOST, SLUICE_SMTP_PORT,
    SLUICE_SMTP_USER, SLUICE_SMTP_PASS, SLUICE_SMTP_FROM, SLUICE_SMTP_STARTTLS,
    SLUICE_INBOX_DIR). When no host is set anywhere, the mailer prints the
    code to stdout so the docker-logs demo path still works.
    """

    host: str = ""
    port: int = 587
    username: str = ""
    password: str = ""
    starttls: bool = True
    from_addr: str = "sluice@localhost"
    from_name: str = "Sluice"
    inbox_dir: str = ""
    print_fallback: bool = True


class DashboardConfig(BaseModel):
    enabled: bool = True
    path: str = "/_sluice"
    token: str | None = None
    page_size: int = 50
    auth: DashboardAuthConfig = Field(default_factory=DashboardAuthConfig)
    smtp: DashboardSmtpConfig = Field(default_factory=DashboardSmtpConfig)


class OtelConfig(BaseModel):
    enabled: bool = False
    endpoint: str = "http://localhost:4318/v1/traces"
    service_name: str = "sluice"


class SqliteAuditConfig(BaseModel):
    path: str = "~/.sluice/audit.db"
    retention_days: int = 30


class AuditConfig(BaseModel):
    sink: Literal["sqlite", "stdout", "both", "otel", "all"] = "sqlite"
    sqlite: SqliteAuditConfig = Field(default_factory=SqliteAuditConfig)


class LoggingConfig(BaseModel):
    level: Literal["debug", "info", "warn", "error"] = "info"
    format: Literal["json", "console"] = "json"


class ComplianceConfig(BaseModel):
    """Optional DPOLens lookups. Off unless a config turns it on.

    The block path never reads this for network calls. ``sluice report`` does,
    and only then. The API token is the value of ``dpolens_token_env``, not a
    string in this file.
    """

    enabled: bool = False
    dpolens_url: str = "http://localhost:8080"
    dpolens_token_env: str = "DPOLENS_TOKEN"

    @model_validator(mode="after")
    def check_when_enabled(self) -> ComplianceConfig:
        if not self.enabled:
            return self
        url = self.dpolens_url.strip().rstrip("/")
        if not url.startswith(("http://", "https://")):
            raise ValueError("compliance.dpolens_url must start with http:// or https://")
        if _ENV_NAME.fullmatch(self.dpolens_token_env) is None:
            raise ValueError(
                "compliance.dpolens_token_env must be an environment variable name"
            )
        self.dpolens_url = url
        return self


class AdapConfig(BaseModel):
    """Optional authority-receipt binding. Off unless a deployment turns it on.

    Verification is a chain of checks, in order. First the signature over the
    canonical receipt body. Then ``decision == ALLOW``. Then that the receipt
    ``intent_hash`` is a canonical hash of the call payload. Then that the
    ``_adap`` extract echoed on the request matches the fields inside the
    signed receipt. A failure at any step either blocks (``fail_closed_on_verify``)
    or downgrades to ``verified = "unverified"`` with a ``verify_reason``.

    ``trusted_hop_header`` locks the proxy to calls routed through the authority
    gate. When set, every request must carry that header with the value in
    ``trusted_hop_secret_env``, else the call is refused before policy runs.
    """

    enabled: bool = False
    verify_signatures: bool = False
    public_key_path: str | None = None
    fail_closed_on_verify: bool = False
    # Reject receipts whose ``decision`` field is not ``ALLOW``. On by default
    # when verification is on; a signed DENY receipt should never reach a tool.
    require_allow: bool = True
    # Reject receipts whose ``intent_hash`` does not match the canonical hash of
    # the call payload the authority actually authorized.
    bind_intent_hash: bool = True
    # Header + env-var pair proving the call came through the authority hop.
    trusted_hop_header: str | None = None
    trusted_hop_secret_env: str | None = None

    @model_validator(mode="after")
    def public_key_required_when_verifying(self) -> AdapConfig:
        if self.verify_signatures:
            if not self.public_key_path:
                raise ValueError(
                    "adap.public_key_path is required when adap.verify_signatures is true"
                )
            from sluice.adap.verifier import load_public_key

            try:
                load_public_key(self.public_key_path)
            except ValueError as exc:
                raise ValueError(str(exc)) from exc
        if (self.trusted_hop_header is None) != (self.trusted_hop_secret_env is None):
            raise ValueError(
                "adap.trusted_hop_header and adap.trusted_hop_secret_env must be set together"
            )
        if self.trusted_hop_secret_env is not None and _ENV_NAME.fullmatch(
            self.trusted_hop_secret_env
        ) is None:
            raise ValueError(
                "adap.trusted_hop_secret_env must be an environment variable name"
            )
        return self


class SluiceConfig(BaseModel):
    version: int = 1
    include: list[str] = Field(default_factory=list)
    proxy: ProxyConfig = Field(default_factory=ProxyConfig)
    upstreams: list[UpstreamConfig] = Field(default_factory=list)
    routing: RoutingConfig = Field(default_factory=RoutingConfig)
    detectors: DetectorsConfig = Field(default_factory=DetectorsConfig)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    taint: TaintConfig = Field(default_factory=TaintConfig)
    egress: EgressConfig = Field(default_factory=EgressConfig)
    pseudonym: PseudonymConfig = Field(default_factory=PseudonymConfig)
    transports: TransportsConfig = Field(default_factory=TransportsConfig)
    dashboard: DashboardConfig = Field(default_factory=DashboardConfig)
    otel: OtelConfig = Field(default_factory=OtelConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    compliance: ComplianceConfig = Field(default_factory=ComplianceConfig)
    adap: AdapConfig = Field(default_factory=AdapConfig)

    @field_validator("upstreams")
    @classmethod
    def at_least_one_upstream(cls, v: list[UpstreamConfig]) -> list[UpstreamConfig]:
        if not v:
            raise ValueError("at least one upstream is required")
        names = [u.name for u in v]
        if len(names) != len(set(names)):
            raise ValueError("upstream names must be unique")
        return v

    @model_validator(mode="after")
    def validate_dashboard_security(self) -> SluiceConfig:
        host = self.proxy.host
        non_loopback = host not in ("127.0.0.1", "localhost", "::1")
        if (
            self.dashboard.enabled
            and non_loopback
            and not self.dashboard.token
            and not self.dashboard.auth.enabled
        ):
            raise ValueError(
                "dashboard requires dashboard.token or dashboard.auth.enabled "
                "when proxy.host is not loopback"
            )
        return self


def default_config() -> SluiceConfig:
    return SluiceConfig(
        include=["preset:filesystem"],
        upstreams=[
            UpstreamConfig(
                name="filesystem",
                transport="stdio",
                command="npx",
                args=["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
            )
        ],
        policy=PolicyConfig(
            rules=[
                PolicyRule(detector="secrets.*", action="block"),
                PolicyRule(detector="supply_chain.direct_url", action="block"),
                PolicyRule(detector="supply_chain.typosquat", action="block"),
                PolicyRule(detector="supply_chain.denylist", action="block"),
                PolicyRule(detector="pii.*", action="redact"),
                PolicyRule(detector="supply_chain.*", action="flag"),
                PolicyRule(detector="tool_poisoning.*", action="flag"),
                PolicyRule(detector="prompt_injection.*", action="flag"),
            ]
        ),
    )


def config_to_yaml_dict(cfg: SluiceConfig) -> dict[str, Any]:
    return cfg.model_dump(mode="json")
