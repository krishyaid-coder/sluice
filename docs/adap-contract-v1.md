# Sluice × ADAP wire contract, v1

Same contract as `docs/wire-contract-v1.md` in the harness repository. If the two files disagree, fix them together. Do not let one drift.

ADAP decides. Sluice enforces. The two audit halves join on `call_id`, `adap_receipt_id`, and `adap_receipt_hash`.

```mermaid
flowchart TD
  A["1 Agent<br/>signs intent + Alice→writer chain"] --> G["2 ADAP gateway<br/>adap-core 0.2.0"]
  G -. grants .-> PG[("adap_grants")]
  G -->|"BLOCK"| B["2a Authority BLOCK<br/>signed receipt · Sluice never sees it"]
  G -->|"ALLOW"| F["3 Forward<br/>_adap + _adap_receipt<br/>X-Sluice-Authority"]
  F --> V["4 Sluice verify<br/>hop · signature · ALLOW · extract"]
  V --> E["5 Egress scan<br/>secrets · PII · taint · injection"]
  E -->|"block"| X["5a Sluice BLOCK"]
  E -->|"pass"| P["5b Sluice pass"]
  P --> T["6 MCP tool"]
  B -.-> J["7 Stitch<br/>call_id · receipt_id · receipt_hash"]
  X -.-> J
  P -.-> J
```

## Invariants

1. The hot path is network-free inside Sluice. The only network call Sluice makes is the upstream forward it already makes. ADAP verification, when enabled, is an in-process Ed25519 check.
2. Node stays out of Sluice. TypeScript lives in the harness. Sluice is Python. The contract between them is JSON on the request.
3. Postgres is a harness concern. Sluice does not connect to it.
4. `adap.enabled` defaults to false. Existing users are unchanged.
5. `adap.verify_signatures` is a separate switch. It defaults to false.
6. The contract is a wire shape, not a product.
7. Authority packages are pinned by the harness, not by Sluice. Sluice's only new library is Ed25519 plus RFC 8785 canonical JSON.
8. One call has one authority decision and one data decision. `call_id` is the only join key.

## `_adap` (10 fields)

```json
{
  "_adap": {
    "receipt_id": "rcpt_01HXYZ",
    "principal_id": "user:alice",
    "agent_id": "agent:writer",
    "agent_role": "writer",
    "actor_type": "non_human_agent",
    "delegation_chain": ["agent:writer"],
    "tool_definition_hash": "sha256:...",
    "intent_hash": "sha256:...",
    "policy_content_hash": "sha256:...",
    "call_id": "call_01HXYZ"
  }
}
```

`delegation_chain` is subject ids, parent to child (`identity.delegationChain` on the receipt). Not delegation ids.

The three hashes are `sha256:` plus 64 hex. `call_id` is minted by the gateway. Sluice echoes it.

## Verification envelope

`_adap_receipt` is the signed receipt. Sluice reads it only when `adap.verify_signatures` is true. Verification is a chain of four checks in order. Any failure returns a reason string that goes to the audit row.

1. Ed25519 signature over the RFC 8785 canonical JSON of the receipt body with `signature` removed. Public key pinned by `adap.public_key_path`.
2. `decision == "ALLOW"` on the receipt body. A signed `DENY` never reaches a tool. Controlled by `adap.require_allow` (default true).
3. `receipt.intentHash` equals `sha256:` + SHA-256 of the RFC 8785 canonical JSON of the request `params`. Controlled by `adap.bind_intent_hash` (default true). This rejects a replay with a swapped body.
4. The `_adap` extract echoed on the request matches the fields inside the signed receipt body (`receiptId`, `principalId`, `agentId`, `callId`, `intentHash`, `policyContentHash`). This rejects a replay with a swapped principal.

Sluice then drops `_adap` and `_adap_receipt` from the forwarded body. The signed receipt itself is never stored.

The public key is a PEM file (`adap.public_key_path`), loaded once at startup.

## Authority hop lock

When `adap.trusted_hop_header` and `adap.trusted_hop_secret_env` are set, every inbound MCP call must carry that header with the value in the named environment variable. This closes the bypass where an agent sends traffic to Sluice's `:8080` directly and skips the authority gate. Off by default.

## Config

```yaml
adap:
  enabled: false
  verify_signatures: false
  public_key_path: /etc/sluice/adap-public.pem
  fail_closed_on_verify: false
  require_allow: true
  bind_intent_hash: true
  trusted_hop_header: null
  trusted_hop_secret_env: null
```

## Audit sub-object

Null when `_adap` was absent or malformed.

`verified`: `true` if all four checks passed, `false` if verification is off, `"unverified"` if any check failed and fail-closed is off. `verify_reason` is set when `verified` is `"unverified"` or `false` after a failed check (values include `missing_signature`, `wrong_key`, `bad_signature`, `not_allow`, `intent_hash_mismatch`, `extract_mismatch:<field>`, `missing_receipt`, `key_unavailable`). `call_id` and `delegation_chain_hash` are on every row so the authority log, the egress row, and the receipt stay joinable.

## Binding fields on the audit row

The audit row carries `receipt_id`, `principal_id`, `agent_id`, `agent_role`, `actor_type`, `delegation_chain`, `delegation_chain_hash`, `tool_definition_hash`, `intent_hash`, `policy_content_hash`, `call_id`, `verified`, and `policy_uri` when the extract provides it. Join key for the combined trace is `call_id`.

## This is an authorization record, not an execution record

The signed receipt is minted before Sluice runs. The receipt's `executed` or `dispatched` field means the authority dispatched the call, not that the tool ran. The tool result is written to the egress audit row later, after the egress gate. The combined trace joins the two on `call_id`.

## Failure behavior

| Situation | What Sluice does |
| --- | --- |
| `_adap` absent | No identity context. Rules without identity match still fire. Audit `adap` is null. |
| `_adap` malformed | Warn, treat as absent. |
| A required field is missing | Warn with the field name, treat as absent. |
| Verification off, block valid | `verified: false`. Identity rules apply. |
| Verification on, signature ok | `verified: true`. Identity rules apply. |
| Verification on, signature failed, fail-open | Warn, identity rules do not apply, `verified: "unverified"`. |
| Verification on, signature failed, fail-closed | Block. Audit keeps the receipt id. |
| Public key missing, verification on | Process refuses to start. |
| Public key missing, verification off | Start. The file is not read. |
| Receipt decision is `DENY` with `require_allow` on | Fail-closed blocks with reason `not_allow`. |
| Receipt `intentHash` does not match the request params | Fail-closed blocks with reason `intent_hash_mismatch`. |
| `_adap` extract disagrees with the receipt | Fail-closed blocks with reason `extract_mismatch:<field>`. |
| Authority hop header required but absent or wrong | 403 before any policy runs. |
