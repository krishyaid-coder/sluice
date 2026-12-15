# Sluice × ADAP wire contract, v1

Same contract as `docs/wire-contract-v1.md` in the harness repository. If the two files disagree, fix them together. Do not let one drift.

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

`_adap_receipt` is the signed receipt. Sluice reads it only when `adap.verify_signatures` is true, verifies Ed25519 over the RFC 8785 encoding of the receipt with `signature` removed, then drops the field before forwarding. The receipt is not stored in the audit.

The public key is a PEM file (`adap.public_key_path`). It is loaded once at startup.

## Config

```yaml
adap:
  enabled: false
  verify_signatures: false
  public_key_path: /etc/sluice/adap-public.pem
  fail_closed_on_verify: false
```

## Audit sub-object

Null when `_adap` was absent or malformed.

`verified`: `true` if the signature check passed, `false` if verification is off, `"unverified"` if the check failed and fail-closed is off. `call_id` is included so the gateway log and this row join. `verify_reason` is included only when `verified` is `"unverified"`.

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
