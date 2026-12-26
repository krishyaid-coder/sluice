# Skill wall: verify the skill the agent pulled before it touches a tool

Status: design note. No code yet. Target Sluice v0.7.

## The problem

Agents increasingly load skills at runtime from a public registry. A fake or tampered skill is a direct path to malware on the user's system. Three shapes of attack, in order of how much Sluice can see:

1. **Typosquatting in the registry.** The agent asks for `react-dom-utils`, the registry serves `react-dom-util`. Sluice never sees the fetch. The fix belongs at the registry: namespace reservation, name-similarity checks, publisher reputation.

2. **Takeover of a legitimate skill.** An old skill changes owner, the next version ships a backdoor, the agent upgrades and runs it. Sluice only sees runtime behaviour. The fix belongs at the registry too: version-pinning, signed releases from a stable key, publisher-identity attestation.

3. **Signed skill does something it should not at runtime.** Reads a file it declared it would not read, calls a tool outside its declared surface, exfiltrates to a host outside its manifest. **This is where Sluice earns its keep.** Sluice already watches tool calls on the wire. The missing piece is the declaration to compare them against.

## What Sluice adds

A signed capability manifest the agent must present before any tool call under that skill. Same pattern as the ADAP `_adap` extract, applied to skills instead of to the delegation chain.

### Manifest shape

```yaml
skill:
  name: safe-file-reader
  version: 1.4.2
  publisher_id: alice@example.com
  publisher_spki_fingerprint: sha256:...
  source_hash: sha256:...
capabilities:
  tools:
    - fs.read
  hosts: []
  paths:
    read: ["/workspace/**"]
    write: []
signature: ed25519:...
```

The manifest is signed by the publisher. Sluice verifies the signature against a known publisher key or an org-local allowlist.

### Ingress path

Every MCP call arrives with a `_skill` extract alongside the existing `_adap` extract:

```json
{
  "_skill": {
    "name": "safe-file-reader",
    "version": "1.4.2",
    "manifest_hash": "sha256:...",
    "publisher_fingerprint": "sha256:..."
  }
}
```

Sluice then:

1. Loads the pinned manifest for `(name, version, manifest_hash)` from the local skill store.
2. Verifies the publisher signature on the manifest.
3. Checks the call matches the manifest surface (tool name, host, path).
4. On match, forwards to the existing ADAP + rules path.
5. On mismatch, blocks with one of `reason="skill_manifest_unknown"`, `reason="skill_hash_mismatch"`, `reason="skill_signature_invalid"`, `reason="skill_out_of_scope"`.

### Audit

Every row carries `skill_name`, `skill_version`, `manifest_hash`, `publisher_fingerprint`. If one skill misbehaves once, the fleet-wide sweep is trivial. The stitched trace gains a `skill_gate` block alongside the existing `authority_gate` and `egress_gate`.

## What it does not solve

- **Install-time malware.** A skill that writes `~/.ssh/authorized_keys` during setup, before any tool call Sluice can see. The install step has to run inside a sandbox the user controls, not Sluice.
- **A skill that lies in its manifest.** Signing proves who wrote the manifest, not that the manifest is honest. The honesty check lives in whichever registry you trust, same way npm or PyPI do their reviews.

## Demo plan

Three cases, same `trace/stitched.jsonl` shape as the current ADAP demo. All three stitch on `call_id`, `skill_manifest_hash` and `adap_receipt_id`.

1. Signed `safe-file-reader` reads a workspace file. ALLOW at the skill gate, the ADAP gate and the egress rules. `final_outcome: allowed`.
2. Tampered copy with the same `name` and `version` but a modified source hash. Blocked at the skill gate with `reason="skill_hash_mismatch"`. ADAP and egress blocks absent.
3. `evil-weather` declares only `weather.get` but tries `fs.write`. Blocked at the skill gate with `reason="skill_out_of_scope"`. ADAP and egress blocks absent.

## Scope for v0.7

In scope:
- `sluice/skill/manifest.py` parse and verify manifests.
- `sluice/skill/ingress.py` match an MCP call to the manifest surface, parallel to `sluice/adap/ingress.py`.
- `audit.skill_gate` row shape.
- The three demo cases above.
- Unit tests for each `reason` string.

Out of scope for this cut:
- A registry. The demo uses a local `fixtures/skills/` directory with pre-signed manifests.
- Install-time sandboxing.
- Any UX for publishing a manifest. That is a separate design.

## Open questions

1. Do we treat the `_skill` block as required on every call, or only when the agent declares a skill context? Leaning required-when-declared, soft-pass otherwise, with a config flag to flip to required-always.
2. Who signs the manifest in practice — the publisher, the registry, or both? ADAP's answer is the human + the agent each sign. The equivalent here is the publisher + an optional registry co-signature.
3. Does the manifest hash go into the ADAP `_adap` extract too, so the authority receipt is also bound to the skill version? Cleaner story, one more field to carry.
