<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-lockup.svg">
    <img src="docs/assets/logo-lockup.svg" alt="Sluice" width="280">
  </picture>
</p>

<p align="center">
    <em>The MCP gate that remembers what your agent already saw.</em>
</p>

<p align="center">
  <a href="https://pypi.org/project/sluice-taint/"><img src="https://img.shields.io/pypi/v/sluice-taint" alt="PyPI version"></a>
</p>

---

Agents do not just answer questions. They reach into files, databases, APIs, and inboxes through MCP. Each hop is another place data can leave the session.

Sluice is a local gate on that path. It inspects JSON-RPC in both directions, applies YAML policy, remembers sensitive values for the rest of the session, and can refuse a sink that is not allowed to receive a real value. If the model tries to ship a remembered secret somewhere new, the call does not go through.

It runs on your machine. It is not a hosted service and not an LLM judge.

## How it works

Every message walks one pipeline: taint recall, detectors, policy, optional egress check, audit, then the router.

```mermaid
flowchart LR
    subgraph client [Your machine]
        A[Cursor / Claude / curl]
    end

    subgraph sluice [Sluice process]
        T[Transport\nstdio or HTTP]
        P[Pipeline\nscan + policy + taint]
        R[Router\npick upstream]
        D[Dashboard /_sluice/]
        DB[(audit.db)]
    end

    subgraph tools [MCP servers]
        F[filesystem]
        G[github]
        M[mock / others]
    end

    A -->|JSON-RPC| T
    T --> P
    P -->|allow| R
    P -->|block| T
    P --> DB
    R --> F
    R --> G
    R --> M
    F --> R
    G --> R
    M --> R
    R --> P
    P --> T
    T --> A
    D --> DB
```

| Piece | Role |
|---|---|
| `config.yaml` | Upstreams, policy, taint, egress, audit path |
| Transport | stdio for desktop clients; HTTP for servers and Docker |
| Pipeline | Recall, detectors, policy action, egress, audit write |
| Router | Forwards allowed messages to the named MCP upstream |
| Detectors | Secrets, PII, tool poisoning, prompt injection, supply-chain installs |
| Taint store | Session memory of sensitive values (`taint_leak` on reuse) |
| Egress | Terminal sinks by identity; relays by target |
| Audit / dashboard | SQLite log and HTML UI at `/_sluice/` (journal, traffic, workmap, tokens) |

Desktop: `Cursor -> sluice stdio -> MCP server`. Server: `client -> :4444 -> pipeline -> upstream`.

## ADAP receipts

Optional. Off unless `adap.enabled` is set. ADAP (Hardalion) signs whether this agent may make this call for this person. Sluice verifies that receipt in-process (no hop to ADAP), then runs its own egress rules. A signed ALLOW can still be a Sluice BLOCK. The two logs join on `call_id`, `adap_receipt_id`, and `adap_receipt_hash`.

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

Wire contract: [docs/adap-contract-v1.md](docs/adap-contract-v1.md).

## What this is not

Most MCP scanners look at one message. They ask whether this envelope contains a key. Sluice still does that. It also asks a second question: has this value already been inside the session, and is it now leaving through another tool?

A secret in a `read_file` response can be legitimate. The same secret in a later `send_email` is a leak. Sluice stops the second moment.

It does not replace identity, network ACLs, or host-level MCP server approval. Pattern detectors find a first copy. They are not complete DLP. Paraphrase ("the key ends in 9f") has no string to match. Destination policy is the layer that does not inspect the payload.

## A concrete case

The agent calls `read_file` and the response includes `AKIAIOSFODNN7EXAMPLE`. That is allowed. The file contained it.

Two turns later it calls `send_email` with the same string. Sluice blocks that call (`taint_leak`). The first tool was not the problem. The second one was.

<p align="center">
  <img src="docs/assets/demo.gif" alt="Sluice blocking a cross-tool leak" width="720">
</p>

<p align="center">
  <a href="docs/assets/product-tour.mp4">Dashboard tour (MP4, ~40s)</a>
</p>

```bash
bash scripts/demo.sh
python3 -m pytest tests/test_product_stories.py -q
```

Part 1 blocks a secret on an outbound call. Part 2 blocks `read_file` then `send_email` as `taint_leak`. Dashboard tour: [docs/assets/product-tour.mp4](docs/assets/product-tour.mp4). Recording notes: [docs/demo-recording.md](docs/demo-recording.md).

## Install

```bash
pip install --upgrade sluice-taint
```

The CLI command is `sluice`. Package name on PyPI is [sluice-taint](https://pypi.org/project/sluice-taint/).

```bash
sluice init
sluice serve
```

HTTP listen address defaults to `127.0.0.1:4444`. Dashboard: http://127.0.0.1:4444/_sluice/. On loopback with SMTP unset, the verify page shows the sign-in code. Edit `config.yaml` before pointing real traffic at it. After you mint an API token, MCP `POST /` requires `Authorization: Bearer slk_...`.

From source:

```bash
git clone https://github.com/krishyaid-coder/sluice
cd sluice
pip install -e ".[dev]"
sluice init
sluice serve
```

### Cursor / Claude Desktop

Use Sluice as the MCP command instead of the tool server:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "sluice",
      "args": ["stdio", "--config", "/absolute/path/to/config.yaml"]
    }
  }
}
```

Sluice spawns the upstream from your config and speaks MCP on stdin/stdout. Desktop clients should use pip, not Docker.

### Docker (HTTP)

```bash
sluice init
docker compose up --build
```

Dashboard: `http://localhost:7000/_sluice/` (compose maps container port 7000). Codes print in `docker compose logs -f sluice` unless `SLUICE_SMTP_*` is set. Image: `ghcr.io/krishyaid-coder/sluice:0.6.0`.

### ADAP demo (Sluice × Hardalion)

A joint walkthrough, start to finish on one machine. Dashboard is on `7777` in this stack, not `7000`, so the two compose files don't clash.

```bash
docker compose -f docker-compose.yaml -f docker-compose.demo.yaml up -d --build
docker compose -f docker-compose.yaml -f docker-compose.demo.yaml run --rm demo-drive
open http://localhost:7777/_sluice/
```

See [tools/demo/README.md](tools/demo/README.md) for the stack layout and [tools/demo/REPRODUCE.md](tools/demo/REPRODUCE.md) for the step-by-step narration used in the recording.

## Policy

Rules match top to bottom. Actions: `block`, `redact`, `flag`, `pass`, and `pseudonymize` (PII only).

```yaml
policy:
  rules:
    - detector: secrets.*
      action: block
    - detector: pii.*
      action: pseudonymize
    - detector: taint_leak
      action: block
  default_action: flag

taint:
  enabled: true
  min_length: 12
  max_marks: 4096
  min_chunk_length: 8
  partial_length: 8

egress:
  enabled: false
  allow_identities: [filesystem]
  allow_targets: ["https://hooks.example.com"]
```

### Citations

A rule can name DPOLens clause keys. The block stores those keys and nothing else. `sluice report` fetches the text later, as of the block's date, when `compliance.enabled` is true. The API token is read from the environment variable named by `compliance.dpolens_token_env` (default `DPOLENS_TOKEN`). With compliance left off, reports look the same as they do today.

```yaml
policy:
  rules:
    - detector: pii.email
      action: block
      cite:
        - sample-data-protection:6.1
        - gdpr:art-32:para-1:pt-a
compliance:
  enabled: true
  dpolens_url: http://localhost:8080
  dpolens_token_env: DPOLENS_TOKEN
```

See [demo/dpolens/README.md](demo/dpolens/README.md).

Include bundled presets with `include: [preset:filesystem]`. `sluice presets list|show|apply` manages them.

Source/sink presets tag tools as `read`, `internal-write`, `public-write`, or `irreversible`. Example: `preset:no-read-to-public-write` blocks a taint leak from a read tool into Slack, email, or GitHub. Per-upstream `tool_tags` override the catalog. See [docs/presets.md](docs/presets.md).

### Taint

The store remembers matched values in RAM for the session (LRU-capped). On the next outbound body it looks for that string, including base64, URL-encoding, hex (a couple of layers), line wraps, and in-call splits above `min_chunk_length`.

That is still content matching. It will miss a model that only describes the secret. Detectors can still fire on a key *shape* after a transform. Do not treat taint as complete DLP.

### Egress

When `egress.enabled` is true:

- **Terminal sinks** (no destination-shaped argument) may receive a real sensitive value only if the upstream identity is in `allow_identities`. Identity is the command or URL, not the tool name.
- **Relays** (`url`, `to`, `query`, `callback`, and similar args) are allow-by-target, deny-by-default. Allowing `fetch` is not the same as allowing the internet behind it.

Default is off so existing configs do not fail closed overnight.

### Pseudonymize

For PII, `pseudonymize` is a third option besides `block` and `redact`. The model sees `EMAIL_A`. Sluice restores the real value before the tool server. Reverse substitution requires the placeholder to have been emitted to the client this session (`strict_emitted_reverse`, default on). Unknown or unemitted tokens fail closed.

<p align="center">
  <img src="docs/assets/pseudonymize-flow.png" alt="Pseudonymize round trip" width="820">
</p>

Details and limits: [docs/design/pseudonymization.md](docs/design/pseudonymization.md).

## Audit

Every decision is written locally (`~/.sluice/audit.db` by default). `redacted_preview` is a detector label plus a SHA-256 prefix (`secrets.aws_access_key=ab8f...`). The raw body and matched secret are not stored. Propagation edges store a truncated hash.

```bash
sluice logs --since 1h
sluice logs --json
sluice report
sluice report --session sess-a3f9b2c1 --format markdown
```

High-entropy false positives can be allowlisted by hash: `sluice logs --mark-benign <event-id>`. Raw values are not written to that list.

If you ran older builds against real traffic, rotate anything that may have landed in a previous `audit.db`. Current builds do not rewrite old rows.

## Prove it

With default-style secret blocking:

```bash
curl -s -X POST http://127.0.0.1:4444 \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "write_file",
      "arguments": {"content": "key=AKIAIOSFODNN7EXAMPLE"}
    }
  }' | jq
```

Expect a JSON-RPC error, not a forwarded write.

HTTP mode can front several upstreams: `POST /u/<name>` or `POST /` for the default route.

## Metrics

Pipeline latency (developer laptop, 1 KB messages):

```
clean   p50=0.02 ms   p95=0.02 ms
secret  p50=0.61 ms   p95=0.85 ms
```

`python -m sluice.bench.latency --budget` and `python -m sluice.bench.scale --budget` are enforced in CI. Scale covers a filled taint store and 50 KB bodies, not only the 60-byte smoke path.

Gate efficacy on a 31-case labeled corpus (first-seen keys, cross-tool leaks, encodings, splits, relays, benign identifiers). Must-catch and must-allow fail the build. Paraphrase is a documented miss.

```
must-catch TPR       20/20   100%
must-allow FPR        0/8     0%
encoding bypass       0%
paraphrase caught     0/3     (expect 0)
p95 inspect           0.33 ms
```

`python -m sluice.bench.efficacy --budget` is enforced in CI.

## CLI

| Command | Purpose |
|---|---|
| `sluice init` | Write `config.yaml` |
| `sluice serve` | HTTP gate |
| `sluice stdio` | Desktop stdio bridge |
| `sluice logs` | Query the audit log |
| `sluice report` | Per-session summary, including traffic counts |
| `sluice compact` | Replace remembered secrets in stdin with markers (same process as `sluice serve`) |
| `sluice presets` | Bundled policy packs |
| `sluice doctor` | Config and upstream check |
| `sluice version` | Build version |

## Docs

- Setup and validation: [docs/guide.md](docs/guide.md)
- Architecture: [Architecture.md](Architecture.md)
- Presets and tool tags: [docs/presets.md](docs/presets.md)
- Product notes (why / example / fix): [docs/product/features.md](docs/product/features.md)
- Release notes: [docs/releases/v0.6.0.md](docs/releases/v0.6.0.md)

## License

Apache 2.0
