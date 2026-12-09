# Policy presets

Sluice ships two kinds of bundled preset.

## Per-server presets

These attach rules to one upstream name (`filesystem`, `github`, `slack`, `postgres`, `brave-search`):

```yaml
include:
  - preset:github
```

`sluice presets list|show|apply` manages them. Each file is a list of detector rules scoped with `upstream:`.

## Source/sink flow presets

A per-server rule only sees one endpoint at a time. Leak risk is a **flow**: where the value came from, and where it is going.

Tool tags:

| Tag | Meaning |
|---|---|
| `read` | Looks at data (files, queries, issue lists) |
| `internal-write` | Writes that stay on the same machine / store |
| `public-write` | Leaves the org (email, Slack, GitHub issue, webhook) |
| `irreversible` | Delete / drop / merge / payment-shaped |

Defaults live in `sluice/policy/tags.py` for filesystem, github, slack, and postgres. Override per upstream:

```yaml
upstreams:
  - name: filesystem
    transport: stdio
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
    tool_tags:
      read_file: read
      write_file: internal-write

include:
  - preset:no-read-to-public-write
  - preset:no-anything-to-irreversible
```

Untagged tools are treated as `internal-write` (permissive). A `taint_leak` with `source_tag` / `sink_tag` only matches when both sides line up. Taint without a matching flow rule still uses the usual taint fallback (block).

`read_file` → `write_file` is usually noise. `read_file` → `create_issue` / `slack_post_message` is the scary path and is what `preset:no-read-to-public-write` blocks.
