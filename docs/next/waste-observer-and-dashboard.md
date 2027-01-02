# Next feature — token waste observer and session dashboard

Source: product engineering direction. Give Sluice a second reason to deploy beyond security. Make it visible as a running service with a dashboard, not just a library a user wires up.

## Problem

Sluice sits between the agent and the tool and already watches every call. Two things that are visible from where it sits are not surfaced today.

Repeated identical tool calls in one session. The agent asks for the same thing twice (or ten times), gets the same bytes back, and burns the model context each time. This is observable from the wire. Sluice already hashes call bodies.

Calls that got blocked. The agent paid for an LLM round-trip, generated a tool_call, and Sluice refused it. The round-trip is sunk cost. Counting these tells the user how much of their spend is going to work the proxy threw away.

Neither number tells the user what they spent on prompt tokens, because Sluice does not see the prompt. That is the honest limit of what this feature measures. Framing has to respect it.

## Scope and non-goals

In scope.

- Count repeated calls per session, keyed on a normalized hash of the tool_call body.
- Estimate response-side tokens from payload bytes using a cheap tokenizer or a documented bytes-per-token heuristic.
- Count calls Sluice blocked and estimate the response tokens that would have flowed.
- Surface all of this in `sluice report` as a "Possible waste" block.
- Ship a small web dashboard that renders live sessions, event timelines, blocked calls, citations (when DPOLens is wired), and the new waste block.
- Package Sluice and the dashboard behind one `docker compose up`.

Non-goals.

- Actual caching of tool results. Changes semantics. Risk of cross-session leaks. Deferred until users have looked at the waste report and asked for it.
- Prompt-side token counting. Sluice does not see the prompt. We never claim it.
- A general analytics product. One page, local only, read-only on the audit SQLite.
- Multi-tenant auth on the dashboard. Local demo surface. If a user wants it on the internet, they put it behind their own ingress.

## Honest framing

The report line reads "Possible waste" not "wasted tokens." The distinction matters.

"Possible waste" says Sluice saw repeated identical calls or blocked calls, and here is the response-side byte count. Whether they were actually waste depends on whether the tool is idempotent, which Sluice does not know in general.

"Wasted tokens" would be a claim about the model side, which Sluice never saw.

The token count is labelled "approx" in the output. The approximation method is named in a footer line. Users who want exact can configure a tokenizer.

## Design decisions

**Decision 1. Response bytes to tokens uses a configurable method, default is the 4-bytes-per-token heuristic.** No new required dep. Users who want precision set `waste.tokenizer: "tiktoken-cl100k"` or `"anthropic"` and we load it on demand. The default stays honest because the output says "approx" and names the method.

**Decision 2. Repeat detection is per-session, not cross-session.** Cross-session would need stable call shape across different agent processes with different pseudonym spaces. Not worth the complexity for v1. One session, one dedup space.

**Decision 3. The hash is over the normalized tool_call body, not the full JSON-RPC envelope.** We strip the id and any volatile fields (timestamps if present), and canonicalize whitespace. Two calls with the same tool and args hash the same.

**Decision 4. The dashboard is server-rendered Python, not a SPA.** Lives in the Sluice repo, no separate package, no JS build. One `FastAPI` app (reusing whatever Sluice already uses for its HTTP transport) that reads the audit SQLite and renders a few pages. Fewer moving parts, easier to demo, easier to review.

**Decision 5. The dashboard is read-only.** No write endpoints. Cannot delete events, cannot modify config. If the user wants to change Sluice's behavior, they edit the config file and restart. This keeps the dashboard safe to leave running.

**Decision 6. Compose stack is additive, not a rewrite.** The existing `sluice` command still works as it did. Compose just wraps it next to the dashboard and a Postgres-free SQLite volume. Nothing new in the hot path.

**Decision 7. Waste computation is cold-path.** It runs when a session closes or when the dashboard requests it, over the audit SQLite. Never in the request path. Zero cost per call in flight.

## Step 1. Waste observer (1 to 2 days)

Six touch points.

**`sluice/waste/`** new module.
- `hasher.py`. `normalize_call_body(body: dict) -> str` strips volatile fields and canonicalizes. `hash_call_body(body: dict) -> str` returns sha256 hex of the normalized form.
- `tokenizer.py`. `TokenEstimator` protocol with `estimate(data: bytes) -> int`. Three implementations: `BytesHeuristic` (default, bytes // 4), `TiktokenEstimator` (loaded on demand), `AnthropicEstimator` (loaded on demand).
- `aggregator.py`. `aggregate_session_waste(audit_db, session_id) -> WasteReport` reads the audit rows for one session and produces repeats and block summaries.

**`sluice/waste/view.py`** dataclasses. `RepeatedCall`, `BlockedCallSummary`, `WasteReport`.

**`sluice/audit/sqlite.py`** add two columns to the event table via ALTER TABLE. `call_hash TEXT` and `response_bytes INTEGER`. Populate on write. Backfill is unnecessary because old rows contribute nothing to the new report and the aggregator treats NULL as "not measured."

**`sluice/proxy/pipeline.py`** compute and record `call_hash` and `response_bytes` on every event. Costs one hash and one len() per call. Measured delta expected to be below 5 microseconds per call.

**`sluice/config/schema.py`** new `WasteConfig` block.

```yaml
waste:
  enabled: true
  tokenizer: "bytes_heuristic"   # or "tiktoken_cl100k" or "anthropic"
```

**`sluice/cli/report.py`** render the waste block when the report has one.

Output format.

```
Possible waste
  Repeated calls: 3 groups
    fetch_url (same args)          4 calls   approx 9,600 tokens total
    search_docs (same args)        2 calls   approx 3,200 tokens total
    list_files (same args)         2 calls   approx 120 tokens total
  Blocked calls: 2
    gmail.send (egress policy)     approx 400 response tokens would have flowed
    fetch_url (taint leak)         approx 2,400 response tokens would have flowed
  Tokenizer: bytes_heuristic (approx 4 bytes per token). Configure sluice.waste.tokenizer for precision.
```

## Step 2. Dashboard (2 to 3 days)

Minimal surface. Three pages.

**`/sessions`** list of recent sessions. Columns are session id, start time, end time, event count, blocked count, waste summary.

**`/session/{id}`** one session. Timeline of events with filter tabs for all, blocked, repeated, tainted. Side panel with the waste block and citations if present.

**`/session/{id}/event/{event_id}`** one event. Raw preview (already redacted by Sluice's existing preview logic), detector labels, rule that fired, citations, hash and response bytes.

**Six touch points.**

**`sluice/dashboard/`** new module.
- `app.py`. FastAPI app. Three route handlers, one dependency injector for the audit SQLite path.
- `templates/`. Three Jinja templates (`sessions.html`, `session.html`, `event.html`), one base layout. Zero JS.
- `static/style.css`. ~100 lines of plain CSS. No framework.

**`sluice/cli/__init__.py`** new `sluice dashboard` subcommand. Runs the FastAPI app with uvicorn on `--host` and `--port`, defaults `127.0.0.1:8787`.

**`pyproject.toml`** add `fastapi`, `uvicorn`, `jinja2` as optional dep group `dashboard`. The base install does not pull them. `pip install sluice[dashboard]` does.

**`Dockerfile.dashboard`** new file. Multi-stage image that installs `sluice[dashboard]` and runs `sluice dashboard`. ~15 lines.

**`docker-compose.yaml`** at repo root. Two services. `sluice` (the proxy) and `dashboard` (the FastAPI app). Shared named volume for `audit.db`. One port exposed, 8787.

**`README.md`** one new paragraph with the `docker compose up` sequence and a screenshot placeholder for the dashboard.

## Step 3. Deferred — actual caching

Not in this PR. Noted here so reviewers know the roadmap.

If this would land later, the shape would be a per-tool `cache: {ttl: 300}` config block, opt-in only, keyed on the same normalized call hash we already compute. The hot path checks the cache before forwarding, serves on hit, forwards and populates on miss. Cache storage is per-session in memory with a bounded LRU, never cross-session. TTL is per-tool, never a global default, because tool semantics vary.

The reason to defer. Caching changes observable behavior. In a security proxy a cache that leaks a tainted result across two different principals would be a correctness bug worse than the feature was worth. Ship observability first. Let users ask for caching once they have the numbers and know which tools they want it on.

## Tests

Observer.

- `normalize_call_body` strips request id and volatile fields, two bodies that differ only in id hash the same.
- `hash_call_body` is stable across runs.
- `BytesHeuristic.estimate(b)` returns `len(b) // 4`.
- `aggregate_session_waste` returns the right groups on a seeded audit DB. Three identical calls produce one group with count 3.
- Blocked call accounting honors the SQLite decision column.

Dashboard.

- `/sessions` renders when the DB is empty (no crash, says "no sessions").
- `/session/{id}` renders a session with repeats, blocked calls, and citations together.
- `/session/{id}/event/{id}` renders a tainted event without exposing the raw matched value.
- The FastAPI app refuses POST on every route (read-only invariant).

End-to-end.

- `docker compose up`, drive a short demo session through Sluice, open the dashboard, see the session, see one repeated call, see one blocked call.

## Observability

Three counters in `sluice report`.

```
Events observed: 142
Repeated-call groups: 3
Possible response tokens reusable (approx): 12,920
Blocked calls: 2
```

One structured log event on Sluice side.

- `waste_report_rendered` at INFO when the report block is produced, with `(session_id, repeat_groups, blocked_count, estimate_method)`.

## Risks and how to not trip them

**The honest framing can erode under product pressure.** Resist. If marketing wants the headline "we saw you waste 10,000 tokens" the correct answer stays "no, we saw possible waste of about 10,000 response tokens, and here is the method we estimated with." Put this in the README out loud so it does not quietly drift.

**The dashboard going on the internet.** It is read-only but the data is sensitive (event previews, hashes, taint graph). The compose binds it to 127.0.0.1 by default. The README says in one line that exposing it publicly is on the operator. We never add auth in v1. Users who need auth put it behind their own ingress.

**Hash collisions across unrelated tools.** The normalized form must include the tool name, not just args. Otherwise two different tools with the same args hash the same. Covered in the test for `hash_call_body`.

**Adding fastapi to the base install by accident.** The dashboard dep group is optional and must stay optional. CI should run the base install tests without the dashboard group to catch regressions.

## Starting line

Step 1 is independent and shippable. Start there. The SQLite ALTER TABLE migration is additive. Once the observer is in, Step 2 (dashboard) reads what Step 1 wrote and is a straight Python web app. Both can land in one PR or two. If you want it to look like real product progress week over week, two PRs read better.
