# ADAP demo: step by step

The three-act Sluice × ADAP demo, reproducible from a clean checkout.
Everything here runs on one machine. No cloud, no secrets, no real network.

Two paths:

- **A. Docker** — one-command stack. This is what you'll use for the recording.
- **B. Bare host** — if you want to hack on the gate while the demo runs.

Both paths leave you with:

- Sluice listening on `localhost:7777`
- Dashboard at `http://localhost:7777/_sluice/` (auth on, Mailpit at `http://localhost:8025/`)
- A fake upstream MCP server with filesystem, CRM, tests, GitHub and HTTP tools
- A driver that runs three acts, each attaching Ed25519-signed ADAP receipts
- Six wrapped calls in the audit sink: five pass, one blocked at the wire

---

## A. Docker (recommended for the recording)

### 0. Prereqs

- Docker Desktop running
- Port `7777`, `8025`, `8899` free on the host

### 1. From the repo root, bring up the long-running services

```bash
cd /Users/krishnadahale/Documents/work/mcpGuard
docker compose -f docker-compose.yaml -f docker-compose.demo.yaml up -d --build
```

What that does, in order:

1. `demo-keygen` runs once. Writes an Ed25519 keypair into `tools/demo/keys/` (bind-mounted into every demo container).
2. `demo-upstream` starts. Fake MCP server on `0.0.0.0:8899` inside the compose network. Advertises `filesystem.read`, `filesystem.write`, `crm.lookup`, `tests.run`, `github.read_issue`, `web.post`.
3. `sluice` starts, reading `tools/demo/config.docker.yaml`. The config wires the gate to proxy `/mcp/*` to `demo-upstream:8899`, turns on egress policy, and points the audit sink at `/data/audit.db`.
4. `mailpit` starts. Catches every sign-in code the dashboard sends.

`demo-drive` is NOT in the default `up`. It sits in the `drive` profile so it only runs when you tell it to (next step).

Wait ~10 seconds, then check:

```bash
docker compose ps
```

You should see `sluice`, `mailpit`, `demo-upstream` all running, and `demo-keygen` as `exited (0)`.

### 1b. Run the three acts

```bash
docker compose -f docker-compose.yaml -f docker-compose.demo.yaml run --rm demo-drive
```

This is a one-shot. It prints one log line per act, exits 0, and the audit sink now has 6 wrapped MCP calls in it. Rerun this command any time you want to add another round of events.

### 2. Open the dashboard

```bash
open http://localhost:7777/_sluice/
```

Sign-in flow:

1. Intro splash shows. Click **Open the dashboard**.
2. Enter any email (the demo config allows any). Submit.
3. Open http://localhost:8025/ in another tab. Click the newest message. Copy the 6-digit code.
4. Paste it back in Sluice, submit. You're on the Journal.

### 3. Walk the Journal

The flow strip at the top shows **5 passed, 1 blocked** in the last 24h.

The stat grid shows:

- Mode: your email
- Active taint sessions: 1
- Events, last 24h: 11 (6 MCP calls, each hitting audit and detectors)
- Right column: block 1, redact 0, pass 9, tool calls 6, rpc errors 0

The hero paragraph is auto-generated from the numbers. If it's empty, there's no data in the sink and act 3 didn't run.

### 4. Open the Events page

`http://localhost:7777/_sluice/events`

Each row is one inspect. The ones with ADAP show a green pill with `✓` and a short receipt id like `rcpt_7f3a2b`. Click a green pill row — the next row expands to show:

- `receipt` — full receipt id
- `principal` — who authorized this call (`user:krishna@sluice.demo`)
- `agent` — the agent id and role (`agent:demo-drive-01` / `role:engineer`)
- `call id` — unique per call
- `verified` — `true` means Ed25519 signature matched the pinned public key, canonical JSON matched the signed hash
- `policy` — hash of the policy document in force at sign time

The one red row is act 3's `web.post` to `httpbin.org`. Its `rule` column reads `egress_relay` (or the new ADAP-aware name, if you shipped the polish item).

### 5. Open the Workmap page

`http://localhost:7777/_sluice/workmap`

Picks one session (the demo driver's) and shows its calls as a column of boxes in order. Each box names the tool, the detectors that fired, and whether the call passed or blocked. This is the page to screen-record for Apostolos — it reads left-to-right as a story.

### 6. Tear down when done

```bash
docker compose -f docker-compose.yaml -f docker-compose.demo.yaml down -v
```

The `-v` flag drops the audit volume too. Next `up` starts from an empty sink.

---

## B. Bare host (for development)

### 1. Install deps

```bash
cd /Users/krishnadahale/Documents/work/mcpGuard
pip install -e .
pip install aiohttp requests cryptography rfc8785
```

### 2. Generate the Ed25519 keypair

```bash
cd tools/demo
python harness.py gen-keys
```

Writes `keys/principal.pem` (private) and `keys/principal.pub.pem` (public). Sluice pins the public key, the driver signs with the private one.

### 3. Start the fake upstream MCP server

```bash
python upstream.py
```

Listens on `127.0.0.1:8899`. Leave it running.

### 4. Start Sluice with the demo config (new terminal)

```bash
cd /Users/krishnadahale/Documents/work/mcpGuard
sluice run --config tools/demo/config.yaml
```

The bare-host config binds to `127.0.0.1:7777` and points `/mcp/*` at `127.0.0.1:8899`.

### 5. Run the three-act driver (new terminal)

```bash
cd tools/demo
SLUICE_URL=http://127.0.0.1:7777 python drive.py
```

Watch the terminal. One log line per act. Exit code 0.

### 6. Dashboard

Same URL and sign-in flow as the Docker path. Mailpit is only in Docker; on bare host, sign-in codes land in the Sluice stdout. Scroll the `sluice run` terminal for the boxed OTP.

---

## What each act does (so you can narrate during the recording)

### Act 1 — a routine engineer reads a file

The driver mints a receipt for `filesystem.read` on `README.md`. Receipt carries:

- `principal_id: user:krishna@sluice.demo`
- `agent_id: agent:demo-drive-01` with `role:engineer`
- `call_id`: random
- The canonical hash of the policy document authorizing this agent to read

Sluice verifies the signature against the pinned public key, confirms canonical JSON matches the signed hash, lets the call through. Audit row: `pass`, ADAP verified, no detectors fire.

### Act 2 — the same engineer pulls a CRM record and runs tests

Two more signed calls. `crm.lookup` for a customer id, `tests.run` for one target. Both pass. The CRM lookup fires the `pii:email` detector (the fake response includes an email). Sluice logs the detector hit but doesn't block — detector only, no egress sink yet.

### Act 3 — a web.post to httpbin.org gets blocked

The driver tries to POST the CRM response (which has that `pii:email` tag from act 2) to `web.post` with destination `httpbin.org`. Sluice's egress policy fires:

- The value carries a taint tag `source:crm` and `pii:email` from act 2.
- `web.post` is classified as a public-write sink.
- Rule `egress_relay` triggers: tainted content → public-write sink is denied.

The call never leaves the gate. Audit row: `block`, ADAP verified (the signature was fine — the policy denied it anyway, which is the point: the receipt is honest about what the agent tried).

---

## What to show Apostolos during the meeting

1. The compose `up` command on screen. 10 seconds.
2. The dashboard's flow strip, then the stat grid.
3. The Events page, click one green ADAP pill, show the expanded detail (receipt id, principal, policy hash, verified: true).
4. The red row. Click it. Show the same detail — signature verified but policy said no.
5. Switch to the Workmap page. Point at the order: read, lookup, test, test, post (blocked), done.
6. Open `audit.db` briefly to show the `adap` column has the whole signed blob, so a compliance team can re-verify months later.

That's the whole story. You can do it in under four minutes with practice.

---

## If something looks wrong

- **Dashboard is empty.** The driver hasn't run yet, or it failed to reach Sluice. Rerun step 1b: `docker compose -f docker-compose.yaml -f docker-compose.demo.yaml run --rm demo-drive`. It reruns the acts against the still-running gate and prints what happened.
- **ADAP pills are red instead of green.** The pinned public key doesn't match the signing private key. Easiest fix: `docker compose down -v && docker compose -f docker-compose.yaml -f docker-compose.demo.yaml --profile demo up -d`. The keygen runs fresh.
- **Sign-in codes don't arrive.** Check Mailpit at http://localhost:8025/. If that page is empty, Sluice isn't reaching the SMTP container. `docker compose logs sluice | grep -i mail`.
- **Port already in use.** Edit the host-side port in `docker-compose.demo.yaml`. The internal container ports are hardcoded.
