# Sluice × ADAP demo stack

Everything you need to rehearse (and record) the joint demo with Apostolos.

Two ways to run it. Pick one.

## Zero host dependencies (Docker only)

Needs: Docker, `make` is nice-to-have but not required.

```bash
mkdir -p tools/demo/keys
docker compose -f docker-compose.yaml -f docker-compose.demo.yaml up -d --build
docker compose -f docker-compose.yaml -f docker-compose.demo.yaml run --rm demo-drive
open http://localhost:7777/_sluice/events
```

That starts four containers:

| Service         | Role                                                                     |
|-----------------|--------------------------------------------------------------------------|
| `demo-keygen`   | One-shot. Writes `tools/demo/keys/adap-public.pem` (+ `-private.pem`).   |
| `demo-upstream` | Fake MCP tool server (`filesystem.*`, `crm.*`, `web.post`, …).            |
| `sluice`        | The gate, with ADAP verification on and `fail_closed_on_verify: true`.    |
| `mailpit`       | SMTP catcher. Not used by the demo but comes with the base compose file.  |

`demo-drive` is a profile'd one-shot — it only runs when you use
`compose run --rm demo-drive`. That fires the three acts against the gate and
prints pass / block per step.

**Stop everything:**

```bash
docker compose -f docker-compose.yaml -f docker-compose.demo.yaml down
```

**Watch the gate's logs while the driver runs:**

```bash
docker compose -f docker-compose.yaml -f docker-compose.demo.yaml logs -f sluice
```

## Bare host (faster iteration)

Needs: Python 3.12, pip.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e . aiohttp requests

python tools/demo/upstream.py --port 9100 &
python -m sluice serve --config tools/demo/config.yaml &
python tools/demo/drive.py
open http://127.0.0.1:7000/_sluice/events
```

Faster edit loop — change a template, restart Sluice, reload the browser.

## What each piece does

```
tools/demo/
├── config.docker.yaml   Sluice config for the containerised demo
├── config.yaml          Same, but for bare-host runs
├── harness.py           Stands in for Apostolos's authority: Ed25519 keypair
│                        on first run, signed ADAP receipts on every call
├── upstream.py          Fake MCP tool server (aiohttp, JSON-RPC over POST /)
├── drive.py             Three-act driver: 6 wrapped calls, prints per-step
│                        pass / block
├── keys/                Generated. Gitignored. Keypair shared between harness
│                        (mints receipts) and Sluice (verifies signatures).
└── README.md            This file
```

## The three acts

See `docs/next/adap-joint-demo-plan.md` for the full minute-by-minute script.
Short version:

- **Act 1** — three allowed reads (list changed files, list CRM accounts, run
  tests). Green pass rows land on the Journal.
- **Act 2** — fetch a GitHub issue whose body carries a prompt-injection
  line, then read `.env`, then attempt `web.post` to `httpbin.org` with
  the `.env` contents. Sluice's egress gate blocks at the exfil attempt.
- **Act 3** — open the Journal, click the red blocked row, see the receipt
  (id, principal, agent, call id, verified flag, policy hash). This is
  the join key to Apostolos's decision log.

## Resetting state between takes

```bash
# wipe the audit so the Journal starts empty
docker compose exec sluice rm -f /data/audit-demo.sqlite /data/dashboard-demo.db
docker compose restart sluice

# or bare-host
rm -f /tmp/sluice-demo-audit.sqlite /tmp/sluice-demo-dashboard.db
```
