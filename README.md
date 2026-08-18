# CyberSentinel

An AI-assisted, **defensive-only** security command centre. Two capabilities in one dashboard:

1. **A URL security gateway** — analyses a link *before* the destination loads, and shows an
   explainable 0–100 risk score with a BACK / PROCEED decision page.
2. **Authorized local-network monitoring** — passive device discovery, traffic statistics,
   anomaly detection, device risk scoring, event correlation, incidents, live alerts and
   evidence-cited reports.

The organising principle: **numbers are computed, prose is generated, and the two never swap
jobs.** A deterministic engine produces every score, band and severity. The language model only
interprets evidence that already exists in the database, and cites it.

---

## What it will not do

These are enforced in code and covered by tests, not just documented:

- **No fabrication.** Every AI claim must resolve to a stored record. A grounding guard rejects
  invented numbers, invented identifiers, causal language between correlated events, and
  overclaiming. On rejection the system shows a deterministic summary instead, clearly labelled.
- **No guessing when evidence is missing.** Insufficient evidence yields `UNKNOWN`, never a
  reassuring `LOW`. Two independent gates enforce this: a coverage floor, and a requirement that
  something was actually *observed* about the destination rather than merely inferred from its
  URL string.
- **No unmasking.** Where infrastructure is anonymising, the UI states `Original IP: Not
  observable` and no claim is made about any person.
- **No causal claims.** Correlated events are always "potentially related", with the basis for
  each link shown and scored.
- **No unauthorized monitoring.** The monitor refuses to start in live mode without an explicit
  CIDR allowlist and an operator acknowledgement, and the backend independently refuses any batch
  whose claimed scope does not match its own configuration.
- **No unsafe scanning.** Scheme allowlist, SSRF guard re-checked at every redirect hop, timeouts,
  a redirect cap, a byte cap, no cookies, no credentials, and downloads are never followed or
  executed.

---

## Quick start

```bash
cp .env.example .env
# Fill in POSTGRES_PASSWORD, SECRET_KEY (32+ chars), SERVICE_TOKEN, MAC_HASH_SALT
# and BOOTSTRAP_ADMIN_EMAIL / BOOTSTRAP_ADMIN_PASSWORD.

docker compose up -d --build
```

- Dashboard — <http://localhost:8080>
- API docs — <http://localhost:8000/docs> (development only)
- Health — <http://localhost:8000/health/ready>

The AI layer is optional, and provider-neutral. Without credentials the system still scans,
scores, detects, correlates, alerts and reports; only the generated prose is replaced by a
deterministic summary that carries the same evidence.

```bash
# Anthropic directly
ANTHROPIC_API_KEY=sk-ant-...            LLM_MODEL=claude-opus-5

# or any OpenAI-compatible endpoint (OpenRouter, vLLM, LM Studio)
LLM_API_KEY=sk-or-...                   LLM_MODEL=anthropic/claude-sonnet-4.6
LLM_BASE_URL=https://openrouter.ai/api/v1
```

The network monitor is opt-in and off by default:

```bash
docker compose --profile monitor up -d      # replays a synthetic capture (MONITOR_MODE=fixture)
```

Set `MONITOR_MODE=live` and populate `AUTHORIZED_CIDRS` + `AUTHORIZATION_ACK` only for networks
you are explicitly authorized to monitor.

---

## The controlled demo

```bash
./scripts/run_demo.sh
```

Runs the whole chain against synthetic data, touching no real network and contacting no real host:

1. a suspicious link is scanned and shown in the gateway
2. the operator chooses BACK; the decision is audited
3. an unrecognised device appears on the authorized lab network
4. a device *with an established baseline* shows an anomalous egress spike to a destination never
   seen on this network before
5. correlation groups these as potentially related and raises one incident
6. an alert is delivered live
7. the agent narrates the chain from stored evidence
8. an incident report is produced with its evidence appendix

Reset between runs with `python3 scripts/reset_demo.py --database-url "$DATABASE_URL"`. The audit
log is deliberately preserved.

> The demo scans a decoy page on loopback, which the SSRF guard blocks by default. The exception
> lives in `docker-compose.demo.yml` so it is visible rather than hidden in a default. Never set
> `ALLOW_PRIVATE_SCAN_TARGETS=true` on a real deployment.

---

## Architecture

```
backend/          FastAPI · deterministic scoring · correlation · agent · WebSocket
frontend/         React + TypeScript SOC dashboard (17 pages) + gateway interstitial
network-monitor/  passive, CIDR-gated observation; live and fixture modes
docker/           images, nginx, Postgres init
docs/             architecture, schema, API contracts, agent, scoring, roadmap
scripts/          controlled demo, decoy server, reset
```

Requests flow `api → services → db`; services never import from `api`, and the agent depends on
services and never the reverse — remove the LLM entirely and everything still works.

Full detail in [`docs/architecture.md`](docs/architecture.md). The other design documents are
[`database-schema.md`](docs/database-schema.md), [`api-contracts.md`](docs/api-contracts.md),
[`ai-agent.md`](docs/ai-agent.md), [`risk-scoring.md`](docs/risk-scoring.md) and
[`roadmap.md`](docs/roadmap.md).

---

## Development

```bash
# Backend
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q                 # 143 tests
DATABASE_URL=... .venv/bin/uvicorn app.main:app --reload

# Frontend
cd frontend
npm install
npm run dev            # proxies /api and /ws to localhost:8000
npm run typecheck
```

Tests run against SQLite and need no container. The scoring tests are golden-file style: a weight
change that moves any of them has to be a conscious decision.

---

## Scoring, in one paragraph

Each signal is a pure function over extracted facts returning a strength in `[0,1]`; its
contribution is `weight × strength`, and the sum is capped at 100. Bands are LOW 0–20, MEDIUM
21–50, HIGH 51–75, CRITICAL 76–100. Confidence is reported **separately** from the score — a
score of 78 at confidence 0.41 is shown as "78, low confidence", never as a lower score. Every
evaluated signal is persisted, including the ones that could not be checked, which is what makes
an explanation auditable months later and gives the AI layer something to cite instead of infer.

Weights are versioned and immutable; `POST /api/v1/config/scoring/preview` replays stored features
through candidate weights and reports the band migrations before anything is activated.

---

## Security posture of the application itself

argon2id password hashing · JWT access tokens with rotating single-use refresh tokens · role gate
(`viewer` / `analyst` / `admin`) · per-IP and per-user rate limits · HSTS, CSP, frame-deny and
referrer policy · Pydantic validation at every boundary · parameterised queries throughout ·
append-only audit log covering auth, scans, gateway decisions, config changes and exports ·
secrets exclusively from environment variables, never stored in or returned by the API ·
non-root containers with `no-new-privileges`.

---

## Scope

Academic and defensive. It is not a penetration-testing tool, it does not attack, block, or
de-anonymise anything, and its recommendations are advisory rows that a human acts on.
# cyberhook
