# CyberSentinel — Technical Architecture

**Scope:** defensive security only. URL/link risk analysis before navigation, plus monitoring of networks the operator is explicitly authorized to monitor. No offensive tooling, no de-anonymisation, no credential handling on third-party sites.

---

## 1. System overview

CyberSentinel is three deployable units plus a database, wired together by an internal event bus and a WebSocket fan-out:

| Unit | Runtime | Responsibility |
|---|---|---|
| `backend/` | Python 3.12 / FastAPI / Uvicorn | API, auth, URL scanning, deterministic scoring, AI agent orchestration, correlation, incidents, WS server |
| `network-monitor/` | Python 3.12 worker | Authorized passive LAN observation; ships observations to backend over an authenticated internal API |
| `frontend/` | React 18 + TypeScript + Vite, served by nginx | 17-page SOC dashboard + gateway interstitial |
| PostgreSQL 16 | container | System of record for every scan, observation, signal, incident and audit line |

Design rules that shape everything below:

1. **Scores are computed, never generated.** The scoring engine is pure, deterministic and config-driven. The LLM reads its output; it never produces or adjusts a number.
2. **Evidence-first.** Every AI sentence must reference an evidence object that exists in Postgres. No evidence → the agent says so.
3. **Event-driven core.** Feature modules publish domain events; correlation, alerting, persistence and WS delivery are subscribers. Adding a consumer never modifies a producer.
4. **Safe by construction on the scanning path.** Validation, allowlists, timeouts and redirect caps are enforced in one fetcher, not per-caller.

---

## 2. Component diagram

```mermaid
graph TB
    subgraph Client["Browser"]
        UI["React SOC Dashboard<br/>17 pages"]
        GW["Gateway Interstitial<br/>BACK / PROCEED"]
    end

    subgraph Backend["FastAPI Backend"]
        API["REST API v1<br/>/api/v1/*"]
        WS["WebSocket Server<br/>/ws"]
        AUTH["Auth &amp; RBAC<br/>JWT + argon2"]
        MW["Middleware<br/>rate limit, headers,<br/>audit, request-id"]

        subgraph Scan["URL Scanning"]
            VAL["Input Validator<br/>+ SSRF guard"]
            FETCH["Safe Fetcher<br/>timeouts, redirect cap"]
            FEAT["Feature Extractors<br/>lexical / DNS / TLS /<br/>WHOIS / redirect / reputation"]
        end

        SCORE["Deterministic<br/>Scoring Engine"]
        CORR["Correlation Engine"]
        INC["Incident Manager"]

        subgraph Agent["CyberSentinel Agent"]
            ROUTER["Tool Router"]
            TOOLS["9 Structured Tools"]
            GUARD["Grounding Guard"]
        end

        BUS(("Async Event Bus"))
        REP["Report Generator"]
    end

    subgraph Monitor["network-monitor"]
        AUTHZ["CIDR Authorization Gate"]
        DISC["Device Discovery<br/>ARP / mDNS"]
        STATS["Traffic Statistics"]
        ANOM["Anomaly Detectors"]
    end

    DB[("PostgreSQL 16")]
    LLM["LLM Provider<br/>structured tool calling"]
    EXT["Reputation / WHOIS / DNS<br/>providers (pluggable)"]

    UI -->|HTTPS| API
    GW -->|HTTPS| API
    UI <-->|WSS| WS
    API --> AUTH
    API --> MW
    API --> VAL --> FETCH --> FEAT --> SCORE
    FEAT -.-> EXT
    SCORE --> BUS
    AUTHZ --> DISC --> STATS --> ANOM
    ANOM -->|internal API<br/>service token| API
    BUS --> CORR --> INC --> BUS
    BUS --> WS
    BUS --> DB
    API --> ROUTER --> TOOLS
    TOOLS --> DB
    ROUTER <--> LLM
    ROUTER --> GUARD --> API
    REP --> DB
    API --> DB
    SCORE --> DB
    INC --> DB
```

---

## 3. Backend layering

```
backend/app/
  api/v1/          HTTP surface only: validation, auth dep, response models. No business logic.
  core/            settings, security, logging, rate limit, exceptions, deps
  db/models/       SQLAlchemy 2.x ORM models (one module per domain)
  schemas/         Pydantic request/response + evidence contracts
  services/
    url_scanner/   validator, fetcher, extractors, orchestrator
    scoring/       weights config, signal ledger, band + confidence calc
    correlation/   windows, rules, entity graph
    incidents/     lifecycle, dedup, timeline
    reports/       templating, export
  agent/           runner, router, prompts, grounding guard
  agent/tools/     one module per tool, each with a JSON Schema in/out
  events/          bus, event types, subscribers
  ws/              connection manager, channels, auth
  workers/         background tasks (rescan, retention, scheduled reports)
```

Dependency direction is strictly inward: `api → services → db`. Services never import from `api`. The agent depends on services, never the reverse — so removing the LLM entirely leaves a fully functional scanner and monitor.

---

## 4. Event architecture

### 4.1 Bus

An in-process `asyncio` pub/sub bus (`app/events/bus.py`) with typed events. Publishers `await bus.publish(event)`; subscribers register handlers at startup. Handlers run in supervised tasks — a failing subscriber is logged and isolated, it never fails the publisher.

The bus interface is deliberately narrow (`publish`, `subscribe`) so it can be swapped for Redis Streams or NATS later without touching producers.

### 4.2 Event catalog

| Event | Producer | Primary consumers | Payload core |
|---|---|---|---|
| `URL_SCANNED` | scan orchestrator | persistence, WS `scans`, correlation | `scan_id, url_hash, domain, score, band, confidence` |
| `THREAT_DETECTED` | scoring engine (band ≥ HIGH) | incidents, alerts, WS `threats` | `detection_id, scan_id?, device_id?, category, severity` |
| `DEVICE_DISCOVERED` | network-monitor | persistence, WS `network`, correlation | `device_id, mac_hash, ip, first_seen, is_new` |
| `TRAFFIC_ANOMALY` | anomaly detectors | correlation, alerts, WS `network` | `anomaly_id, device_id, kind, observed, baseline, deviation` |
| `DEVICE_RISK_CHANGED` | device risk scorer | WS `network`, correlation | `device_id, old_score, new_score, drivers[]` |
| `INCIDENT_CREATED` | correlation engine | alerts, WS `incidents`, report queue | `incident_id, severity, related_event_ids[]` |
| `INCIDENT_UPDATED` | incident manager | WS `incidents` | `incident_id, status, change` |
| `ALERT_RAISED` | alert service | WS `alerts` | `alert_id, severity, title, source_ref` |
| `AI_ANALYSIS_READY` | agent runner | WS `agent` | `analysis_id, subject_type, subject_id` |
| `AUDIT_LOGGED` | audit middleware | persistence | `actor_id, action, target, ip` |

Every event carries an envelope: `event_id (uuid7), type, occurred_at (UTC), correlation_id, actor, payload`. `correlation_id` is the request id for user-initiated work and the observation batch id for monitor-initiated work — it is what lets the Timeline page stitch a chain together.

### 4.3 Ordering and delivery

Single-process bus → per-publisher ordering is preserved. Delivery is at-most-once in memory; **durability comes from the DB write, not the bus**. Every event that matters is written to `network_events` / `url_scans` / `incident_events` by a persistence subscriber before fan-out, so a dropped WS frame is recoverable via the replay cursor (§5.3).

---

## 5. Real-time flow

### 5.1 URL scan (user-initiated)

```mermaid
sequenceDiagram
    participant U as User
    participant F as Frontend
    participant A as API
    participant S as Scanner
    participant E as Scoring Engine
    participant B as Event Bus
    participant G as Agent
    participant W as WebSocket

    U->>F: paste / click suspicious link
    F->>A: POST /api/v1/scans {url}
    A->>S: validate → safe fetch → extract features
    S->>E: signals[]
    E-->>A: score, band, confidence, contributions[]
    A->>B: publish URL_SCANNED (+ THREAT_DETECTED if band ≥ HIGH)
    A-->>F: 201 {scan_id, score, band, evidence}
    F->>U: Scan Result / Gateway page (BACK · PROCEED)
    B->>W: fan-out to channel "scans"
    A->>G: async explain(scan_id)
    G->>G: tool calls over stored evidence → grounding guard
    G->>B: publish AI_ANALYSIS_READY
    B->>W: fan-out to channel "agent"
    W-->>F: explanation streams into the open Scan Result page
```

The score reaches the user **before** the LLM is consulted. The AI explanation is an enrichment that arrives afterwards over WS; if the LLM is down, the page still shows the full deterministic verdict.

### 5.2 Network chain (monitor-initiated)

```mermaid
sequenceDiagram
    participant M as network-monitor
    participant A as API (internal)
    participant B as Event Bus
    participant C as Correlation Engine
    participant I as Incident Manager
    participant W as WebSocket
    participant F as Dashboard

    M->>A: POST /internal/observations (batch, service token)
    A->>B: DEVICE_DISCOVERED, TRAFFIC_ANOMALY
    B->>C: evaluate windows (time · entity · pattern)
    C->>I: candidate: N potentially related events
    I->>B: INCIDENT_CREATED (severity from rule, not LLM)
    B->>W: channels "network", "incidents", "alerts"
    W-->>F: live map update + incident card + toast alert
```

### 5.3 WebSocket contract

- Endpoint `/ws?token=<jwt>`; the token is validated on upgrade, and the connection inherits the user's role.
- Client sends `{"action":"subscribe","channels":["alerts","network"]}`.
- Channels: `alerts`, `network`, `scans`, `threats`, `incidents`, `agent`, `system`.
- Server frames: `{"channel", "event", "seq", "ts", "data"}`.
- Heartbeat: server `ping` every 20s, client must `pong` within 10s.
- Reconnect: client sends `last_seq`; the server replays missed events from the DB for that channel (bounded window), then resumes live. This is why durability lives in Postgres rather than the bus.
- Backpressure: per-connection bounded queue; on overflow the server drops to a `{"event":"resync_required"}` frame instead of buffering without limit.

---

## 6. Security architecture

**Of the scanning path**
- Scheme allowlist (`http`, `https` only); length cap; unicode normalisation with explicit punycode/homograph detection.
- SSRF guard: resolve first, reject loopback / link-local / RFC1918 / CGNAT / multicast / reserved ranges, re-check after every redirect hop.
- One shared fetcher: connect+read timeouts, max 5 redirects, response byte cap, `Accept` limited to text/html, cookies disabled, no auth headers, no form submission, **downloads are never followed or executed**.
- Outbound calls to reputation/WHOIS providers are cached and rate-limited; provider keys come from env vars only.

**Of the monitor**
- Passive only. Explicit `AUTHORIZED_CIDRS` env allowlist plus an operator acknowledgement record persisted in `audit_logs`; anything outside the allowlist is refused at startup, not filtered later.
- No payload capture — metadata and counters only. MAC addresses are stored hashed with a deployment salt.

**Of the application**
- argon2id password hashing; JWT access (15 min) + rotating refresh (7 d); roles `admin` / `analyst` / `viewer`.
- Rate limits per IP and per user on auth and scan endpoints.
- Security headers: HSTS, `X-Content-Type-Options`, `X-Frame-Options: DENY`, strict CSP, `Referrer-Policy: no-referrer`.
- Pydantic validation on every boundary; parameterised queries throughout (no string-built SQL).
- Append-only `audit_logs` for auth events, scans, proceed-clicks, config changes, report exports.
- Secrets exclusively via environment variables; `.env.example` documents names, never values.

**Explicit non-capabilities** (enforced in prompt, code and UI copy)
- VPN/Tor: the UI shows `Original IP: Not observable`. CyberSentinel never claims to unmask a VPN or Tor user.
- Correlation is reported as *potentially related events*, never as cause.
- When evidence coverage is insufficient the band is `UNKNOWN` — not a guessed LOW.

---

## 7. Deployment topology

```mermaid
graph LR
    subgraph compose["docker-compose"]
        N["nginx<br/>frontend + reverse proxy"]
        BE["backend<br/>uvicorn, non-root"]
        NM["network-monitor<br/>non-root, host net (opt-in)"]
        PG[("postgres:16<br/>named volume")]
    end
    Browser --> N --> BE --> PG
    NM -->|service token| BE
```

Healthchecks on all three services; backend entrypoint runs `alembic upgrade head` before serving. The monitor is opt-in (`profiles: [monitor]`) so the stack runs fully without touching any network interface — required for the fixture-mode demo.

---

## 8. Technology decisions

| Decision | Choice | Why |
|---|---|---|
| Bus | in-process asyncio | zero ops for an academic deploy; narrow interface allows swap to Redis/NATS |
| Real-time | native FastAPI WebSockets | one protocol for 7 channels; SSE can't carry client subscribe |
| ORM | SQLAlchemy 2.0 async + Alembic | typed models, reviewable migrations |
| Scoring | pure Python + YAML config | deterministic, unit-testable with golden files, tunable without redeploy |
| LLM access | structured tool calling, JSON-schema-validated | prevents free-form fabrication; tool outputs are the only facts in context |
| Frontend state | TanStack Query + a small WS store | server state cached by query, live deltas patched in |
