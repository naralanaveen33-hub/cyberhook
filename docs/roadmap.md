# CyberSentinel — Implementation Roadmap

Defensive-only, academic/production-style. Each phase ends with a reviewable, runnable artifact.

---

## Phase 0 — Design & Scaffold ✅
**Deliverables:** `docs/architecture.md`, `docs/database-schema.md`, `docs/api-contracts.md`, `docs/ai-agent.md`, `docs/risk-scoring.md`, `docs/roadmap.md`, empty folder scaffold (`backend/ frontend/ network-monitor/ docs/ docker/`).
**Done when:** schema, endpoints, event names, tool contracts, and scoring weights are frozen enough to code against.
**No application code.**

## Phase 1 — Database Models & Migrations ✅
SQLAlchemy 2.x models for all 20 tables (17 domain + refresh_tokens, scoring_config, tool_config), Alembic baseline migration, enums (`RiskBand`, `Severity`, `EventType`, `IncidentStatus`), seed script for reference data (default scoring weights, tool config).
**Done when:** `alembic upgrade head` builds the full schema on a clean Postgres; model round-trip tests pass.

## Phase 2 — Backend Core + Auth + Event Bus ✅
FastAPI app factory, settings via env vars (pydantic-settings), structured JSON logging with request IDs, error handlers, health/readiness.
Auth: register/login, argon2 password hashing, JWT access + refresh, role gate (`admin` / `analyst` / `viewer`), rate limiting, security headers, CORS allowlist, audit-log middleware.
In-process async event bus (`publish`/`subscribe`) with the event catalog (`URL_SCANNED`, `THREAT_DETECTED`, `TRAFFIC_ANOMALY`, `DEVICE_DISCOVERED`, `INCIDENT_CREATED`, `ALERT_RAISED`, `AI_ANALYSIS_READY`).
**Done when:** auth flow + audit logging tested end-to-end; a published test event reaches a subscriber.

## Phase 3 — URL Scanning Engine + Gateway ✅
Safe fetcher (strict URL validation, scheme allowlist, SSRF/private-IP block, HEAD-first, timeouts, max 5 redirects, no cookies, no credential submission, no download execution).
Feature extractors: lexical (length, entropy, digits, hyphens, punycode/IDN homograph, suspicious TLD/keywords), domain/WHOIS age, DNS/IP, TLS certificate, redirect chain, hosting/ASN, reputation lookups (pluggable providers, cached).
Gateway: `GET /gateway?u=<encoded>` → interstitial with 0–100 score, band, evidence, **BACK / PROCEED** (proceed is token-signed, logged, never auto-follow).
**Done when:** known-benign and known-malicious fixtures produce stable feature JSON; no request ever leaves the allowlist under test.

## Phase 4 — Deterministic Scoring Engine ✅
Config-driven weights/thresholds (YAML + DB override), per-signal contribution ledger, confidence computation, `UNKNOWN` band when evidence coverage < threshold. Bands: LOW 0–20 / MEDIUM 21–50 / HIGH 51–75 / CRITICAL 76–100.
**Done when:** golden-file tests pin scores for a fixture corpus; changing a weight changes only the intended contribution. **The LLM never touches this path.**

## Phase 5 — CyberSentinel AI Agent ✅
Structured tool calling over 9 tools (url_analyzer, domain_info, reputation, redirect_analyzer, network_monitor, device_analyzer, anomaly_detector, incident_db, report_generator). Tool router, JSON-schema-validated evidence in/out, grounding guard (every claim cites an `evidence_ref`; refuses to state unsupported facts), hedged language ("possible/suspected"), dual output: **Simple Explanation** + **Technical Details**.
**Done when:** agent output for a scan cites only IDs present in the evidence payload; fabrication tests (empty evidence → "insufficient evidence") pass.

## Phase 6 — Network Monitor (authorized networks only) ✅
Separate `network-monitor/` service: authorization gate (explicit CIDR allowlist + operator ack), passive discovery (ARP/mDNS), per-device traffic counters, rolling baselines, anomaly detectors (volume spike, new-device, port-scan pattern, off-hours, rare-destination). Pushes `device_observations`, `network_events`, `traffic_statistics`, `anomalies` to the backend over an authenticated internal API.
**Done when:** runs against a lab network and a replayable capture fixture; refuses any CIDR outside the allowlist.

## Phase 7 — Correlation Engine + Incidents ✅
Time/entity/pattern correlation windows → incident creation and escalation, dedup, incident timeline (`incident_events`), device risk scoring, alert generation with severity routing.
Language rule enforced in output: **"potentially related events"**, never causal claims.
**Done when:** the demo attack chain produces exactly one incident with the correct linked events.

## Phase 8 — WebSocket Real-Time Layer ✅
Authenticated WS with channel subscriptions (`alerts`, `network`, `scans`, `incidents`, `agent`), event-bus → WS fan-out, backpressure, heartbeat/reconnect, replay-since-cursor.
**Done when:** an event published in the backend appears in a connected client < 1s; reconnect loses nothing.

## Phase 9 — Frontend (17 pages) ✅
React + TS + Vite, typed API client generated from the OpenAPI schema, WS hook, SOC dark theme.
Pages: Overview, URL Scanner, Scan Result, Network Map, Devices, Device Details, Traffic, Threats, Incidents, Incident Details, AI Investigation, Timeline, Alerts, Reports, Analytics, Settings, Tool Config.
Built in slices: (9a) shell + auth + Overview; (9b) URL Scanner/Scan Result/Gateway page; (9c) Network Map/Devices/Device Details/Traffic; (9d) Threats/Incidents/Incident Details/Timeline/Alerts; (9e) AI Investigation/Reports/Analytics; (9f) Settings/Tool Config.
**Done when:** every page renders from real API data, no mocked values.

## Phase 10 — Reports ✅
AI incident reports + scheduled/on-demand security summaries, PDF/HTML export, evidence appendix with citations, report storage + retrieval.
**Done when:** a generated report's every factual line traces to a stored evidence row.

## Phase 11 — Testing & Hardening ✅
Unit (scoring, features, correlation), integration (auth, scan flow, incident flow), agent grounding tests, WS tests, load smoke test, dependency/secret scan, coverage gate.
**Done when:** CI green, coverage target met, no secrets in repo, security headers verified.

## Phase 12 — Docker Deployment ✅
`docker/` Dockerfiles (backend, frontend/nginx, network-monitor), `docker-compose.yml` (postgres, backend, frontend, monitor), healthchecks, `.env.example`, migration entrypoint, non-root users, volume for Postgres.
**Done when:** `docker compose up` on a clean machine yields a working dashboard.

## Phase 13 — Controlled Demo Scenario ✅
Scripted, self-contained lab scenario on the authorized test network: (1) suspicious link scanned → HIGH via gateway → user clicks BACK; (2) unknown device joins; (3) that device shows a traffic anomaly + rare destination; (4) correlation raises one CRITICAL incident; (5) live alert on dashboard; (6) AI investigation narrates the chain with citations and hedged language; (7) incident report exported.
Includes a reset script and a fixture mode so the demo runs without touching any real network.
**Done when:** demo runs start-to-finish in under 5 minutes, reproducibly.

---

---

## Delivered

All phases complete. Verified state at the end of the build:

| Area | Evidence |
|---|---|
| Schema | 20 tables build from the ORM metadata; Alembic baseline applies on a clean database |
| API | 89 paths / 100 operations in the generated OpenAPI schema |
| Scoring | 27 URL signals (260 points) + 10 device signals; golden-file tests pin the bands |
| Agent | 9 tools, exactly one of which writes; grounding guard rejects 8 classes of fabrication |
| Correlation | 6 declarative rules; a shared entity is a hard precondition for any link |
| Frontend | 17 dashboard pages + login + gateway; typecheck clean, production build succeeds |
| Tests | 183 passing (unit + integration) against SQLite, no container required |
| Docker | 3 images, compose validates, healthchecks and non-root users throughout |
| Demo | Full chain runs end to end on synthetic data |
| Live AI | Verified against OpenRouter: tool calling, grounded narrative, no fallback |

### Bugs the test suite caught during the build

Recorded because they are the reason the phases were worth gating:

1. **`Connection` was unhashable** — the WebSocket manager stores connections in a `set`, and
   `@dataclass` generates `__eq__`, which sets `__hash__ = None`. Every real connection would have
   raised `TypeError` on connect. Fixed with `@dataclass(eq=False)`.
2. **A fetch-failed scan was reported LOW** — the lexical and redirect families alone clear the
   coverage floor, so a scan that observed nothing still asserted a band. Fixed by adding an
   observation-diversity gate, and by correcting two signals that claimed to be observations when
   they were not (`DOWNLOAD_OFFERED` without a response, `FREE_HOSTING` filed under HOSTING).
3. **Temporal proximity alone could link two events** — time 1.0 plus a matched pattern summed to
   0.60 and cleared the 0.45 threshold with no shared entity. A shared entity is now a hard
   precondition rather than a weighted term.
4. **Replayed monitor batches duplicated anomalies and incidents** — dedup keyed on exact
   `window_start`, but the monitor delivers at-least-once and a retry arrives window-shifted.
5. **Concurrent correlation passes raced** — each ran in its own session, both saw "no such link
   yet", and both inserted. Serialised behind a per-loop lock.
6. **Non-slash schemes were rejected for the wrong reason** — `javascript:alert(1)` was rewritten
   to `http://javascript:alert(1)` and refused as a bad port rather than a bad scheme.
7. **Queued incident reports were never rendered** — the shortcut endpoint queued a row nothing
   picked up. Now rendered inline, with a worker as a safety net for rows queued by the agent tool.

### Bugs only a live model could expose

Found by running the agent against a real provider (OpenRouter). Stubs cannot reach these:

8. **The subject id was injected into every tool call**, so `device_analyzer(device_id=…,
   incident_id=…)` raised an unexpected-keyword error. Six of seven tool calls in the first live
   run failed with `BAD_ARGS`. The id is now supplied only to tools whose schema declares it.
9. **The grounding guard rejected correct output.** Evidence stores `2026-08-18T14:17:19`, where
   the number pattern cannot see the `14` (it follows a word character); the model writes
   "at 14:17", where it can. Scanning both sides with one pattern turned every correctly-quoted
   timestamp into a phantom fabrication and pushed good answers into the fallback. Timestamps are
   now verified as timestamps. *A guard that rejects correct output is worse than no guard.*
10. **Truncated replies were discarded.** `max_tokens` was hardcoded at 2000; long answers were cut
    mid-JSON and the parse error went straight to fallback. Now configurable, truncation is
    surfaced by the provider layer, and the runner retries once saying so.
11. **The incident prefetch handed over bare identifiers.** The model received the chain but not
    what each event *was*, so it had to spend tool calls before stating anything concrete — and
    any figure quoted beforehand was correctly rejected as ungrounded. Linked events now resolve
    inline, which cut a full investigation to a single tool call.
12. **A transient provider 502 cost a whole analysis.** Bounded retry with backoff now covers
    5xx/429/transport blips; a 402 or 401 is never retried because it cannot succeed.
13. **The inline-citation check silently did nothing.** The model emitted `[type:anomaly id:…]`
    rather than `[type:id]`, which the regex did not match, so the check passed vacuously —
    meaning entirely uncited prose would have been accepted. Both styles are now recognised, and
    prose that cites nothing at all is rejected outright.

### Gate rule
Each phase stopped for review before the next started. Nothing already working was rewritten in a
later phase — later phases extended, they did not replace.
