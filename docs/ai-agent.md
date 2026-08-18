# CyberSentinel Agent — Tools, Evidence Contracts, Explainability

The agent **interprets**. It does not measure, score, decide severity, or discover anything. Every number it prints was computed by the deterministic engines and already exists in PostgreSQL before the model is invoked.

If the agent is removed entirely, CyberSentinel still scans, scores, detects, correlates, alerts and reports. Only the prose disappears.

---

## 1. Operating contract

1. **No fabrication.** The model may only state facts present in the evidence payload it was given. Anything else is a grounding violation and the response is rejected.
2. **Cite everything.** Each factual claim carries an `evidence_ref` (`{type, id, code}`) pointing to a real row.
3. **Hedge appropriately.** Detections are "possible" / "suspected" / "consistent with". Only directly observed values are stated flatly ("the domain was registered 6 days ago").
4. **Correlation ≠ causation.** Linked events are "potentially related". The agent never writes "because", "caused", "led to", or "as a result of" between correlated events.
5. **No unmasking.** When `is_known_anonymiser` is true the agent reports `Original IP: Not observable` and says nothing about who is behind it.
6. **Insufficient evidence is an answer.** Empty or low-coverage evidence → "Insufficient evidence to assess." Never a guess.
7. **Read-only.** No tool mutates state. The agent cannot block, quarantine, navigate, or change config. Recommendations are advisory rows a human acts on.

These are enforced in three places: the system prompt, the tool layer (read-only by construction), and the grounding guard (§5) which can reject a completed response.

---

## 2. Runtime shape

```mermaid
sequenceDiagram
    participant API
    participant R as Agent Runner
    participant RT as Tool Router
    participant T as Tools (read-only)
    participant DB as PostgreSQL
    participant M as LLM
    participant G as Grounding Guard

    API->>R: investigate(subject_type, subject_id, question?)
    R->>RT: prefetch mandatory tools for subject type
    RT->>T: call
    T->>DB: SELECT (parameterised)
    T-->>RT: evidence JSON (schema-validated)
    R->>M: system prompt + evidence bundle + tool schemas
    loop max 6 tool calls
        M-->>R: tool_use
        R->>RT: dispatch (allowlist, timeout, rate limit)
        RT-->>M: tool_result (schema-validated)
    end
    M-->>R: {simple_explanation, technical_details, evidence_refs, uncertainty_level}
    R->>G: verify every ref exists, no forbidden claims
    alt passes
        G-->>API: persist ai_analysis, publish AI_ANALYSIS_READY
    else fails
        G-->>R: one repair attempt with the violations
        G-->>API: on second failure, store degraded deterministic summary
    end
```

**Bounds:** max 6 tool calls, 20 s wall clock, 5 s per tool. Exceeding any bound ends the loop and the runner emits the deterministic fallback summary (a templated, non-LLM rendering of the same evidence) rather than a partial hallucination.

**Prefetch** — for each subject type the runner loads mandatory evidence *before* the first model turn, so the model starts grounded rather than exploring:

| Subject | Prefetched |
|---|---|
| `url_scan` | `url_analyzer`, `domain_info`, `redirect_analyzer` |
| `device` | `device_analyzer`, `anomaly_detector` (device-scoped) |
| `incident` | `incident_db` (full event chain, with each linked event resolved) |

The incident payload resolves each linked event inline — an anomaly's observed value,
baseline, σ and sample count; a scan's domain, score and band. Handing over a chain of bare
identifiers would force the model to spend tool calls before it could state anything concrete,
and any figure it quoted beforehand would be correctly rejected as ungrounded.

**Argument routing.** The runner fills in the subject id only for tools whose schema declares
it, and drops arguments a tool does not accept. Injecting the id into every call made
`device_analyzer(device_id=…, incident_id=…)` fail with `BAD_ARGS` on every tool but the
primary one.

---

## 3. Tool interfaces

All tools share the same envelope. Inputs and outputs are JSON-Schema validated at the dispatch boundary; a schema failure is returned to the model as a tool error, never silently coerced.

```jsonc
// Every tool result
{
  "ok": true,
  "tool": "url_analyzer",
  "evidence_refs": [{"type": "url_scan", "id": "018f...", "code": null}],
  "data": { /* tool-specific, see below */ },
  "coverage": 0.91,            // fraction of requested fields actually available
  "unavailable": ["whois.registrar"],
  "generated_at": "2026-08-18T14:02:11Z"
}
// Failure
{ "ok": false, "tool": "reputation", "error": "UPSTREAM_TIMEOUT",
  "message": "Provider did not respond within 5000ms", "evidence_refs": [], "data": null }
```

`unavailable` is load-bearing: the model is instructed to say what it could not check, and the guard flags any claim about an unavailable field.

### 3.1 `url_analyzer`

Returns the stored scan record, its features, and the full scoring ledger. **Does not fetch anything** — the scan already happened.

```jsonc
// in
{"scan_id": "018f..."}                 // or {"url_hash": "..."} for the latest scan
// data
{
  "scan": {"id": "018f...", "url": "http://secure-login.example-bank.tk/verify",
           "domain": "example-bank.tk", "final_url": "...", "http_status": 200,
           "scanned_at": "2026-08-18T13:41:02Z", "status": "COMPLETED"},
  "risk": {"score": 78, "band": "CRITICAL", "confidence": 0.82,
           "evidence_coverage": 0.91, "scoring_version": "v1.0.0"},
  "features": {"url_length": 61, "entropy": 4.12, "has_punycode": false,
               "homograph_suspected": false, "suspicious_tld": true,
               "brand_similarity": 0.91, "brand_target": "example-bank.com",
               "content_has_password_field": true},
  "signals": [
    {"id": "018f...", "code": "DOMAIN_AGE_UNDER_30D", "kind": "DOMAIN_AGE", "triggered": true,
     "label": "Domain registered 6 days ago", "observed_value": "6", "threshold_value": "30",
     "weight": 20.0, "contribution": 18.0, "data_available": true, "source": "whois"},
    {"id": "018f...", "code": "TLS_ABSENT", "kind": "TLS", "triggered": true,
     "label": "No TLS on a page requesting credentials", "observed_value": "false",
     "weight": 15.0, "contribution": 15.0, "data_available": true, "source": "tls"}
  ],
  "detections": [{"id": "018f...", "category": "PHISHING", "severity": "HIGH", "confidence": 0.78,
                  "detector": "rule.phish.credential_form_untrusted_domain"}]
}
```

### 3.2 `domain_info`

```jsonc
// in  {"domain": "example-bank.tk"}
// data
{"registered_domain": "example-bank.tk", "tld": "tk",
 "age_days": 6, "registrar": "REDACTED-PRIVACY", "whois_privacy": true,
 "dns": {"a_count": 1, "mx_present": false, "ttl": 300, "resolved_ips": ["45.9.x.x"]},
 "tls": {"valid": false, "issuer": null, "self_signed": null, "expires_in_days": null},
 "hosting": {"asn": 200000, "asn_org": "Example Hosting", "country": "NL"},
 "is_known_anonymiser": false}
```

`age_days: null` means WHOIS was unavailable — explicitly **not** "the domain is old". The prompt states this inversion trap directly.

### 3.3 `reputation`

```jsonc
// in  {"indicator": "example-bank.tk", "indicator_type": "domain"}
// data
{"indicator": "example-bank.tk", "indicator_type": "domain",
 "providers": [
   {"name": "provider_a", "verdict": "suspicious", "score": 62, "categories": ["phishing"],
    "checked_at": "2026-08-18T13:41:03Z", "cache_hit": false},
   {"name": "provider_b", "verdict": "unavailable", "score": null, "categories": [], "error": "TIMEOUT"}],
 "consensus": {"verdict": "suspicious", "agreeing": 1, "responding": 1, "configured": 2}}
```

A single provider agreeing is reported as one provider agreeing — the agent must not upgrade that to "confirmed malicious".

### 3.4 `redirect_analyzer`

```jsonc
// in  {"scan_id": "018f..."}
// data
{"hops": [{"n": 0, "url": "http://bit.ly/xxxx", "status": 301, "host": "bit.ly",
           "host_ip": "67.199.248.11", "tls": false, "cross_domain": true}],
 "redirect_count": 1, "limit": 5, "truncated": false,
 "cross_domain_hops": 1, "shortener_involved": true, "downgrade_https_to_http": false,
 "final_url": "http://secure-login.example-bank.tk/verify/step2"}
```

### 3.5 `network_monitor`

```jsonc
// in  {"window": "24h", "device_id": null}
// data
{"window": {"from": "2026-08-17T14:00:00Z", "to": "2026-08-18T14:00:00Z"},
 "authorized_cidrs": ["192.168.1.0/24"],
 "devices": {"total": 27, "active": 21, "new_in_window": 2},
 "traffic": {"bytes_sent": 8123991233, "bytes_received": 41209912,
             "top_talkers": [{"device_id": "018f...", "bytes": 4120399100}]},
 "monitor_health": {"status": "healthy", "last_batch_at": "2026-08-18T14:01:40Z", "dropped_batches": 0}}
```

### 3.6 `device_analyzer`

```jsonc
// in  {"device_id": "018f..."}
// data
{"device": {"id": "018f...", "vendor": "Espressif", "hostname": null,
            "first_seen_at": "2026-08-18T09:12:00Z", "last_seen_at": "2026-08-18T14:01:40Z",
            "is_authorized": false, "status": "ACTIVE", "device_type": null, "os_guess": null},
 "risk": {"score": 64, "band": "HIGH", "confidence": 0.55, "updated_at": "2026-08-18T13:50:00Z"},
 "risk_drivers": [{"id": "018f...", "code": "DEVICE_UNAUTHORIZED", "contribution": 20.0},
                  {"id": "018f...", "code": "ANOMALY_RECENT_HIGH", "contribution": 24.0}],
 "baseline": {"samples": 41, "bytes_sent_mean": 210331.0, "bytes_sent_stddev": 88120.0,
              "sufficient": true},
 "recent_anomalies": [{"id": "018f...", "kind": "VOLUME_SPIKE", "severity": "HIGH",
                       "deviation_sigma": 6.2, "detected_at": "2026-08-18T13:47:55Z"}]}
```

`os_guess: null` and `device_type: null` are common and must be reported as unknown, never inferred by the model from the vendor string.

### 3.7 `anomaly_detector`

Reads stored anomalies with their baseline context. It does not run detection.

```jsonc
// in  {"device_id": "018f...", "window": "24h", "min_severity": "MEDIUM"}
// data
{"anomalies": [
  {"id": "018f...", "kind": "VOLUME_SPIKE", "severity": "HIGH",
   "window_start": "2026-08-18T13:45:00Z", "window_end": "2026-08-18T13:50:00Z",
   "observed_value": 4120399100.0, "baseline_value": 210331.0, "deviation_sigma": 6.2,
   "baseline_samples": 41, "confidence": 0.74, "detector": "detector.volume.zscore",
   "description": "Egress volume 6.2σ above the 7-day baseline"}],
 "count": 1, "baseline_sufficient": true}
```

### 3.8 `incident_db`

```jsonc
// in  {"incident_id": "018f..."}   // or {"filters": {"status": "OPEN", "severity": "CRITICAL"}}
// data
{"incident": {"id": "018f...", "reference": "INC-2026-0042", "title": "Possible phishing followed by data egress",
              "status": "OPEN", "severity": "CRITICAL", "risk_score": 81, "confidence": 0.69,
              "correlation_rule": "rule.scan_then_egress", "correlation_key": "device:018f|w:2026-08-18T13",
              "first_event_at": "2026-08-18T13:41:02Z", "last_event_at": "2026-08-18T13:47:55Z"},
 "events": [
   {"sequence_no": 1, "source_type": "url_scan", "source_id": "018f...",
    "occurred_at": "2026-08-18T13:41:02Z", "relation": "potentially_related",
    "relation_basis": "temporal", "relation_score": 0.71},
   {"sequence_no": 2, "source_type": "anomaly", "source_id": "018f...",
    "occurred_at": "2026-08-18T13:47:55Z", "relation": "potentially_related",
    "relation_basis": "same_device", "relation_score": 0.88}],
 "devices": [{"id": "018f...", "risk_band": "HIGH"}],
 "causality_note": "Grouping is temporal and entity-based. No causal link has been established."}
```

`causality_note` is injected by the tool on every incident payload — the model sees the constraint inside the data, not only in the system prompt.

### 3.9 `report_generator`

The only tool that writes, and it writes a `reports` row from evidence the agent already cited — it cannot introduce new facts.

```jsonc
// in
{"kind": "INCIDENT", "incident_id": "018f...", "analysis_id": "018f...", "format": "pdf"}
// data
{"report_id": "018f...", "status": "QUEUED",
 "evidence_refs": [{"type": "incident", "id": "018f..."}, {"type": "anomaly", "id": "018f..."}]}
```

---

## 4. Tool routing

Routing is deterministic. The model chooses *within* an allowed set; it never widens it.

```python
# app/agent/router.py  (contract, not final code)
ROUTES = {
    "URL_EXPLANATION":       ["url_analyzer", "domain_info", "reputation", "redirect_analyzer"],
    "DEVICE_ASSESSMENT":     ["device_analyzer", "anomaly_detector", "network_monitor", "incident_db"],
    "INCIDENT_INVESTIGATION":["incident_db", "device_analyzer", "anomaly_detector",
                              "url_analyzer", "network_monitor"],
    "SECURITY_STORY":        ["network_monitor", "anomaly_detector", "incident_db"],
    "REPORT":                ["incident_db", "device_analyzer", "anomaly_detector", "report_generator"],
}
```

Dispatch rules:
- **Allowlist** — a tool outside the route's list is refused with `TOOL_NOT_PERMITTED`; the refusal goes back to the model as a tool result, not an exception.
- **Disabled tools** — `tool_config.is_enabled=false` returns `{"ok": false, "error": "TOOL_DISABLED"}`. The agent must then state that this check was not performed.
- **Repeat calls** — identical `(tool, args)` within one run is served from an in-run cache and counted once.
- **Budget** — 6 calls total; on exhaustion the model is told `BUDGET_EXHAUSTED` and asked to answer from what it has.
- **Timeouts** — 5 s per tool (overridable per tool in `tool_config`), always returned as a structured tool error so the model can reason about missing coverage.
- **Every call** is recorded in `ai_analysis.tool_calls` with duration and outcome, and surfaced in the AI Investigation page's trace panel.

---

## 5. Grounding guard

Runs after the model's final turn, before persistence. Deterministic checks only — no second LLM pass.

| Check | Rule | On violation |
|---|---|---|
| Ref existence | Every `evidence_refs[].id` resolves to a real row of the stated type | reject |
| Ref usage | Every `[type:id]` citation in `technical_details` appears in `evidence_refs` | reject |
| Number provenance | Every number in the output matches a value present in the evidence bundle (scores, σ, counts, ages, ports, byte counts) | reject |
| Timestamp provenance | Every date or clock time quoted resolves to a timestamp in the evidence | reject |
| Score integrity | Any stated risk score equals the stored score exactly | reject |
| Causal language | Regex on `caused by`, `led to`, `because of`, `as a result of` linking two correlated events | reject |
| Anonymiser claim | Any assertion of a real identity/original IP when `is_known_anonymiser` | reject |
| Unavailable claim | A claim about a field listed in `unavailable` | reject |
| Hedging | Detections/classifications use `possible`/`suspected`/`consistent with`/`potentially` | warn + rewrite hint |
| Coverage floor | `evidence_coverage < 0.4` and the text asserts a confident verdict | reject |

> Timestamps need their own rule rather than being treated as bare numbers. The evidence
> stores `2026-08-18T14:17:19`, where the number scanner cannot see the `14` (it follows a
> word character), while the model writes "at 14:17", where it can. Scanning both sides with
> the same pattern made every correctly-quoted time look like an invented number and pushed
> good answers into the fallback path — a guard that rejects correct output is worse than no
> guard, because it trains you to ignore it.

On rejection the runner gives the model **one** repair turn containing the specific violations. A second failure stores the deterministic fallback summary with `grounding_passed=false` and `grounding_notes` recording the violations. The UI labels such output clearly and never presents it as an AI assessment.

Fabrication tests in Phase 11 assert: empty evidence → "Insufficient evidence to assess"; a tampered evidence id → rejection; a nonexistent IP in the output → rejection.

---

## 6. Explainability format

Every analysis returns exactly two sections plus structured metadata.

**Simple Explanation** — for a non-technical reader. 2–4 sentences, no jargon, no IDs, no raw values beyond the plain-language ones, always ends with what the person should do.

**Technical Details** — for an analyst. Signal codes, observed vs threshold values, contributions, σ deviations, inline `[type:id]` citations, and an explicit list of what could not be checked.

```jsonc
{
  "simple_explanation": "This link is very likely unsafe. The website was created about a week ago, its address closely imitates a well-known bank, and it asks for a password over an unencrypted connection. We recommend going back and not entering any information.",
  "technical_details": "Risk 78/100 (CRITICAL, confidence 0.82, coverage 0.91, scoring v1.0.0) [url_scan:018f…].\n\nContributing signals:\n• DOMAIN_AGE_UNDER_30D — registered 6 days ago (threshold 30) — +18.0 [security_signal:018f…]\n• BRAND_SIMILARITY_HIGH — 0.91 similarity to example-bank.com (threshold 0.85) — +15.0 [security_signal:018f…]\n• TLS_ABSENT — credential form served over http — +15.0 [security_signal:018f…]\n• SUSPICIOUS_TLD — .tk — +8.0 [security_signal:018f…]\n\nClassification: possible PHISHING (rule.phish.credential_form_untrusted_domain, confidence 0.78) [threat_detection:018f…].\n\nNot verified: provider_b reputation lookup timed out; WHOIS registrar redacted by privacy service.",
  "uncertainty_level": "low",
  "evidence_refs": [
    {"type": "url_scan", "id": "018f...", "code": null},
    {"type": "security_signal", "id": "018f...", "code": "DOMAIN_AGE_UNDER_30D"},
    {"type": "threat_detection", "id": "018f...", "code": "PHISHING"}
  ],
  "unavailable": ["reputation:provider_b", "whois.registrar"]
}
```

`uncertainty_level` is derived, not authored: `low` when confidence ≥ 0.75 and coverage ≥ 0.8; `high` when confidence < 0.5 or coverage < 0.5; `moderate` otherwise. The model is told the value; it does not choose it.

### Language rules baked into the prompt

| Situation | Required phrasing |
|---|---|
| Classification | "possible phishing", "suspected credential harvesting" |
| Correlated events | "potentially related", "occurred shortly after" |
| VPN / Tor infrastructure | "Original IP: Not observable" |
| Missing data | "This could not be verified because …" |
| Low baseline | "The baseline is based on only N samples, so this may not be reliable" |
| Never | "definitely", "confirmed malicious", "the attacker", "caused by", "we traced them to" |

---

## 6a. Providers

The tool loop is provider-neutral. `app/agent/llm.py` implements one contract over two
wire formats, and the runner builds the conversation once in a normalised shape:

| Provider | Endpoint | Selected by |
|---|---|---|
| `anthropic` | native Messages API (`tool_use` / `tool_result` blocks) | `ANTHROPIC_API_KEY` |
| `openai` | any OpenAI-compatible `/chat/completions` — OpenRouter, vLLM, LM Studio | `LLM_API_KEY` + `LLM_BASE_URL` |

`LLM_PROVIDER=auto` (the default) picks whichever credentials are present, preferring an
explicit base URL — pointing at a gateway wins over a stray Anthropic key.

The translation layer is the part most likely to break silently, so it is tested directly:
tool schemas (`input_schema` ↔ `function.parameters`), assistant tool calls, tool results,
and the two ways a tool result is carried (Anthropic folds them into a user turn; OpenAI
uses a `tool` role keyed by `tool_call_id`).

**Model ids differ by provider.** Anthropic takes `claude-opus-5`; OpenRouter requires the
vendor prefix, `anthropic/claude-sonnet-4.6`.

Two failure modes get explicit handling because both were observed live:

- **Truncation.** `finish_reason: length` (or `stop_reason: max_tokens`) surfaces as
  `LLMResponse.truncated`. A truncated reply is usually unparseable JSON, so the runner
  retries once and says so in the retry prompt rather than discarding the turn.
- **Billing refusals.** A `402` is reported as "llm provider refused for billing reasons"
  with the provider's own message, not a wall of JSON. It degrades to the deterministic
  summary like any other provider failure.

## 7. Prompt structure

```
[system]
  role + defensive-only scope
  the seven operating rules (§1) verbatim
  language table (§6)
  output JSON schema (simple_explanation, technical_details, evidence_refs, unavailable)
  "You have no knowledge of this network beyond the evidence provided."

[user]
  subject: {type, id}
  question (optional, analyst-supplied)
  prefetched evidence bundle (tool results, verbatim JSON)
  uncertainty_level (precomputed)
  available tools for this route
```

`prompt_version` is stored on every `ai_analysis` row so an output can always be reproduced against the prompt that produced it.

---

## 8. Failure behaviour

| Failure | Behaviour |
|---|---|
| LLM unavailable / timeout | Deterministic fallback summary rendered from the same evidence; `ai_status: "unavailable"`; scan/incident data unaffected |
| Tool timeout | Structured error to the model; field appears in `unavailable`; coverage drops |
| Grounding rejection ×2 | Fallback summary stored, `grounding_passed=false`, flagged in the UI |
| Malformed model JSON | One retry with the schema; then fallback |
| Rate limit hit | Analysis queued, `AI_ANALYSIS_FAILED` with `RETRY_SCHEDULED` over WS |

The invariant across all of these: **the user always sees the deterministic verdict.** The AI layer degrades to silence, never to invention.
