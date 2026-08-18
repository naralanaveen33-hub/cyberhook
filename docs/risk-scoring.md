# CyberSentinel — Risk Scoring & Correlation Methodology

Two deterministic engines. Same input → same output, always. No model, no randomness, no network call at scoring time. Both are pure functions over rows already in the database, which is what makes them unit-testable with golden files and re-runnable over history when weights change.

---

# Part I — Risk Scoring Engine

## 1. Pipeline

```
url_features (facts)
   → signal evaluation      (fact + threshold → triggered?, strength)
   → weighting              (strength × weight → contribution)
   → aggregation            (Σ contributions, capped)
   → banding                (score → LOW/MEDIUM/HIGH/CRITICAL)
   → coverage & confidence  (how much evidence backed this)
   → UNKNOWN override       (insufficient evidence → no band claim)
```

Every intermediate value is persisted to `security_signals`, which is why any score can be explained line by line months later, and why the AI layer can cite rather than infer.

## 2. Signal model

A **signal** is a named, versioned rule over one or more features:

```python
Signal(
  code="DOMAIN_AGE_UNDER_30D",
  kind=SignalKind.DOMAIN_AGE,
  requires=["domain_age_days"],           # if any is None → data_available=False
  evaluate=lambda f: graded(f.domain_age_days, hot=0, cold=30, invert=True),
  weight=20.0,                            # from the active scoring_config
  label="Domain registered {domain_age_days} days ago",
)
```

**Strength** `s ∈ [0, 1]` — how strongly the signal fires, not merely whether it fired.

- *Boolean* signals: `s ∈ {0, 1}` (TLS absent, IP literal in host, `@` in URL).
- *Graded* signals: linear ramp between a "hot" and a "cold" bound, clamped.
  `s = clamp((cold − x) / (cold − hot), 0, 1)` for inverted metrics like domain age.
  A 6-day-old domain: `s = (30 − 6)/(30 − 0) = 0.80`.
- *Categorical* signals: lookup table (TLD → strength, e.g. `.tk` → 0.8, `.com` → 0.0).

**Contribution** `c_i = w_i × s_i`, in points. This is the number shown in the UI and cited by the agent.

## 3. Signal catalogue (URL scoring, v1.0.0)

Weights are the seeded default in `scoring_config`; the Tool Config page tunes them per deployment.

| Code | Kind | Weight | Fires when |
|---|---|---:|---|
| `DOMAIN_AGE_UNDER_30D` | DOMAIN_AGE | 20 | graded, 0–30 days |
| `BRAND_SIMILARITY_HIGH` | LEXICAL | 18 | graded, similarity 0.85–1.0 to a known brand domain |
| `CREDENTIAL_FORM_UNTRUSTED` | CONTENT | 18 | password field on a domain with no reputation history |
| `TLS_ABSENT` | TLS | 15 | boolean, http on a page requesting input |
| `REPUTATION_MALICIOUS` | REPUTATION | 25 | any provider verdict `malicious` |
| `REPUTATION_SUSPICIOUS` | REPUTATION | 12 | any provider verdict `suspicious` |
| `HOMOGRAPH_SUSPECTED` | LEXICAL | 16 | punycode/mixed-script host |
| `IP_LITERAL_HOST` | LEXICAL | 12 | boolean |
| `SUSPICIOUS_TLD` | LEXICAL | 8 | categorical TLD table |
| `EXCESSIVE_REDIRECTS` | REDIRECT | 10 | graded, 2–5 hops |
| `CROSS_DOMAIN_REDIRECT` | REDIRECT | 8 | ≥1 cross-domain hop |
| `HTTPS_DOWNGRADE` | REDIRECT | 10 | https → http in the chain |
| `SHORTENER_INVOLVED` | REDIRECT | 5 | known shortener in the chain |
| `TLS_SELF_SIGNED` | TLS | 10 | boolean |
| `TLS_RECENTLY_ISSUED` | TLS | 6 | graded, 0–7 days |
| `SUSPICIOUS_KEYWORDS` | LEXICAL | 7 | graded by match count (login/verify/secure/account/update) |
| `HIGH_ENTROPY_HOST` | LEXICAL | 6 | graded, entropy 3.5–5.0 |
| `EXCESSIVE_SUBDOMAINS` | LEXICAL | 5 | graded, 3–6 labels |
| `NO_MX_RECORD` | DNS | 4 | boolean, domain claims to be an organisation |
| `LOW_TTL` | DNS | 3 | graded, TTL 300→60 s |
| `ANONYMISED_HOSTING` | HOSTING | 6 | known VPN/Tor/bulletproof ASN — **infrastructure only** |
| `URL_EXCESSIVE_LENGTH` | LEXICAL | 4 | graded, 75–200 chars |
| `AT_SYMBOL_IN_URL` | LEXICAL | 8 | boolean |
| `WHOIS_PRIVACY` | DOMAIN_AGE | 3 | boolean — weak on its own, deliberately low |

Catalogue total: **260 points across 27 signals**. A realistic phishing URL fires 4–7 signals and lands in the 60–85 range; the catalogue is intentionally over-complete so no single provider or extractor can dominate a verdict.

> `ANONYMISED_HOSTING` scores the *infrastructure*, never a person. It never contributes to any claim about identity, and the UI pins `Original IP: Not observable` whenever it fires.

## 4. Aggregation

```
raw   = Σ (w_i × s_i)   over signals where data_available
score = min(100, round(raw))
```

Linear sum with a hard cap. Chosen over multiplicative/noisy-OR combination because a linear ledger makes each signal's contribution exactly the number displayed and cited — an explainability property worth more here than smoother behaviour at the top of the range.

> **Known ceiling:** above ~100 raw points the score saturates and stops discriminating between "bad" and "much worse". Acceptable because everything in that region is already CRITICAL and routed identically. If ranking within CRITICAL ever matters, `raw` is persisted alongside `score` and can drive a secondary sort without a re-score.

## 5. Bands

| Band | Range | Gateway behaviour |
|---|---|---|
| `LOW` | 0–20 | Proceed shown as the primary action |
| `MEDIUM` | 21–50 | Warning banner, both actions neutral |
| `HIGH` | 51–75 | BACK is primary, PROCEED requires a second confirm |
| `CRITICAL` | 76–100 | BACK is primary and highlighted, PROCEED requires typed confirmation, always audited |
| `UNKNOWN` | — | No band claim; the page explains what could not be checked |

Thresholds live in `scoring_config.thresholds` and are versioned with the weight set.

## 6. Coverage and the UNKNOWN state

Missing evidence must not read as safety. A domain whose WHOIS lookup failed is not a domain that is old.

The floor is calibrated above lexical-only coverage (0.404): a scan where every
network extractor failed still fires URL-string heuristics, and those alone are
not enough to assert a band.

```
coverage = Σ w_i (data_available) / Σ w_i (entire catalogue)
```

If `coverage < 0.45`, the band is forced to `UNKNOWN` regardless of the computed score. The score is still stored (for later re-evaluation) but the UI and the agent both present it as *not assessable*, listing the unavailable checks by name.

An `UNKNOWN` result is a successful scan with an honest answer, not an error.

## 7. Confidence

```
confidence = round( 0.5·coverage + 0.3·source_reliability + 0.2·agreement , 3 )
```

- **coverage** — as above.
- **source_reliability** — weighted mean of per-source reliability constants (direct observation 1.0 — TLS, DNS, redirect chain, lexical; WHOIS 0.9; reputation providers 0.6–0.8 by provider; heuristic inference 0.5).
- **agreement** — fraction of *independent kinds* that agree in direction. Four lexical signals firing is one kind agreeing, not four. This is what stops a single noisy family from manufacturing confidence.

Confidence is reported separately from score and never modifies it. A score of 78 with confidence 0.41 is displayed as "78 — CRITICAL, low confidence", not as a lower score.

## 8. Device risk scoring

Same engine, different catalogue, evaluated on device state changes and on a 5-minute schedule.

| Code | Weight | Fires when |
|---|---:|---|
| `DEVICE_UNAUTHORIZED` | 20 | `is_authorized = false` |
| `ANOMALY_RECENT_HIGH` | 24 | graded on count/severity of HIGH+ anomalies in 24 h |
| `ANOMALY_RECENT_MEDIUM` | 10 | graded, MEDIUM anomalies in 24 h |
| `NEW_DEVICE_24H` | 12 | `first_seen` within 24 h |
| `RARE_DESTINATIONS` | 12 | graded on share of destinations unseen network-wide |
| `PORT_SCAN_PATTERN` | 18 | port-scan detector fired in 24 h |
| `OFF_HOURS_ACTIVITY` | 8 | graded on traffic outside the configured active window |
| `PROTOCOL_DEVIATION` | 10 | protocols outside this device's own history |
| `INCIDENT_INVOLVEMENT` | 15 | graded on open incidents referencing this device |
| `UNRESOLVED_HOSTNAME` | 4 | no hostname after 24 h of presence |

Baseline sufficiency gates the anomaly-derived signals: with `baseline_samples < 20` those signals are marked `data_available = false`. The device catalogue therefore runs a higher coverage floor (**0.55**, vs 0.45 for URLs) because the gated signals carry 64 of its 133 points — a device without a baseline lands at 0.519 coverage and must still resolve to `UNKNOWN`, not a confident LOW. Device risk emits `DEVICE_RISK_CHANGED` only when the band changes or the score moves ≥ 10 points — the dashboard stays quiet unless something real happened.

## 9. Anomaly detection (inputs to device risk)

All detectors run on `traffic_statistics` buckets, never on payloads.

| Detector | Method | Threshold | Requires |
|---|---|---|---|
| `detector.volume.zscore` | z-score of bytes/bucket vs 7-day rolling mean | \|z\| ≥ 3.0 (HIGH ≥ 5.0) | ≥ 20 samples |
| `detector.newdevice` | `first_seen` within window | — | — |
| `detector.portscan` | distinct dst ports per device per 5 min | ≥ 15 ports, ≥ 10 dst | — |
| `detector.connburst` | connection count vs rolling median (MAD) | ≥ 5× MAD | ≥ 20 samples |
| `detector.offhours` | traffic outside configured active window | > 10% of daily volume | 7 days history |
| `detector.raredest` | destination unseen network-wide in 30 days | first contact + volume > 1 MB | 7 days history |
| `detector.protocol` | protocol absent from this device's 30-day history | first occurrence | 7 days history |

Detector `confidence` scales with `baseline_samples`: `min(1.0, samples / 50)`. A 6.2σ spike over 41 samples is reported with confidence 0.74 and the sample count stated — never as certainty.

## 10. Re-scoring and versioning

`scoring_config` versions are immutable; activating a new one does not rewrite history. Old scans keep their `scoring_version`, so a chart spanning a weight change is still honest.

`POST /config/scoring/preview` replays stored `url_features` through candidate weights and reports band migrations before activation. Bulk re-score is an explicit admin action that writes new `security_signals` rows under the new version rather than mutating the old ones.

---

# Part II — Correlation Engine

## 11. Principle

The correlation engine groups events that are **potentially related**. It does not infer causation, attribute intent, or identify actors. Every grouping it produces carries the basis on which it was made, so a human can judge the grouping rather than trust it.

Language is enforced at the data layer: `incident_events.relation` defaults to `'potentially_related'` and `incident_db` injects a `causality_note` into every payload the agent sees.

## 12. Correlation dimensions

Each candidate pair of events is scored on three independent axes.

**Temporal** — exponential decay over the gap:
```
temporal = exp(−Δt / τ),  τ = 900 s (15 min)
```
6 minutes apart → 0.67. 30 minutes → 0.14. `τ` is configurable per rule.

**Entity** — shared subject:
```
same device                 1.00
same destination IP/domain  0.85
same subnet                 0.50
same user                   0.70
no shared entity            0.00
```

**Pattern** — does the ordered pair match a known defensive pattern (§13)? `1.0` if yes, `0.0` if not. This axis is what distinguishes a meaningful sequence from two things that merely happened at once.

```
relation_score = 0.35·temporal + 0.40·entity + 0.25·pattern
```

**A shared entity is a hard precondition, not merely a weighted term.** If the entity
axis is zero the relation score is zero, whatever the other two axes say. Without that
gate, temporal 1.0 plus a matched pattern would sum to 0.60 and clear the threshold on
coincidence alone — the exact failure this engine exists to avoid.

Pairs scoring `< 0.45` are not linked. The score is stored per link in `incident_events.relation_score` and shown in the UI, so a weakly-linked event is visibly weakly linked.

## 13. Correlation rules

| Rule | Trigger sequence | Window | Severity | Rationale |
|---|---|---|---|---|
| `rule.scan_then_egress` | HIGH/CRITICAL scan → volume spike on the same device | 30 min | CRITICAL | Possible credential submission followed by exfiltration-shaped traffic |
| `rule.newdevice_anomaly` | New device → any HIGH anomaly | 60 min | HIGH | Unknown device behaving unusually on first appearance |
| `rule.scan_cluster` | ≥3 HIGH+ scans, same registered domain or same user | 15 min | HIGH | Campaign-shaped link activity |
| `rule.portscan_then_conn` | Port-scan pattern → new outbound connection, same device | 15 min | HIGH | Enumeration followed by connection |
| `rule.multi_device_dest` | ≥3 devices contact the same rare destination | 30 min | HIGH | Shared unusual destination across the network |
| `rule.repeat_anomaly` | ≥3 anomalies, same device | 6 h | MEDIUM | Sustained deviation rather than a one-off |
| `rule.offhours_cluster` | ≥2 devices active outside the window with anomalies | 2 h | MEDIUM | Coordinated off-hours activity |

Rules are data, not code branches: each is a declarative spec (trigger types, ordering, window, entity binding, minimum count, severity) evaluated by one generic matcher. Adding a rule is a config change plus a test, not a new code path.

## 14. Incident lifecycle

```mermaid
stateDiagram-v2
    [*] --> OPEN : rule matched
    OPEN --> INVESTIGATING : analyst assigns
    INVESTIGATING --> CONTAINED : mitigation recorded
    CONTAINED --> RESOLVED : analyst closes
    OPEN --> FALSE_POSITIVE : analyst dismisses (reason required)
    INVESTIGATING --> FALSE_POSITIVE : analyst dismisses (reason required)
    RESOLVED --> [*]
    FALSE_POSITIVE --> [*]
```

**Deduplication** — `correlation_key = f(rule, primary_entity, time_bucket)` with a partial unique index over `OPEN`/`INVESTIGATING`. A matching rule with an existing key **appends** to that incident (new `incident_events` row, `last_event_at` and `event_count` updated, severity escalated if the new event is worse) instead of creating a second one. This is what keeps a noisy device from producing forty incidents.

**Incident severity** = `max(rule_severity, max(contributing_event_severity))`. Never LLM-assigned.

**Incident risk score** — the same engine over incident-level signals (event count, max device risk, rule weight, time compression, device count), so incidents rank against each other on the same 0–100 scale as everything else.

**Incident confidence** = `mean(relation_score)` across its links × `mean(confidence)` of contributing detections/anomalies. A CRITICAL incident built from weak links is displayed as exactly that.

## 15. Evaluation timing

Correlation runs as an event-bus subscriber on `THREAT_DETECTED`, `TRAFFIC_ANOMALY`, `DEVICE_DISCOVERED` and `URL_SCANNED`, plus a 60-second sweep for rules with minimum-count conditions that may complete without a new event arriving.

Each evaluation is bounded: candidate events are pulled only from the rule's window and only for the bound entity, so the matcher never scans the full history. The window is indexed (`idx_netev_device_time`, `idx_anomalies_device`, `idx_scans_band_time`).

## 16. What the engine will not do

- Assert that one event caused another.
- Name or profile an actor.
- Claim a VPN or Tor user's origin, identity, or location.
- Create an incident from temporal proximity alone — the pattern axis or a shared entity is required to reach the 0.45 threshold in every configured rule.
- Auto-execute any containment. Recommendations are rows; humans act.

## 17. Tuning and validation

- **Golden files** — a fixture corpus of URLs and synthetic event streams with pinned expected scores, bands and incidents. Any weight change that shifts a golden result fails CI until the fixture is consciously updated.
- **Signal frequency** — `/analytics/signals/top` surfaces signals that fire on nearly everything (weight too broad) or never (threshold unreachable).
- **False-positive loop** — `FALSE_POSITIVE` incidents and suppressed detections are the tuning dataset; each carries a required reason.
- **Preview before activate** — no weight or threshold change reaches production scoring without a preview run showing its band migrations.
