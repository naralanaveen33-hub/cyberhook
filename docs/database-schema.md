# CyberSentinel — PostgreSQL Schema

PostgreSQL 16. All timestamps are `TIMESTAMPTZ` in UTC. All primary keys are `UUID` (`gen_random_uuid()` from `pgcrypto`). Managed with Alembic; this document is the target of the baseline migration.

Conventions
- `created_at` / `updated_at` on every mutable table; `updated_at` maintained by a shared trigger.
- Foreign keys are explicit with deliberate `ON DELETE` semantics — evidence tables cascade with their parent, incidents never cascade away their audit trail.
- Enums are native PostgreSQL types so bad values fail at the DB, not just in Pydantic.
- Anything user-supplied and long (URLs, user agents) is stored alongside a `sha256` hash column for indexing and dedup.

---

## 0. Extensions and enums

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS citext;

CREATE TYPE user_role       AS ENUM ('admin','analyst','viewer');
CREATE TYPE risk_band       AS ENUM ('UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL');
CREATE TYPE severity        AS ENUM ('INFO','LOW','MEDIUM','HIGH','CRITICAL');
CREATE TYPE scan_status     AS ENUM ('PENDING','RUNNING','COMPLETED','FAILED','BLOCKED');
CREATE TYPE gateway_action  AS ENUM ('NONE','BACK','PROCEED');
CREATE TYPE threat_category AS ENUM (
  'PHISHING','MALWARE_DISTRIBUTION','SCAM','TYPOSQUAT','SUSPICIOUS_REDIRECT',
  'CREDENTIAL_HARVEST','NEWLY_REGISTERED','ANONYMISED_INFRA','UNCLASSIFIED');
CREATE TYPE signal_kind     AS ENUM (
  'LEXICAL','DOMAIN_AGE','DNS','TLS','REDIRECT','REPUTATION','HOSTING','CONTENT','BEHAVIOURAL');
CREATE TYPE device_status   AS ENUM ('ACTIVE','INACTIVE','QUARANTINED','UNKNOWN');
CREATE TYPE anomaly_kind    AS ENUM (
  'VOLUME_SPIKE','NEW_DEVICE','PORT_SCAN_PATTERN','OFF_HOURS_ACTIVITY',
  'RARE_DESTINATION','PROTOCOL_DEVIATION','CONNECTION_BURST');
CREATE TYPE incident_status AS ENUM ('OPEN','INVESTIGATING','CONTAINED','RESOLVED','FALSE_POSITIVE');
CREATE TYPE alert_status    AS ENUM ('NEW','ACKNOWLEDGED','DISMISSED');
CREATE TYPE analysis_kind   AS ENUM ('URL_EXPLANATION','DEVICE_ASSESSMENT','INCIDENT_INVESTIGATION','SECURITY_STORY');
CREATE TYPE report_kind     AS ENUM ('INCIDENT','DAILY_SUMMARY','WEEKLY_SUMMARY','SCAN_REPORT','CUSTOM');
CREATE TYPE report_status   AS ENUM ('QUEUED','GENERATING','READY','FAILED');
CREATE TYPE net_event_type  AS ENUM (
  'DEVICE_JOINED','DEVICE_LEFT','NEW_CONNECTION','PORT_ACTIVITY','DNS_QUERY','PROTOCOL_EVENT');
```

---

## 1. users

```sql
CREATE TABLE users (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email           CITEXT NOT NULL UNIQUE,
  username        VARCHAR(64) NOT NULL UNIQUE,
  password_hash   TEXT NOT NULL,                      -- argon2id, never plaintext
  role            user_role NOT NULL DEFAULT 'viewer',
  is_active       BOOLEAN NOT NULL DEFAULT TRUE,
  mfa_secret      TEXT,                               -- nullable, encrypted at rest
  failed_logins   SMALLINT NOT NULL DEFAULT 0,
  locked_until    TIMESTAMPTZ,
  last_login_at   TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_users_role_active ON users(role) WHERE is_active;
```

Supporting table for rotating refresh tokens (hashed, revocable):

```sql
CREATE TABLE refresh_tokens (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  TEXT NOT NULL UNIQUE,
  expires_at  TIMESTAMPTZ NOT NULL,
  revoked_at  TIMESTAMPTZ,
  user_agent  TEXT,
  ip_address  INET,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_refresh_user_active ON refresh_tokens(user_id) WHERE revoked_at IS NULL;
```

---

## 2. devices

One row per device observed on an authorized network. MAC is stored hashed with a deployment salt; the readable OUI vendor prefix is kept separately for display.

```sql
CREATE TABLE devices (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  mac_hash          CHAR(64) NOT NULL UNIQUE,          -- sha256(mac || salt)
  vendor            VARCHAR(128),                      -- from OUI lookup
  hostname          VARCHAR(255),
  last_ip           INET,
  device_type       VARCHAR(64),                       -- inferred, may be NULL
  os_guess          VARCHAR(128),                      -- passive inference, low confidence
  status            device_status NOT NULL DEFAULT 'UNKNOWN',
  is_authorized     BOOLEAN NOT NULL DEFAULT FALSE,    -- operator-marked known device
  risk_score        SMALLINT NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  risk_band         risk_band NOT NULL DEFAULT 'UNKNOWN',
  risk_confidence   NUMERIC(4,3) NOT NULL DEFAULT 0.000,
  risk_updated_at   TIMESTAMPTZ,
  first_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  notes             TEXT,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_devices_last_seen  ON devices(last_seen_at DESC);
CREATE INDEX idx_devices_risk       ON devices(risk_score DESC, risk_band);
CREATE INDEX idx_devices_status     ON devices(status);
CREATE INDEX idx_devices_hostname   ON devices USING gin (hostname gin_trgm_ops);
```

---

## 3. device_observations

Append-only sightings; the raw material for presence timelines and the `first_seen` logic.

```sql
CREATE TABLE device_observations (
  id             BIGSERIAL PRIMARY KEY,
  device_id      UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  observed_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  ip_address     INET,
  interface      VARCHAR(32),
  signal_source  VARCHAR(32) NOT NULL,                 -- 'arp' | 'mdns' | 'dhcp' | 'passive'
  rtt_ms         NUMERIC(8,2),
  is_new_device  BOOLEAN NOT NULL DEFAULT FALSE,
  batch_id       UUID NOT NULL,                        -- correlation_id of the monitor batch
  raw_metadata   JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX idx_devobs_device_time ON device_observations(device_id, observed_at DESC);
CREATE INDEX idx_devobs_time        ON device_observations(observed_at DESC);
CREATE INDEX idx_devobs_batch       ON device_observations(batch_id);
```

---

## 4. url_scans

```sql
CREATE TABLE url_scans (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id            UUID REFERENCES users(id) ON DELETE SET NULL,  -- NULL for gateway/anon scans
  url                TEXT NOT NULL,
  url_hash           CHAR(64) NOT NULL,                             -- sha256(normalised url)
  normalised_url     TEXT NOT NULL,
  scheme             VARCHAR(8) NOT NULL,
  domain             VARCHAR(255) NOT NULL,
  registered_domain  VARCHAR(255),
  tld                VARCHAR(32),
  resolved_ip        INET,
  status             scan_status NOT NULL DEFAULT 'PENDING',
  risk_score         SMALLINT CHECK (risk_score BETWEEN 0 AND 100),
  risk_band          risk_band NOT NULL DEFAULT 'UNKNOWN',
  confidence         NUMERIC(4,3) NOT NULL DEFAULT 0.000,           -- 0.000–1.000
  evidence_coverage  NUMERIC(4,3) NOT NULL DEFAULT 0.000,           -- drives UNKNOWN band
  scoring_version    VARCHAR(32) NOT NULL,                          -- which weight set produced this
  final_url          TEXT,                                          -- after redirect chain
  redirect_count     SMALLINT NOT NULL DEFAULT 0,
  http_status        SMALLINT,
  gateway_action     gateway_action NOT NULL DEFAULT 'NONE',
  gateway_acted_at   TIMESTAMPTZ,
  duration_ms        INTEGER,
  error_code         VARCHAR(64),
  error_detail       TEXT,
  requested_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at       TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_scans_urlhash_time ON url_scans(url_hash, created_at DESC);
CREATE INDEX idx_scans_domain       ON url_scans(registered_domain);
CREATE INDEX idx_scans_band_time    ON url_scans(risk_band, created_at DESC);
CREATE INDEX idx_scans_user_time    ON url_scans(user_id, created_at DESC);
CREATE INDEX idx_scans_status       ON url_scans(status) WHERE status IN ('PENDING','RUNNING');
```

---

## 5. url_features

Raw extracted facts, one row per scan. Kept separate from `url_scans` so the scoring engine can be re-run over historical features without re-fetching anything.

```sql
CREATE TABLE url_features (
  id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id               UUID NOT NULL UNIQUE REFERENCES url_scans(id) ON DELETE CASCADE,
  url_length            SMALLINT,
  host_length           SMALLINT,
  path_depth            SMALLINT,
  query_param_count     SMALLINT,
  subdomain_count       SMALLINT,
  digit_ratio           NUMERIC(5,4),
  entropy               NUMERIC(6,4),
  hyphen_count          SMALLINT,
  has_ip_literal        BOOLEAN NOT NULL DEFAULT FALSE,
  has_punycode          BOOLEAN NOT NULL DEFAULT FALSE,
  homograph_suspected   BOOLEAN NOT NULL DEFAULT FALSE,
  has_at_symbol         BOOLEAN NOT NULL DEFAULT FALSE,
  suspicious_keywords   TEXT[] NOT NULL DEFAULT '{}',
  suspicious_tld        BOOLEAN NOT NULL DEFAULT FALSE,
  brand_similarity      NUMERIC(4,3),                    -- levenshtein-based typosquat proximity
  brand_target          VARCHAR(128),
  domain_age_days       INTEGER,                         -- NULL = WHOIS unavailable, not "old"
  whois_registrar       VARCHAR(255),
  whois_privacy         BOOLEAN,
  dns_a_count           SMALLINT,
  dns_mx_present        BOOLEAN,
  dns_ttl               INTEGER,
  tls_valid             BOOLEAN,
  tls_issuer            VARCHAR(255),
  tls_age_days          INTEGER,
  tls_expires_in_days   INTEGER,
  tls_self_signed       BOOLEAN,
  asn                   INTEGER,
  asn_org               VARCHAR(255),
  hosting_country       CHAR(2),
  is_known_anonymiser   BOOLEAN NOT NULL DEFAULT FALSE,  -- VPN/Tor exit infra; NEVER implies identity
  content_has_password_field BOOLEAN,
  content_form_external_post  BOOLEAN,
  raw_features          JSONB NOT NULL DEFAULT '{}'::jsonb,
  extracted_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_features_domain_age ON url_features(domain_age_days);
CREATE INDEX idx_features_raw_gin    ON url_features USING gin (raw_features);
```

---

## 6. security_signals

The scoring ledger: one row per signal that contributed (or explicitly did not contribute) to a score. This table is what every AI explanation cites.

```sql
CREATE TABLE security_signals (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id          UUID REFERENCES url_scans(id) ON DELETE CASCADE,
  device_id        UUID REFERENCES devices(id) ON DELETE CASCADE,
  kind             signal_kind NOT NULL,
  code             VARCHAR(64) NOT NULL,               -- e.g. 'DOMAIN_AGE_UNDER_30D'
  label            VARCHAR(255) NOT NULL,
  triggered        BOOLEAN NOT NULL,
  observed_value   TEXT,
  threshold_value  TEXT,
  weight           NUMERIC(6,3) NOT NULL,              -- from the active weight set
  contribution     NUMERIC(6,3) NOT NULL,              -- weight × normalised strength
  data_available   BOOLEAN NOT NULL DEFAULT TRUE,      -- FALSE lowers evidence_coverage
  source           VARCHAR(64) NOT NULL,               -- 'lexical' | 'whois' | 'provider:X'
  scoring_version  VARCHAR(32) NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT signal_subject_ck CHECK (num_nonnulls(scan_id, device_id) = 1)
);
CREATE INDEX idx_signals_scan     ON security_signals(scan_id);
CREATE INDEX idx_signals_device   ON security_signals(device_id);
CREATE INDEX idx_signals_code     ON security_signals(code) WHERE triggered;
```

---

## 7. threat_detections

```sql
CREATE TABLE threat_detections (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id        UUID REFERENCES url_scans(id) ON DELETE CASCADE,
  device_id      UUID REFERENCES devices(id) ON DELETE SET NULL,
  incident_id    UUID,                                  -- FK added after incidents (see §11)
  category       threat_category NOT NULL,
  severity       severity NOT NULL,
  confidence     NUMERIC(4,3) NOT NULL,
  title          VARCHAR(255) NOT NULL,
  summary        TEXT NOT NULL,
  signal_codes   TEXT[] NOT NULL DEFAULT '{}',          -- which signals justified this
  detector       VARCHAR(64) NOT NULL,                  -- rule id, never 'llm'
  is_suppressed  BOOLEAN NOT NULL DEFAULT FALSE,
  detected_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_detections_time     ON threat_detections(detected_at DESC);
CREATE INDEX idx_detections_severity ON threat_detections(severity, detected_at DESC);
CREATE INDEX idx_detections_scan     ON threat_detections(scan_id);
CREATE INDEX idx_detections_device   ON threat_detections(device_id, detected_at DESC);
```

---

## 8. network_events

Append-only stream of discrete network observations from the monitor. Metadata only — no payloads.

```sql
CREATE TABLE network_events (
  id             BIGSERIAL PRIMARY KEY,
  event_uuid     UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  device_id      UUID REFERENCES devices(id) ON DELETE CASCADE,
  event_type     net_event_type NOT NULL,
  occurred_at    TIMESTAMPTZ NOT NULL,
  src_ip         INET,
  dst_ip         INET,
  dst_port       INTEGER CHECK (dst_port BETWEEN 0 AND 65535),
  protocol       VARCHAR(16),
  dst_hostname   VARCHAR(255),
  bytes_sent     BIGINT,
  bytes_received BIGINT,
  packet_count   INTEGER,
  batch_id       UUID NOT NULL,
  correlation_id UUID,
  details        JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_netev_time        ON network_events(occurred_at DESC);
CREATE INDEX idx_netev_device_time ON network_events(device_id, occurred_at DESC);
CREATE INDEX idx_netev_type_time   ON network_events(event_type, occurred_at DESC);
CREATE INDEX idx_netev_dst         ON network_events(dst_ip, dst_port);
CREATE INDEX idx_netev_corr        ON network_events(correlation_id);
```

> Partition candidate: `PARTITION BY RANGE (occurred_at)` monthly if the demo dataset grows. Deferred until measured.

---

## 9. traffic_statistics

Pre-aggregated per-device buckets — the baseline source for anomaly detection and the Traffic page.

```sql
CREATE TABLE traffic_statistics (
  id                 BIGSERIAL PRIMARY KEY,
  device_id          UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  bucket_start       TIMESTAMPTZ NOT NULL,
  bucket_seconds     INTEGER NOT NULL DEFAULT 300,
  bytes_sent         BIGINT NOT NULL DEFAULT 0,
  bytes_received     BIGINT NOT NULL DEFAULT 0,
  packets_sent       BIGINT NOT NULL DEFAULT 0,
  packets_received   BIGINT NOT NULL DEFAULT 0,
  connection_count   INTEGER NOT NULL DEFAULT 0,
  unique_destinations INTEGER NOT NULL DEFAULT 0,
  unique_ports       INTEGER NOT NULL DEFAULT 0,
  top_protocols      JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (device_id, bucket_start, bucket_seconds)
);
CREATE INDEX idx_traffic_bucket        ON traffic_statistics(bucket_start DESC);
CREATE INDEX idx_traffic_device_bucket ON traffic_statistics(device_id, bucket_start DESC);
```

---

## 10. anomalies

```sql
CREATE TABLE anomalies (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id        UUID REFERENCES devices(id) ON DELETE CASCADE,
  kind             anomaly_kind NOT NULL,
  severity         severity NOT NULL,
  detected_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  window_start     TIMESTAMPTZ NOT NULL,
  window_end       TIMESTAMPTZ NOT NULL,
  observed_value   NUMERIC(18,4),
  baseline_value   NUMERIC(18,4),
  deviation_sigma  NUMERIC(8,3),
  threshold_used   NUMERIC(18,4),
  detector         VARCHAR(64) NOT NULL,
  baseline_samples INTEGER NOT NULL DEFAULT 0,          -- low count ⇒ low confidence
  confidence       NUMERIC(4,3) NOT NULL DEFAULT 0.000,
  description      TEXT NOT NULL,
  evidence         JSONB NOT NULL DEFAULT '{}'::jsonb,
  is_acknowledged  BOOLEAN NOT NULL DEFAULT FALSE,
  incident_id      UUID,                                 -- FK added after incidents (§11)
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_anomalies_time     ON anomalies(detected_at DESC);
CREATE INDEX idx_anomalies_device   ON anomalies(device_id, detected_at DESC);
CREATE INDEX idx_anomalies_kind_sev ON anomalies(kind, severity);
```

---

## 11. incidents

```sql
CREATE TABLE incidents (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  reference         VARCHAR(24) NOT NULL UNIQUE,         -- e.g. 'INC-2026-0042'
  title             VARCHAR(255) NOT NULL,
  status            incident_status NOT NULL DEFAULT 'OPEN',
  severity          severity NOT NULL,
  risk_score        SMALLINT CHECK (risk_score BETWEEN 0 AND 100),
  confidence        NUMERIC(4,3) NOT NULL DEFAULT 0.000,
  correlation_rule  VARCHAR(64) NOT NULL,                -- which rule created it
  correlation_key   VARCHAR(255) NOT NULL,               -- dedup key (entity + window)
  summary           TEXT NOT NULL,
  primary_device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
  event_count       INTEGER NOT NULL DEFAULT 0,
  first_event_at    TIMESTAMPTZ NOT NULL,
  last_event_at     TIMESTAMPTZ NOT NULL,
  assigned_to       UUID REFERENCES users(id) ON DELETE SET NULL,
  resolved_at       TIMESTAMPTZ,
  resolution_note   TEXT,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX idx_incidents_dedup ON incidents(correlation_key)
  WHERE status IN ('OPEN','INVESTIGATING');
CREATE INDEX idx_incidents_status_time ON incidents(status, created_at DESC);
CREATE INDEX idx_incidents_severity    ON incidents(severity, created_at DESC);
CREATE INDEX idx_incidents_device      ON incidents(primary_device_id);

ALTER TABLE threat_detections
  ADD CONSTRAINT fk_detection_incident
  FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE SET NULL;
ALTER TABLE anomalies
  ADD CONSTRAINT fk_anomaly_incident
  FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE SET NULL;
```

---

## 12. incident_events

The join table that makes an incident a chain of **potentially related** events. Polymorphic by design so one incident can bind a scan, an anomaly and a detection.

```sql
CREATE TABLE incident_events (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id    UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  source_type    VARCHAR(32) NOT NULL,                  -- 'url_scan'|'anomaly'|'threat_detection'|'network_event'|'device_observation'
  source_id      UUID NOT NULL,
  occurred_at    TIMESTAMPTZ NOT NULL,
  sequence_no    INTEGER NOT NULL,
  relation       VARCHAR(64) NOT NULL DEFAULT 'potentially_related',
  relation_basis VARCHAR(64) NOT NULL,                  -- 'temporal'|'same_device'|'same_destination'|'pattern'
  relation_score NUMERIC(4,3) NOT NULL DEFAULT 0.000,
  note           TEXT,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (incident_id, source_type, source_id)
);
CREATE INDEX idx_incev_incident ON incident_events(incident_id, sequence_no);
CREATE INDEX idx_incev_source   ON incident_events(source_type, source_id);
CREATE INDEX idx_incev_time     ON incident_events(occurred_at DESC);
```

---

## 13. alerts

```sql
CREATE TABLE alerts (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  severity        severity NOT NULL,
  status          alert_status NOT NULL DEFAULT 'NEW',
  title           VARCHAR(255) NOT NULL,
  message         TEXT NOT NULL,
  source_type     VARCHAR(32) NOT NULL,                 -- 'incident'|'anomaly'|'threat_detection'|'url_scan'|'system'
  source_id       UUID,
  incident_id     UUID REFERENCES incidents(id) ON DELETE CASCADE,
  device_id       UUID REFERENCES devices(id) ON DELETE SET NULL,
  channel         VARCHAR(32) NOT NULL DEFAULT 'dashboard',
  delivered_at    TIMESTAMPTZ,
  acknowledged_by UUID REFERENCES users(id) ON DELETE SET NULL,
  acknowledged_at TIMESTAMPTZ,
  dedup_key       VARCHAR(255),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_alerts_status_time ON alerts(status, created_at DESC);
CREATE INDEX idx_alerts_severity    ON alerts(severity, created_at DESC);
CREATE UNIQUE INDEX idx_alerts_dedup ON alerts(dedup_key) WHERE status = 'NEW' AND dedup_key IS NOT NULL;
```

---

## 14. ai_analysis

Every LLM output is stored with the exact evidence it was given, so any claim can be audited after the fact.

```sql
CREATE TABLE ai_analysis (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  kind               analysis_kind NOT NULL,
  subject_type       VARCHAR(32) NOT NULL,              -- 'url_scan'|'device'|'incident'
  subject_id         UUID NOT NULL,
  requested_by       UUID REFERENCES users(id) ON DELETE SET NULL,
  simple_explanation TEXT NOT NULL,
  technical_details  TEXT NOT NULL,
  evidence_refs      JSONB NOT NULL DEFAULT '[]'::jsonb, -- [{type,id,code}] — the ONLY citable facts
  evidence_snapshot  JSONB NOT NULL DEFAULT '{}'::jsonb, -- exact tool payloads sent to the model
  tool_calls         JSONB NOT NULL DEFAULT '[]'::jsonb, -- [{tool,args,duration_ms,ok}]
  model_name         VARCHAR(64) NOT NULL,
  prompt_version     VARCHAR(32) NOT NULL,
  grounding_passed   BOOLEAN NOT NULL DEFAULT FALSE,     -- guard verdict
  grounding_notes    TEXT,
  uncertainty_level  VARCHAR(16) NOT NULL DEFAULT 'moderate',
  input_tokens       INTEGER,
  output_tokens      INTEGER,
  duration_ms        INTEGER,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_ai_subject ON ai_analysis(subject_type, subject_id, created_at DESC);
CREATE INDEX idx_ai_kind    ON ai_analysis(kind, created_at DESC);
```

---

## 15. recommendations

```sql
CREATE TABLE recommendations (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  analysis_id   UUID REFERENCES ai_analysis(id) ON DELETE CASCADE,
  incident_id   UUID REFERENCES incidents(id) ON DELETE CASCADE,
  device_id     UUID REFERENCES devices(id) ON DELETE CASCADE,
  scan_id       UUID REFERENCES url_scans(id) ON DELETE CASCADE,
  priority      severity NOT NULL,
  action        VARCHAR(255) NOT NULL,
  rationale     TEXT NOT NULL,
  evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  category      VARCHAR(64) NOT NULL,                   -- 'containment'|'hardening'|'investigation'|'user_action'
  is_automatable BOOLEAN NOT NULL DEFAULT FALSE,        -- advisory only; nothing auto-executes
  is_completed  BOOLEAN NOT NULL DEFAULT FALSE,
  completed_by  UUID REFERENCES users(id) ON DELETE SET NULL,
  completed_at  TIMESTAMPTZ,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_recs_incident ON recommendations(incident_id, priority);
CREATE INDEX idx_recs_open     ON recommendations(priority) WHERE NOT is_completed;
```

---

## 16. reports

```sql
CREATE TABLE reports (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  kind          report_kind NOT NULL,
  status        report_status NOT NULL DEFAULT 'QUEUED',
  title         VARCHAR(255) NOT NULL,
  incident_id   UUID REFERENCES incidents(id) ON DELETE CASCADE,
  period_start  TIMESTAMPTZ,
  period_end    TIMESTAMPTZ,
  generated_by  UUID REFERENCES users(id) ON DELETE SET NULL,
  analysis_id   UUID REFERENCES ai_analysis(id) ON DELETE SET NULL,
  content_md    TEXT,
  evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  file_path     TEXT,
  file_format   VARCHAR(16),                            -- 'pdf'|'html'|'md'
  file_bytes    BIGINT,
  error_detail  TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_reports_kind_time ON reports(kind, created_at DESC);
CREATE INDEX idx_reports_incident  ON reports(incident_id);
CREATE INDEX idx_reports_status    ON reports(status) WHERE status IN ('QUEUED','GENERATING');
```

---

## 17. audit_logs

Append-only. No `UPDATE`/`DELETE` grants for the application role.

```sql
CREATE TABLE audit_logs (
  id             BIGSERIAL PRIMARY KEY,
  occurred_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor_id       UUID REFERENCES users(id) ON DELETE SET NULL,
  actor_label    VARCHAR(128) NOT NULL,                 -- retained even if the user is deleted
  action         VARCHAR(64) NOT NULL,                  -- 'login.success','scan.create','gateway.proceed',...
  target_type    VARCHAR(32),
  target_id      UUID,
  outcome        VARCHAR(16) NOT NULL,                  -- 'success'|'failure'|'denied'
  ip_address     INET,
  user_agent     TEXT,
  request_id     UUID,
  correlation_id UUID,
  details        JSONB NOT NULL DEFAULT '{}'::jsonb     -- never contains secrets or raw credentials
);
CREATE INDEX idx_audit_time    ON audit_logs(occurred_at DESC);
CREATE INDEX idx_audit_actor   ON audit_logs(actor_id, occurred_at DESC);
CREATE INDEX idx_audit_action  ON audit_logs(action, occurred_at DESC);
CREATE INDEX idx_audit_target  ON audit_logs(target_type, target_id);
```

---

## 18. Configuration tables

Scoring weights and tool settings live in the DB so the Settings and Tool Config pages can tune them without a redeploy; the YAML file is the seeded default and the fallback.

```sql
CREATE TABLE scoring_config (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  version      VARCHAR(32) NOT NULL UNIQUE,
  is_active    BOOLEAN NOT NULL DEFAULT FALSE,
  weights      JSONB NOT NULL,                          -- {signal_code: weight}
  thresholds   JSONB NOT NULL,                          -- band cutoffs + coverage minimum
  updated_by   UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX idx_scoring_one_active ON scoring_config((is_active)) WHERE is_active;

CREATE TABLE tool_config (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tool_name    VARCHAR(64) NOT NULL UNIQUE,
  is_enabled   BOOLEAN NOT NULL DEFAULT TRUE,
  timeout_ms   INTEGER NOT NULL DEFAULT 5000,
  rate_limit_per_min INTEGER NOT NULL DEFAULT 60,
  settings     JSONB NOT NULL DEFAULT '{}'::jsonb,      -- provider names/URLs; NEVER API keys
  updated_by   UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

> API keys are read from environment variables at runtime and are never written to any table.

---

## 19. Relationship summary

```mermaid
erDiagram
    users ||--o{ url_scans : requests
    users ||--o{ audit_logs : acts
    users ||--o{ refresh_tokens : holds
    url_scans ||--|| url_features : has
    url_scans ||--o{ security_signals : produced
    url_scans ||--o{ threat_detections : triggers
    devices ||--o{ device_observations : sighted
    devices ||--o{ network_events : generates
    devices ||--o{ traffic_statistics : aggregates
    devices ||--o{ anomalies : exhibits
    devices ||--o{ security_signals : scored_by
    incidents ||--o{ incident_events : chains
    incidents ||--o{ alerts : raises
    incidents ||--o{ recommendations : advises
    incidents ||--o{ reports : documents
    incidents ||--o{ threat_detections : groups
    incidents ||--o{ anomalies : groups
    ai_analysis ||--o{ recommendations : yields
    ai_analysis ||--o{ reports : sources
```

## 20. Retention

| Table | Default retention | Mechanism |
|---|---|---|
| `network_events`, `device_observations` | 30 days | nightly worker delete by `occurred_at` |
| `traffic_statistics` | 90 days raw, rolled up beyond | worker aggregation |
| `url_scans` + `url_features` + `security_signals` | 365 days | cascade from scan |
| `incidents`, `incident_events`, `reports` | indefinite | manual archive only |
| `audit_logs` | indefinite | append-only, never auto-deleted |
