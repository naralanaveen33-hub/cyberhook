export type RiskBand = "UNKNOWN" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type UserRole = "admin" | "analyst" | "viewer";

export interface RiskBlock {
  score: number | null;
  band: RiskBand;
  confidence: number;
  evidence_coverage: number;
  scoring_version: string;
}

export interface User {
  id: string;
  email: string;
  username: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export interface Signal {
  id: string;
  code: string;
  kind: string;
  label: string;
  triggered: boolean;
  observed_value: string | null;
  threshold_value: string | null;
  weight: number;
  contribution: number;
  data_available: boolean;
  source: string;
}

export interface Detection {
  id: string;
  category: string;
  severity: Severity;
  confidence: number;
  title: string;
  summary: string;
  signal_codes: string[];
  detector: string;
  is_suppressed: boolean;
  detected_at: string;
  scan_id?: string | null;
  device_id?: string | null;
  incident_id?: string | null;
}

export interface ScanResult {
  scan_id: string;
  status: string;
  url: string;
  normalised_url: string;
  final_url: string | null;
  domain: string;
  registered_domain: string | null;
  risk: RiskBlock;
  categories: { category: string; severity: Severity; confidence: number; title: string }[];
  top_signals: { code: string; label: string; contribution: number; observed_value: string | null }[];
  unavailable: string[];
  redirect_count: number;
  http_status: number | null;
  duration_ms: number | null;
  error_code?: string | null;
  error_detail?: string | null;
  ai_analysis_id: string | null;
  ai_status: string;
  gateway_token: string | null;
  created_at: string;
  signals?: Signal[];
  detections?: Detection[];
  features?: Record<string, unknown> | null;
  redirect_chain?: RedirectHop[];
}

export interface RedirectHop {
  n: number;
  url: string;
  status: number | null;
  host: string;
  host_ip: string | null;
  tls: boolean;
  cross_domain: boolean;
  error?: string | null;
}

export interface Device {
  id: string;
  mac_hash: string;
  vendor: string | null;
  hostname: string | null;
  last_ip: string | null;
  device_type: string | null;
  os_guess: string | null;
  status: string;
  is_authorized: boolean;
  risk_score: number;
  risk_band: RiskBand;
  risk_confidence: number;
  first_seen_at: string;
  last_seen_at: string;
  notes: string | null;
}

export interface Anomaly {
  id: string;
  kind: string;
  severity: Severity;
  detected_at: string;
  description: string;
  deviation_sigma: number | null;
  baseline_samples: number;
  confidence: number;
  incident_id?: string | null;
}

export interface Incident {
  id: string;
  reference: string;
  title: string;
  status: string;
  severity: Severity;
  risk_score: number | null;
  confidence: number;
  correlation_rule: string;
  summary: string;
  primary_device_id: string | null;
  event_count: number;
  first_event_at: string;
  last_event_at: string;
  assigned_to: string | null;
  resolved_at: string | null;
  resolution_note: string | null;
  created_at: string;
}

export interface IncidentEventItem {
  sequence_no: number;
  source_type: string;
  source_id: string;
  occurred_at: string;
  relation: string;
  relation_basis: string;
  relation_score: number;
  summary: string;
}

export interface Alert {
  id: string;
  severity: Severity;
  status: string;
  title: string;
  message: string;
  source_type: string;
  source_id: string | null;
  incident_id: string | null;
  device_id: string | null;
  acknowledged_at: string | null;
  dismissal_reason: string | null;
  created_at: string;
}

export interface Analysis {
  id: string;
  kind?: string;
  subject_type?: string;
  subject_id?: string;
  simple_explanation: string;
  technical_details: string;
  evidence_refs: { type: string; id: string; code?: string | null }[];
  tool_calls: { tool: string; duration_ms: number; ok: boolean; error?: string }[];
  unavailable: string[];
  model_name: string;
  prompt_version?: string;
  grounding_passed: boolean;
  grounding_notes?: string | null;
  is_fallback: boolean;
  uncertainty_level: string;
  duration_ms?: number | null;
  input_tokens?: number | null;
  output_tokens?: number | null;
  created_at: string;
}

export interface Report {
  id: string;
  kind: string;
  status: string;
  title: string;
  incident_id: string | null;
  file_format: string | null;
  file_bytes: number | null;
  error_detail: string | null;
  created_at: string;
  content_md?: string | null;
  evidence_refs?: { type: string; id: string }[];
}

export interface WsFrame {
  channel?: string;
  event: string;
  seq?: number;
  ts?: string;
  correlation_id?: string | null;
  data?: Record<string, any>;
  channels?: string[];
  code?: string;
}
