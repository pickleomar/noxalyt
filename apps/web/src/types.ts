export type Role = 'viewer' | 'analyst' | 'admin';

export type Session = {
  auth_enabled: boolean;
  actor: string;
  role: Role;
  permissions: { view: boolean; analyze: boolean; admin: boolean };
};

export type Alert = {
  alert_id: string;
  rule_id: string;
  rule_version?: number;
  request_threshold?: number;
  window_seconds?: number;
  username: string;
  host: string;
  source_ip: string;
  triggered_at: string;
  evidence_ids: string[];
  summary?: string;
  limitation?: string;
  risk_score?: number;
  alert_threshold?: number;
  anchor_event_id?: string;
  trigger_event_id?: string;
  source_id?: string;
  source_label?: string;
  lab?: string;
  lab_label?: string;
  run_id?: string;
};

export type SourceCoverage = {
  status?: string;
  observed_kinds?: string[];
  unobserved_session_kinds?: string[];
  http_status_events?: number;
  completed_reset_events?: number;
  session_rule_version?: number;
  incomplete_session_events?: number;
  candidates_without_network_comparison?: number;
};

export type SourceSummary = {
  source_id: string;
  lab: string;
  lab_label: string;
  run_id: string;
  label: string;
  kind: string;
  stage: string;
  state: string;
  stages: Record<string, boolean>;
  alerts: number;
  observations: number;
  events: number | null;
  coverage: SourceCoverage | null;
  adapter: string | null;
  error: string | null;
};

export type SourcesResponse = {
  mode: string;
  items: SourceSummary[];
};

export type Finding = {
  status: string;
  finding: string;
  limitations: string[];
  timeline: { event_id: string; timestamp: string; outcome: string; event_type?: string }[];
  missing_evidence_ids: string[];
  unverified_evidence_ids: string[];
};

export type Case = { case_id: string; created_at: string; alert: Alert; source?: SourceSummary };
export type Detail = {
  alert: Alert;
  case_id: string | null;
  investigation: Finding | null;
  created_at?: string;
  source?: SourceSummary;
};
export type Evidence = { record: string; raw_ref: { path: string; line: number } };
export type Page<T> = {
  items: T[];
  total: number;
  limit?: number;
  offset?: number;
  unavailable_sources?: { source_id: string; error: string }[];
};
export type FeedStatus = {
  mode: 'saved' | 'shadow' | 'sources';
  state: string;
  evaluated_at?: string;
  events?: number | null;
  alerts?: number;
  observations?: number;
  sources?: number;
};

export type ServingHealth = {
  reachable: boolean;
  model_available: boolean;
  ready: boolean;
  detail: string;
};

export type ServingProfile = {
  profile_id: string;
  valid: boolean;
  active: boolean;
  provider?: string;
  alias?: string;
  context?: number;
  output_tokens?: number;
  timeout?: number;
  quantization?: string | null;
  artifact_sha256?: string | null;
  fingerprint?: string;
  serving_config_id?: string;
  error?: string;
};

export type ServingActive = {
  configured: boolean;
  profile_id?: string;
  source?: 'env' | 'saved' | 'env_fallback' | 'profile';
  env_default_profile_id?: string;
  fingerprint?: string;
  serving_config_id?: string;
  profile?: Record<string, unknown>;
  health: ServingHealth;
};

export type ServingProfilesResponse = {
  configured: boolean;
  items: ServingProfile[];
};

export const titles: Record<string, string> = {
  'ssh-success-after-failures': 'SSH login after repeated failures',
  'web-bad-request-burst': 'Repeated bad requests (HTTP 400)',
  'web-access-denial-burst': 'Repeated access denials (HTTP 401/403)',
  'web-server-error-burst': 'Repeated server errors (HTTP 5xx)',
  'web-password-reset-burst': 'Repeated password resets',
  'web-authenticated-session-client-change': 'Web session client change',
};
export const title = (rule: string) => titles[rule] ?? rule.replaceAll('-', ' ');
export const stamp = (timestamp?: string | null) =>
  timestamp ? timestamp.replace('T', ' ').replace(/(?:\.\d+)?(?:\+00:00|Z)$/, ' UTC') : '—';
export const shortTime = (timestamp?: string | null) =>
  timestamp ? timestamp.replace('T', ' ').slice(11, 19) : '—';
export const segment = encodeURIComponent;
