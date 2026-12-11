export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Minimal';
export type FindingKind = 'confirmed' | 'observation';

export interface OpenPort {
  port: number;
  protocol: 'tcp' | 'udp';
  service: string;
  banner: string;
}

export interface DeviceTelemetry {
  device_id: string;
  fw: string;
  temp: number;
  humidity?: number;
  uptime_sec: number;
  default_login: boolean;
  telnet_open: boolean;
  mqtt_tls: boolean;
  last_telemetry_at: string;
}

export interface DeviceRecord {
  id: string;
  name: string;
  ip: string;
  mac: string;
  vendor: string;
  type: string;
  firmware: string | null;
  confidence: number; // 0-100 evidence confidence
  first_seen: string;
  last_seen: string;
  http_banner: string;
  open_ports: OpenPort[];
  latest_score: number | null;
  latest_severity: Severity | null;
  latest_coverage: number | null;
  unknown_checks: string[];
  confirmed_count: number;
  observation_count: number;
  telemetry?: DeviceTelemetry;
  is_demo_board?: boolean;
}

export interface FindingRecord {
  id: string;
  scan_id: string;
  device_id: string;
  title: string;
  severity: Exclude<Severity, 'Minimal'>;
  evidence: string;
  cve_id: string | null;
  affected_range: string | null;
  detected_value: string;
  kind: FindingKind;
  dedup_group: string;
  resolved: boolean;
  remediation_hint?: {
    action: string;
    value: string;
  };
}

export interface ScoreContribution {
  finding_id: string;
  title: string;
  severity: Exclude<Severity, 'Minimal'>;
  kind: FindingKind;
  weight: number;
  risk_factor: number;
  deducted: number;
  dedup_skipped: boolean;
}

export interface ScanRecord {
  id: string;
  device_id: string;
  subnet: string;
  timestamp: string;
  score: number;
  severity: Severity;
  confidence: number;
  coverage: number;
  unknown_checks: string[];
  status: 'completed' | 'verification_rescan';
  trigger_note: string;
  firmware_snapshot: string | null;
  contributions: ScoreContribution[];
  findings_summary: {
    confirmed_open: number;
    observations_open: number;
    resolved: number;
  };
}

export interface LlmSuggestionRaw {
  action: string;
  value: string;
  reason: string;
  cve_id?: string | null;
}

export interface RuleCheckResult {
  rule_id: string;
  rule_name: string;
  passed: boolean;
  detail: string;
}

export interface ValidatedSuggestion {
  action: string;
  value: string;
  reason: string;
  cve_id: string | null;
  allowed: boolean;
  rejection_reasons: string[];
  rule_checks: RuleCheckResult[];
}

export interface AdviceResponse {
  device_id: string;
  generated_at: string;
  model: string;
  explanation: string;
  risk_if_ignored: string;
  valid_json_received: boolean;
  fallback_used: boolean;
  approved_suggestions: ValidatedSuggestion[];
  blocked_suggestions: ValidatedSuggestion[];
  input_findings_count: number;
}

export interface MqttMessage {
  id: string;
  timestamp: string;
  direction: 'device_to_broker' | 'controller_to_device' | 'device_ack';
  topic: string;
  payload: Record<string, unknown>;
}

export interface ApprovalResponse {
  device: DeviceRecord;
  command_sent: {
    topic: string;
    payload: { action: string; value: string };
  };
  device_ack: {
    topic: string;
    payload: Record<string, unknown>;
  };
  before_scan: ScanRecord | null;
  after_scan: ScanRecord;
  score_delta: number;
  resolved_findings: FindingRecord[];
  remaining_findings: FindingRecord[];
}
