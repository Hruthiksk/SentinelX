import type {
  AdviceResponse,
  ApprovalResponse,
  DeviceRecord,
  FindingRecord,
  MqttMessage,
  ScanRecord,
  ValidatedSuggestion,
} from './types';

async function apiRequest<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: {
      'Content-Type': 'application/json',
      ...(options?.headers ?? {}),
    },
    ...options,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const errMsg =
      typeof data?.error === 'string'
        ? data.error
        : `Request failed with status ${res.status}`;
    const error = new Error(errMsg) as Error & { details?: unknown; status?: number };
    error.details = data;
    error.status = res.status;
    throw error;
  }

  return data as T;
}

export function fetchDevices() {
  return apiRequest<{ configured_subnet: string; devices: DeviceRecord[] }>('/api/devices');
}

export function triggerSubnetScan(subnet: string) {
  return apiRequest<{
    subnet: string;
    scanned_at: string;
    devices: DeviceRecord[];
    scans: ScanRecord[];
  }>('/api/scan', {
    method: 'POST',
    body: JSON.stringify({ subnet }),
  });
}

export function fetchDeviceFindings(deviceId: string) {
  return apiRequest<{
    device: DeviceRecord;
    latest_scan: ScanRecord | null;
    findings: FindingRecord[];
    cached_advice: AdviceResponse | null;
  }>(`/api/findings/${encodeURIComponent(deviceId)}`);
}

export function fetchAdvisorModels() {
  return apiRequest<{
    provider: string;
    default_model: string;
    models: string[];
  }>('/api/advisor/models');
}

export function requestAiAdvice(deviceId: string, model?: string) {
  return apiRequest<AdviceResponse>('/api/advise', {
    method: 'POST',
    body: JSON.stringify({ device_id: deviceId, model }),
  });
}

export function approveAndApplyFix(payload: {
  device_id: string;
  action: string;
  value: string;
  cve_id: string | null;
  reason: string;
}) {
  return apiRequest<ApprovalResponse>('/api/approve', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function fetchDeviceHistory(deviceId: string) {
  return apiRequest<{
    device_id: string;
    scans: ScanRecord[];
    baseline_scan: ScanRecord | null;
    latest_scan: ScanRecord | null;
    total_score_delta: number;
  }>(`/api/history/${encodeURIComponent(deviceId)}`);
}

export function fetchSafetySpec() {
  return apiRequest<{
    rules: Array<{ id: string; name: string; summary: string }>;
    allowed_actions: Record<string, { description: string; allowedValues: string[] }>;
  }>('/api/safety/spec');
}

export function runSafetyValidatorTest(payload: {
  device_id: string;
  action: string;
  value: string;
  cve_id: string | null;
  reason: string;
}) {
  return apiRequest<{
    device_id: string;
    verified_active_cves: string[];
    result: ValidatedSuggestion;
  }>('/api/validate-test', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function fetchMqttMessages() {
  return apiRequest<{
    broker: string;
    nodes: Array<{
      id: string;
      name: string;
      product: string | null;
      firmware: string | null;
      supports_mqtt: boolean;
      is_demo_board: boolean;
      http_banner: string;
      telemetry?: DeviceRecord['telemetry'];
    }>;
    messages: MqttMessage[];
  }>('/api/mqtt/messages');
}

export function resetDemoEnvironment() {
  return apiRequest<{
    message: string;
    subnet: string;
    scanned_at: string;
    devices: DeviceRecord[];
    scans: ScanRecord[];
  }>('/api/demo/reset', {
    method: 'POST',
  });
}
