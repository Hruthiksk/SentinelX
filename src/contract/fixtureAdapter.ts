import {
  PROVISIONAL_SCHEMA_VERSION,
  type CollectionEnvelope,
  type CreateScanRequest,
  type CreateScanResponse,
  type GetScanResponse,
  type ListDevicesResponse,
  type ListFindingsQuery,
  type ListFindingsResponse,
  type ProvisionalDataAdapter,
  type ProvisionalDevice,
  type ProvisionalEvidenceItem,
  type ProvisionalFinding,
  type ProvisionalObservation,
  type ProvisionalScan,
  type ProvisionalVerification,
  type SingleEnvelope,
  type VerifyFindingRequest,
  type VerifyFindingResponse,
} from './types.ts';

const FIXTURE_GENERATED_AT = '2026-12-11T15:30:00.000Z';

const FIXTURE_DEVICES: ProvisionalDevice[] = [
  {
    device_id: 'dev-cam-01',
    observed_at: '2026-12-11T15:25:00.000Z',
    ip: '192.168.43.104',
    mac: '24:6F:28:A1:4C:90',
    vendor: 'Espressif / Matrix Lab',
    model: 'SentinelCam-ESP32-S3',
    firmware: '1.0.2',
    identity_confidence: 0.94,
    evidence_refs: ['ev-cam-banner-01', 'ev-cam-default-auth-01'],
  },
  {
    device_id: 'dev-hub-02',
    observed_at: '2026-12-11T15:25:12.000Z',
    ip: '192.168.43.112',
    mac: 'A4:CF:12:7B:09:E2',
    vendor: 'Espressif Systems',
    model: 'EnvHub-ESP8266',
    firmware: '2.4.1',
    identity_confidence: 0.91,
    evidence_refs: ['ev-hub-tls-benign-01'],
  },
  {
    device_id: 'dev-plug-03',
    observed_at: '2026-12-11T15:25:30.000Z',
    ip: '192.168.43.128',
    // mac intentionally omitted to verify optional local-only handling
    vendor: null,
    model: null,
    firmware: null,
    identity_confidence: 0.32,
    evidence_refs: ['ev-plug-suppressed-banner-01', 'ev-plug-unknown-proto-01'],
  },
];

const FIXTURE_SCAN_BASELINE: ProvisionalScan = {
  scan_id: 'scan-fixture-001',
  timestamp: '2026-12-11T15:25:30.000Z',
  authorized_scope: '192.168.43.0/24',
  scan_status: 'partial',
  planned_checks: [
    'chk.http.banner',
    'chk.auth.default_credentials',
    'chk.mqtt.tls_transport',
    'chk.firmware.advisory_match',
    'chk.ports.telnet_exposed',
  ],
  completed_checks: [
    'chk.http.banner',
    'chk.auth.default_credentials',
    'chk.mqtt.tls_transport',
  ],
  limitations: [
    'dev-plug-03 suppressed HTTP banner and returned firmware=null; firmware advisory matching skipped for this node.',
    'dev-plug-03 does not expose an MQTT management endpoint; TLS transport check returned outcome=unknown.',
  ],
};

const FIXTURE_SCAN_AFTER: ProvisionalScan = {
  scan_id: 'scan-fixture-002',
  timestamp: '2026-12-11T15:28:10.000Z',
  authorized_scope: '192.168.43.0/24',
  scan_status: 'completed',
  planned_checks: [
    'chk.http.banner',
    'chk.auth.default_credentials',
    'chk.mqtt.tls_transport',
    'chk.firmware.advisory_match',
    'chk.ports.telnet_exposed',
  ],
  completed_checks: [
    'chk.http.banner',
    'chk.auth.default_credentials',
    'chk.mqtt.tls_transport',
    'chk.firmware.advisory_match',
    'chk.ports.telnet_exposed',
  ],
  limitations: [
    'dev-plug-03 remains firmware=null; advisory comparison remains inconclusive.',
  ],
};

const FIXTURE_OBSERVATIONS: ProvisionalObservation[] = [
  {
    observation_id: 'obs-cam-auth-01',
    device_id: 'dev-cam-01',
    check_id: 'chk.auth.default_credentials',
    observed_at: '2026-12-11T15:25:05.000Z',
    outcome: 'observed',
    evidence_refs: ['ev-cam-default-auth-01'],
  },
  {
    observation_id: 'obs-cam-fw-01',
    device_id: 'dev-cam-01',
    check_id: 'chk.firmware.advisory_match',
    observed_at: '2026-12-11T15:25:07.000Z',
    outcome: 'observed',
    evidence_refs: ['ev-cam-banner-01'],
  },
  {
    observation_id: 'obs-hub-cleartext-01',
    device_id: 'dev-hub-02',
    check_id: 'chk.mqtt.tls_transport',
    observed_at: '2026-12-11T15:25:15.000Z',
    outcome: 'not_observed',
    evidence_refs: ['ev-hub-tls-benign-01'],
  },
  {
    observation_id: 'obs-plug-fw-01',
    device_id: 'dev-plug-03',
    check_id: 'chk.firmware.advisory_match',
    observed_at: '2026-12-11T15:25:31.000Z',
    outcome: 'unknown',
    evidence_refs: ['ev-plug-suppressed-banner-01'],
  },
  {
    observation_id: 'obs-plug-proto-01',
    device_id: 'dev-plug-03',
    check_id: 'chk.mqtt.tls_transport',
    observed_at: '2026-12-11T15:25:32.000Z',
    outcome: 'error',
    evidence_refs: ['ev-plug-unknown-proto-01'],
  },
];

const FIXTURE_FINDINGS: ProvisionalFinding[] = [
  {
    finding_id: 'fnd-cam-default-login-01',
    device_id: 'dev-cam-01',
    check_id: 'chk.auth.default_credentials',
    type: 'configuration',
    severity: 'high',
    confidence: 0.95,
    evidence_refs: ['ev-cam-default-auth-01'],
    source_refs: ['policy://sentinelx/default-credentials'],
    remediation_id: 'rem-disable-default-login',
    status: 'resolved',
    classification_label: 'actionable_risk',
  },
  {
    finding_id: 'fnd-cam-fw-advisory-01',
    device_id: 'dev-cam-01',
    check_id: 'chk.firmware.advisory_match',
    type: 'applicable_cve',
    severity: 'critical',
    confidence: 0.9,
    evidence_refs: ['ev-cam-banner-01'],
    // Explicitly NOT an invented CVE identifier; real CVE IDs must come from verified scanner feeds.
    source_refs: ['fixture://advisory-index/unassigned-sample'],
    remediation_id: 'rem-update-fw-1.2.0',
    status: 'open',
    classification_label: 'actionable_risk',
  },
  {
    finding_id: 'fnd-hub-tls-benign-01',
    device_id: 'dev-hub-02',
    check_id: 'chk.mqtt.tls_transport',
    type: 'configuration',
    severity: 'info',
    confidence: 0.92,
    evidence_refs: ['ev-hub-tls-benign-01'],
    source_refs: ['policy://sentinelx/mqtt-tls-baseline'],
    remediation_id: null,
    status: 'resolved',
    classification_label: 'benign_configuration',
  },
  {
    finding_id: 'fnd-plug-unknown-fw-01',
    device_id: 'dev-plug-03',
    check_id: 'chk.firmware.advisory_match',
    type: 'observation',
    severity: 'low',
    confidence: 0.35,
    evidence_refs: ['ev-plug-suppressed-banner-01'],
    source_refs: [],
    remediation_id: null,
    status: 'inconclusive',
    classification_label: 'informational',
  },
];

const FIXTURE_VERIFICATIONS: ProvisionalVerification[] = [
  {
    original_finding_id: 'fnd-cam-default-login-01',
    before_scan_id: 'scan-fixture-001',
    after_scan_id: 'scan-fixture-002',
    same_device_confirmed: true,
    check_outcome: 'not_observed',
    device_function_outcome: 'healthy',
    verdict: 'resolved',
    evidence_refs: ['ev-cam-hardened-auth-after-01'],
  },
  {
    original_finding_id: 'fnd-cam-fw-advisory-01',
    before_scan_id: 'scan-fixture-001',
    after_scan_id: 'scan-fixture-002',
    same_device_confirmed: true,
    check_outcome: 'observed',
    device_function_outcome: 'healthy',
    verdict: 'still_present',
    evidence_refs: ['ev-cam-banner-01'],
  },
  {
    original_finding_id: 'fnd-plug-unknown-fw-01',
    before_scan_id: 'scan-fixture-001',
    after_scan_id: 'scan-fixture-002',
    same_device_confirmed: false,
    check_outcome: 'unknown',
    device_function_outcome: 'unknown',
    verdict: 'inconclusive',
    evidence_refs: ['ev-plug-suppressed-banner-01'],
  },
];

const FIXTURE_EVIDENCE: ProvisionalEvidenceItem[] = [
  {
    evidence_id: 'ev-cam-banner-01',
    kind: 'banner',
    summary: 'HTTP port 80 banner reported SentinelCam-ESP32-S3 firmware 1.0.2.',
    captured_at: '2026-12-11T15:25:00.000Z',
    sanitized_excerpt: 'Server: SentinelCam-ESP32/1.0.2 (lwIP/2.1.2)',
  },
  {
    evidence_id: 'ev-cam-default-auth-01',
    kind: 'config_check',
    summary: 'Baseline check observed default_login=true on management header.',
    captured_at: '2026-12-11T15:25:05.000Z',
    sanitized_excerpt: 'auth=default',
  },
  {
    evidence_id: 'ev-cam-hardened-auth-after-01',
    kind: 'config_check',
    summary: 'Post-remediation check confirmed default credentials disabled and telemetry healthy.',
    captured_at: '2026-12-11T15:28:08.000Z',
    sanitized_excerpt: 'auth=hardened; device_state=applied',
  },
  {
    evidence_id: 'ev-hub-tls-benign-01',
    kind: 'config_check',
    summary: 'Benign configuration example: MQTT broker link uses TLS 1.3 on TCP/8883 with no cleartext fallback.',
    captured_at: '2026-12-11T15:25:15.000Z',
    sanitized_excerpt: 'mqtt=tls1.3; port=8883; label=benign_configuration',
  },
  {
    evidence_id: 'ev-plug-suppressed-banner-01',
    kind: 'banner',
    summary: 'HTTP server suppressed product and firmware version; CVE applicability cannot be evaluated.',
    captured_at: '2026-12-11T15:25:30.000Z',
    sanitized_excerpt: 'Server: httpd (banner suppressed)',
  },
  {
    evidence_id: 'ev-plug-unknown-proto-01',
    kind: 'port_probe',
    summary: 'Port TCP/6668 returned unrecognized binary protocol; MQTT probe errored.',
    captured_at: '2026-12-11T15:25:32.000Z',
    sanitized_excerpt: 'port=6668/tcp; protocol=unknown_binary',
  },
];

function wrapCollection<T>(items: T[]): CollectionEnvelope<T, 'fixture'> {
  return {
    schema_version: PROVISIONAL_SCHEMA_VERSION,
    contract_status: 'provisional',
    data_source: 'fixture',
    generated_at: FIXTURE_GENERATED_AT,
    items,
    total_count: items.length,
    next_cursor: null,
  };
}

function wrapSingle<T>(data: T): SingleEnvelope<T, 'fixture'> {
  return {
    schema_version: PROVISIONAL_SCHEMA_VERSION,
    contract_status: 'provisional',
    data_source: 'fixture',
    generated_at: FIXTURE_GENERATED_AT,
    data,
  };
}

/**
 * Small fixture adapter strictly labelled `data_source: 'fixture'`.
 * Never impersonates live scanner/backend data.
 */
export function createProvisionalFixtureAdapter(): ProvisionalDataAdapter<'fixture'> {
  const scansById = new Map<string, ProvisionalScan>([
    [FIXTURE_SCAN_BASELINE.scan_id, FIXTURE_SCAN_BASELINE],
    [FIXTURE_SCAN_AFTER.scan_id, FIXTURE_SCAN_AFTER],
  ]);

  return {
    dataSource: 'fixture',

    async listDevices(): Promise<ListDevicesResponse<'fixture'>> {
      return wrapCollection(FIXTURE_DEVICES);
    },

    async listFindings(query?: ListFindingsQuery): Promise<ListFindingsResponse<'fixture'>> {
      const filtered = FIXTURE_FINDINGS.filter((f) => {
        if (query?.device_id && f.device_id !== query.device_id) return false;
        if (query?.status && f.status !== query.status) return false;
        if (query?.type && f.type !== query.type) return false;
        return true;
      });
      return wrapCollection(filtered);
    },

    async getScan(scanId: string): Promise<GetScanResponse<'fixture'>> {
      const scan = scansById.get(scanId) ?? FIXTURE_SCAN_BASELINE;
      return wrapSingle({
        scan,
        devices: FIXTURE_DEVICES,
        observations: FIXTURE_OBSERVATIONS,
        findings: FIXTURE_FINDINGS,
      });
    },

    async createScan(req: CreateScanRequest): Promise<CreateScanResponse<'fixture'>> {
      const scan: ProvisionalScan = {
        ...FIXTURE_SCAN_BASELINE,
        authorized_scope: req.authorized_scope,
        ...(req.requested_checks?.length ? { planned_checks: req.requested_checks } : {}),
      };
      return wrapSingle({
        scan,
        devices: FIXTURE_DEVICES,
        observations: FIXTURE_OBSERVATIONS,
        findings: FIXTURE_FINDINGS,
      });
    },

    async verifyFinding(
      findingId: string,
      _req?: VerifyFindingRequest
    ): Promise<VerifyFindingResponse<'fixture'>> {
      const match =
        FIXTURE_VERIFICATIONS.find((v) => v.original_finding_id === findingId) ??
        FIXTURE_VERIFICATIONS[2];
      return wrapSingle({
        verification: match,
        verification_job_status: 'completed',
      });
    },

    async getEvidenceByIds(
      ids: string[]
    ): Promise<CollectionEnvelope<ProvisionalEvidenceItem, 'fixture'>> {
      const idSet = new Set(ids);
      return wrapCollection(FIXTURE_EVIDENCE.filter((e) => idSet.has(e.evidence_id)));
    },

    async getVerificationHistory(
      findingId?: string
    ): Promise<CollectionEnvelope<ProvisionalVerification, 'fixture'>> {
      const items = findingId
        ? FIXTURE_VERIFICATIONS.filter((v) => v.original_finding_id === findingId)
        : FIXTURE_VERIFICATIONS;
      return wrapCollection(items);
    },
  };
}
