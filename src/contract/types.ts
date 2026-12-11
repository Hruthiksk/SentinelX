/**
 * PROVISIONAL Frontend API Contract for SentinelX.
 *
 * IMPORTANT:
 * - This schema is PROVISIONAL and NOT yet implemented by the current prototype
 *   backend (`server.ts` / `src/types.ts`).
 * - Do not assume live endpoints implement these shapes until Pradeepa approves
 *   the interface details in `docs/PROVISIONAL_API_CONTRACT.md`.
 */

export const PROVISIONAL_SCHEMA_VERSION = '0.1.0-provisional' as const;

export type DataSource = 'fixture' | 'live' | 'historical';
export type ContractStatus = 'provisional' | 'approved';

export type IsoTimestamp = string;

export type ObservationOutcome = 'observed' | 'not_observed' | 'unknown' | 'error';
export type FindingType = 'configuration' | 'applicable_cve' | 'observation';
export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingStatus = 'open' | 'resolved' | 'inconclusive';

export type ScanStatus = 'queued' | 'running' | 'completed' | 'partial' | 'failed';
export type VerificationVerdict = 'resolved' | 'still_present' | 'inconclusive';
export type DeviceFunctionOutcome = 'healthy' | 'degraded' | 'unreachable' | 'unknown';

/**
 * Provisional core entity: discovered or observed IoT device.
 * Note: `mac` is optional and restricted to authorized local-subnet context.
 */
export interface ProvisionalDevice {
  device_id: string;
  observed_at: IsoTimestamp;
  ip: string;
  mac?: string | null;
  vendor: string | null;
  model: string | null;
  firmware: string | null;
  /** Provisional: confirm with backend whether scale is 0..1 or 0..100. */
  identity_confidence: number;
  evidence_refs: string[];
}

/**
 * Provisional check observation prior to finding classification.
 */
export interface ProvisionalObservation {
  observation_id: string;
  device_id: string;
  check_id: string;
  observed_at: IsoTimestamp;
  outcome: ObservationOutcome;
  evidence_refs: string[];
}

/**
 * Provisional finding derived from scanner checks and/or verified local advisories.
 */
export interface ProvisionalFinding {
  finding_id: string;
  device_id: string;
  check_id: string;
  type: FindingType;
  severity: FindingSeverity;
  confidence: number;
  evidence_refs: string[];
  source_refs: string[];
  remediation_id: string | null;
  status: FindingStatus;
  /** Optional non-authoritative UI label (e.g. "benign_configuration" in fixtures). */
  classification_label?: 'benign_configuration' | 'actionable_risk' | 'informational';
}

/**
 * Provisional scan record with explicit planned vs completed checks and limitations.
 */
export interface ProvisionalScan {
  scan_id: string;
  timestamp: IsoTimestamp;
  authorized_scope: string;
  scan_status: ScanStatus;
  planned_checks: string[];
  completed_checks: string[];
  limitations: string[];
}

/**
 * Provisional verification result comparing before/after scans for one finding.
 */
export interface ProvisionalVerification {
  original_finding_id: string;
  before_scan_id: string;
  after_scan_id: string;
  same_device_confirmed: boolean;
  check_outcome: ObservationOutcome;
  device_function_outcome: DeviceFunctionOutcome;
  verdict: VerificationVerdict;
  evidence_refs: string[];
}

/**
 * Provisional auxiliary lookup records referenced by `evidence_refs` / `remediation_id`.
 * Access path (embedded map vs dedicated GET endpoints) requires backend approval.
 */
export interface ProvisionalEvidenceItem {
  evidence_id: string;
  kind: 'banner' | 'port_probe' | 'telemetry' | 'config_check' | 'advisory_match';
  summary: string;
  captured_at: IsoTimestamp;
  sanitized_excerpt: string;
}

export interface ProvisionalRemediationSummary {
  remediation_id: string;
  action: string;
  target_value: string;
  requires_human_approval: true;
  description: string;
}

export interface ProvisionalExplanation {
  finding_id: string;
  summary: string;
  risk_if_ignored: string;
  grounded_evidence_refs: string[];
  model_id: string;
  generated_at: IsoTimestamp;
}

export interface ProvisionalErrorDetail {
  code: string;
  message: string;
  retryable: boolean;
  details?: Record<string, unknown>;
}

export interface ProvisionalApiErrorBody {
  schema_version: string;
  timestamp: IsoTimestamp;
  request_id?: string;
  error: ProvisionalErrorDetail;
}

/**
 * Discriminated source metadata prevents silently mixing fixture, live, and historical records.
 */
export interface SourcedEnvelopeMeta<TSource extends DataSource = DataSource> {
  schema_version: string;
  contract_status: ContractStatus;
  data_source: TSource;
  generated_at: IsoTimestamp;
}

export interface CollectionEnvelope<TItem, TSource extends DataSource = DataSource>
  extends SourcedEnvelopeMeta<TSource> {
  items: TItem[];
  total_count: number;
  next_cursor?: string | null;
}

export interface SingleEnvelope<TData, TSource extends DataSource = DataSource>
  extends SourcedEnvelopeMeta<TSource> {
  data: TData;
}

/**
 * Provisional request & response shapes for proposed routes:
 * - POST /scans
 * - GET /scans/{id}
 * - GET /devices
 * - GET /findings
 * - POST /findings/{id}/verify
 */
export interface CreateScanRequest {
  authorized_scope: string;
  requested_checks?: string[];
}

export type CreateScanResponse<TSource extends DataSource = DataSource> = SingleEnvelope<
  {
    scan: ProvisionalScan;
    /** Present if backend chooses synchronous return; omitted if 202 polling is used. */
    devices?: ProvisionalDevice[];
    observations?: ProvisionalObservation[];
    findings?: ProvisionalFinding[];
  },
  TSource
>;

export type GetScanResponse<TSource extends DataSource = DataSource> = SingleEnvelope<
  {
    scan: ProvisionalScan;
    devices: ProvisionalDevice[];
    observations: ProvisionalObservation[];
    findings: ProvisionalFinding[];
  },
  TSource
>;

export type ListDevicesResponse<TSource extends DataSource = DataSource> = CollectionEnvelope<
  ProvisionalDevice,
  TSource
>;

export interface ListFindingsQuery {
  device_id?: string;
  scan_id?: string;
  status?: FindingStatus;
  type?: FindingType;
}

export type ListFindingsResponse<TSource extends DataSource = DataSource> = CollectionEnvelope<
  ProvisionalFinding,
  TSource
>;

export interface VerifyFindingRequest {
  before_scan_id?: string;
  confirm_same_device_required?: boolean;
}

export type VerifyFindingResponse<TSource extends DataSource = DataSource> = SingleEnvelope<
  {
    verification: ProvisionalVerification;
    /** Present if verification runs asynchronously and requires polling. */
    verification_job_status?: 'queued' | 'running' | 'completed';
  },
  TSource
>;

/**
 * Minimal frontend adapter contract so UI components consume one typed interface
 * with explicit discriminated `data_source` tags.
 */
export interface ProvisionalDataAdapter<TSource extends DataSource = DataSource> {
  readonly dataSource: TSource;
  listDevices(): Promise<ListDevicesResponse<TSource>>;
  listFindings(query?: ListFindingsQuery): Promise<ListFindingsResponse<TSource>>;
  getScan(scanId: string): Promise<GetScanResponse<TSource>>;
  createScan(req: CreateScanRequest): Promise<CreateScanResponse<TSource>>;
  verifyFinding(
    findingId: string,
    req?: VerifyFindingRequest
  ): Promise<VerifyFindingResponse<TSource>>;
  getEvidenceByIds(ids: string[]): Promise<CollectionEnvelope<ProvisionalEvidenceItem, TSource>>;
  getVerificationHistory(
    findingId?: string
  ): Promise<CollectionEnvelope<ProvisionalVerification, TSource>>;
}
