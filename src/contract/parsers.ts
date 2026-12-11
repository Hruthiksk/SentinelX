import type {
  CollectionEnvelope,
  ContractStatus,
  DataSource,
  DeviceFunctionOutcome,
  FindingSeverity,
  FindingStatus,
  FindingType,
  ObservationOutcome,
  ProvisionalApiErrorBody,
  ProvisionalDevice,
  ProvisionalFinding,
  ProvisionalObservation,
  ProvisionalScan,
  ProvisionalVerification,
  ScanStatus,
  SingleEnvelope,
  SourcedEnvelopeMeta,
  VerificationVerdict,
} from './types.ts';

export class ContractParseError extends Error {
  readonly path: string;

  constructor(path: string, message: string) {
    super(`Contract parse error at "${path}": ${message}`);
    this.name = 'ContractParseError';
    this.path = path;
  }
}

const DATA_SOURCES: readonly DataSource[] = ['fixture', 'live', 'historical'];
const CONTRACT_STATUSES: readonly ContractStatus[] = ['provisional', 'approved'];
const OBSERVATION_OUTCOMES: readonly ObservationOutcome[] = [
  'observed',
  'not_observed',
  'unknown',
  'error',
];
const FINDING_TYPES: readonly FindingType[] = ['configuration', 'applicable_cve', 'observation'];
const FINDING_SEVERITIES: readonly FindingSeverity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
];
const FINDING_STATUSES: readonly FindingStatus[] = ['open', 'resolved', 'inconclusive'];
const SCAN_STATUSES: readonly ScanStatus[] = [
  'queued',
  'running',
  'completed',
  'partial',
  'failed',
];
const VERIFICATION_VERDICTS: readonly VerificationVerdict[] = [
  'resolved',
  'still_present',
  'inconclusive',
];
const DEVICE_FUNCTION_OUTCOMES: readonly DeviceFunctionOutcome[] = [
  'healthy',
  'degraded',
  'unreachable',
  'unknown',
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function expectRecord(value: unknown, path: string): Record<string, unknown> {
  if (!isRecord(value)) {
    throw new ContractParseError(path, 'expected JSON object');
  }
  return value;
}

function expectNonEmptyString(value: unknown, path: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new ContractParseError(path, 'expected non-empty string');
  }
  return value;
}

function expectNullableString(value: unknown, path: string): string | null {
  if (value === null) return null;
  if (typeof value !== 'string') {
    throw new ContractParseError(path, 'expected string or null');
  }
  return value;
}

function expectOptionalNullableString(value: unknown, path: string): string | null | undefined {
  if (value === undefined) return undefined;
  return expectNullableString(value, path);
}

function expectIsoTimestamp(value: unknown, path: string): string {
  const str = expectNonEmptyString(value, path);
  const parsed = Date.parse(str);
  if (Number.isNaN(parsed)) {
    throw new ContractParseError(path, `invalid ISO timestamp "${str}"`);
  }
  return str;
}

function expectFiniteNumber(value: unknown, path: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new ContractParseError(path, 'expected finite number');
  }
  return value;
}

function expectBoolean(value: unknown, path: string): boolean {
  if (typeof value !== 'boolean') {
    throw new ContractParseError(path, 'expected boolean');
  }
  return value;
}

function expectStringArray(value: unknown, path: string): string[] {
  if (!Array.isArray(value)) {
    throw new ContractParseError(path, 'expected string array');
  }
  return value.map((item, idx) => expectNonEmptyString(item, `${path}[${idx}]`));
}

function expectAllowEmptyStringArray(value: unknown, path: string): string[] {
  if (!Array.isArray(value)) {
    throw new ContractParseError(path, 'expected array');
  }
  return value.map((item, idx) => {
    if (typeof item !== 'string') {
      throw new ContractParseError(`${path}[${idx}]`, 'expected string');
    }
    return item;
  });
}

function expectEnum<T extends string>(
  value: unknown,
  allowed: readonly T[],
  path: string
): T {
  if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) {
    throw new ContractParseError(path, `expected one of [${allowed.join(', ')}]`);
  }
  return value as T;
}

export function parseDevice(raw: unknown, path = 'device'): ProvisionalDevice {
  const obj = expectRecord(raw, path);
  const mac = expectOptionalNullableString(obj.mac, `${path}.mac`);
  return {
    device_id: expectNonEmptyString(obj.device_id, `${path}.device_id`),
    observed_at: expectIsoTimestamp(obj.observed_at, `${path}.observed_at`),
    ip: expectNonEmptyString(obj.ip, `${path}.ip`),
    ...(mac !== undefined ? { mac } : {}),
    vendor: expectNullableString(obj.vendor, `${path}.vendor`),
    model: expectNullableString(obj.model, `${path}.model`),
    firmware: expectNullableString(obj.firmware, `${path}.firmware`),
    identity_confidence: expectFiniteNumber(
      obj.identity_confidence,
      `${path}.identity_confidence`
    ),
    evidence_refs: expectStringArray(obj.evidence_refs, `${path}.evidence_refs`),
  };
}

export function parseObservation(raw: unknown, path = 'observation'): ProvisionalObservation {
  const obj = expectRecord(raw, path);
  return {
    observation_id: expectNonEmptyString(obj.observation_id, `${path}.observation_id`),
    device_id: expectNonEmptyString(obj.device_id, `${path}.device_id`),
    check_id: expectNonEmptyString(obj.check_id, `${path}.check_id`),
    observed_at: expectIsoTimestamp(obj.observed_at, `${path}.observed_at`),
    outcome: expectEnum(obj.outcome, OBSERVATION_OUTCOMES, `${path}.outcome`),
    evidence_refs: expectStringArray(obj.evidence_refs, `${path}.evidence_refs`),
  };
}

export function parseFinding(raw: unknown, path = 'finding'): ProvisionalFinding {
  const obj = expectRecord(raw, path);
  const label = obj.classification_label;
  if (
    label !== undefined &&
    label !== 'benign_configuration' &&
    label !== 'actionable_risk' &&
    label !== 'informational'
  ) {
    throw new ContractParseError(
      `${path}.classification_label`,
      'expected benign_configuration | actionable_risk | informational'
    );
  }

  return {
    finding_id: expectNonEmptyString(obj.finding_id, `${path}.finding_id`),
    device_id: expectNonEmptyString(obj.device_id, `${path}.device_id`),
    check_id: expectNonEmptyString(obj.check_id, `${path}.check_id`),
    type: expectEnum(obj.type, FINDING_TYPES, `${path}.type`),
    severity: expectEnum(obj.severity, FINDING_SEVERITIES, `${path}.severity`),
    confidence: expectFiniteNumber(obj.confidence, `${path}.confidence`),
    evidence_refs: expectStringArray(obj.evidence_refs, `${path}.evidence_refs`),
    source_refs: expectAllowEmptyStringArray(obj.source_refs, `${path}.source_refs`),
    remediation_id: expectNullableString(obj.remediation_id, `${path}.remediation_id`),
    status: expectEnum(obj.status, FINDING_STATUSES, `${path}.status`),
    ...(label !== undefined ? { classification_label: label } : {}),
  };
}

export function parseScan(raw: unknown, path = 'scan'): ProvisionalScan {
  const obj = expectRecord(raw, path);
  return {
    scan_id: expectNonEmptyString(obj.scan_id, `${path}.scan_id`),
    timestamp: expectIsoTimestamp(obj.timestamp, `${path}.timestamp`),
    authorized_scope: expectNonEmptyString(obj.authorized_scope, `${path}.authorized_scope`),
    scan_status: expectEnum(obj.scan_status, SCAN_STATUSES, `${path}.scan_status`),
    planned_checks: expectStringArray(obj.planned_checks, `${path}.planned_checks`),
    completed_checks: expectAllowEmptyStringArray(
      obj.completed_checks,
      `${path}.completed_checks`
    ),
    limitations: expectAllowEmptyStringArray(obj.limitations, `${path}.limitations`),
  };
}

export function parseVerification(raw: unknown, path = 'verification'): ProvisionalVerification {
  const obj = expectRecord(raw, path);
  return {
    original_finding_id: expectNonEmptyString(
      obj.original_finding_id,
      `${path}.original_finding_id`
    ),
    before_scan_id: expectNonEmptyString(obj.before_scan_id, `${path}.before_scan_id`),
    after_scan_id: expectNonEmptyString(obj.after_scan_id, `${path}.after_scan_id`),
    same_device_confirmed: expectBoolean(
      obj.same_device_confirmed,
      `${path}.same_device_confirmed`
    ),
    check_outcome: expectEnum(obj.check_outcome, OBSERVATION_OUTCOMES, `${path}.check_outcome`),
    device_function_outcome: expectEnum(
      obj.device_function_outcome,
      DEVICE_FUNCTION_OUTCOMES,
      `${path}.device_function_outcome`
    ),
    verdict: expectEnum(obj.verdict, VERIFICATION_VERDICTS, `${path}.verdict`),
    evidence_refs: expectStringArray(obj.evidence_refs, `${path}.evidence_refs`),
  };
}

export function parseApiErrorBody(raw: unknown, path = 'error_body'): ProvisionalApiErrorBody {
  const obj = expectRecord(raw, path);
  const errObj = expectRecord(obj.error, `${path}.error`);
  const requestId = obj.request_id;
  if (requestId !== undefined && typeof requestId !== 'string') {
    throw new ContractParseError(`${path}.request_id`, 'expected string');
  }
  const details = errObj.details;
  if (details !== undefined && !isRecord(details)) {
    throw new ContractParseError(`${path}.error.details`, 'expected object');
  }

  return {
    schema_version: expectNonEmptyString(obj.schema_version, `${path}.schema_version`),
    timestamp: expectIsoTimestamp(obj.timestamp, `${path}.timestamp`),
    ...(requestId !== undefined ? { request_id: requestId } : {}),
    error: {
      code: expectNonEmptyString(errObj.code, `${path}.error.code`),
      message: expectNonEmptyString(errObj.message, `${path}.error.message`),
      retryable: expectBoolean(errObj.retryable, `${path}.error.retryable`),
      ...(details !== undefined ? { details } : {}),
    },
  };
}

function parseEnvelopeMeta(raw: Record<string, unknown>, path: string): SourcedEnvelopeMeta {
  return {
    schema_version: expectNonEmptyString(raw.schema_version, `${path}.schema_version`),
    contract_status: expectEnum(
      raw.contract_status,
      CONTRACT_STATUSES,
      `${path}.contract_status`
    ),
    data_source: expectEnum(raw.data_source, DATA_SOURCES, `${path}.data_source`),
    generated_at: expectIsoTimestamp(raw.generated_at, `${path}.generated_at`),
  };
}

/**
 * Ensures multiple envelopes are never silently merged across fixture, live, and historical sources.
 */
export function assertConsistentSource<TSource extends DataSource>(
  envelopes: ReadonlyArray<Pick<SourcedEnvelopeMeta, 'data_source'>>,
  expectedSource?: TSource
): TSource {
  if (envelopes.length === 0) {
    if (!expectedSource) {
      throw new ContractParseError('envelopes', 'cannot infer data_source from empty list');
    }
    return expectedSource;
  }

  const firstSource = envelopes[0].data_source;
  if (expectedSource && firstSource !== expectedSource) {
    throw new ContractParseError(
      'data_source',
      `expected source "${expectedSource}", got "${firstSource}"`
    );
  }

  for (let i = 1; i < envelopes.length; i++) {
    if (envelopes[i].data_source !== firstSource) {
      throw new ContractParseError(
        `envelopes[${i}].data_source`,
        `mixed data sources "${firstSource}" and "${envelopes[i].data_source}" are forbidden`
      );
    }
  }

  return firstSource as TSource;
}

export function parseCollectionEnvelope<TItem>(
  raw: unknown,
  parseItem: (item: unknown, path: string) => TItem,
  expectedSource?: DataSource,
  path = 'envelope'
): CollectionEnvelope<TItem> {
  const obj = expectRecord(raw, path);
  const meta = parseEnvelopeMeta(obj, path);
  if (expectedSource && meta.data_source !== expectedSource) {
    throw new ContractParseError(
      `${path}.data_source`,
      `expected "${expectedSource}", received "${meta.data_source}"`
    );
  }

  if (!Array.isArray(obj.items)) {
    throw new ContractParseError(`${path}.items`, 'expected array');
  }

  const items = obj.items.map((item, idx) => {
    if (isRecord(item) && typeof item.data_source === 'string' && item.data_source !== meta.data_source) {
      throw new ContractParseError(
        `${path}.items[${idx}].data_source`,
        `item source "${item.data_source}" conflicts with envelope source "${meta.data_source}"`
      );
    }
    return parseItem(item, `${path}.items[${idx}]`);
  });

  const totalCount = expectFiniteNumber(obj.total_count, `${path}.total_count`);
  const nextCursor = expectOptionalNullableString(obj.next_cursor, `${path}.next_cursor`);

  return {
    ...meta,
    items,
    total_count: totalCount,
    ...(nextCursor !== undefined ? { next_cursor: nextCursor } : {}),
  };
}

export function parseSingleEnvelope<TData>(
  raw: unknown,
  parseData: (data: unknown, path: string) => TData,
  expectedSource?: DataSource,
  path = 'envelope'
): SingleEnvelope<TData> {
  const obj = expectRecord(raw, path);
  const meta = parseEnvelopeMeta(obj, path);
  if (expectedSource && meta.data_source !== expectedSource) {
    throw new ContractParseError(
      `${path}.data_source`,
      `expected "${expectedSource}", received "${meta.data_source}"`
    );
  }

  if (
    isRecord(obj.data) &&
    typeof obj.data.data_source === 'string' &&
    obj.data.data_source !== meta.data_source
  ) {
    throw new ContractParseError(
      `${path}.data.data_source`,
      `data source "${obj.data.data_source}" conflicts with envelope source "${meta.data_source}"`
    );
  }

  return {
    ...meta,
    data: parseData(obj.data, `${path}.data`),
  };
}
