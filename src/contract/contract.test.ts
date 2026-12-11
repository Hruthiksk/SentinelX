import assert from 'node:assert/strict';
import test from 'node:test';
import { createProvisionalFixtureAdapter } from './fixtureAdapter.ts';
import {
  ContractParseError,
  assertConsistentSource,
  parseApiErrorBody,
  parseCollectionEnvelope,
  parseDevice,
  parseFinding,
  parseObservation,
  parseScan,
  parseSingleEnvelope,
  parseVerification,
} from './parsers.ts';
import { PROVISIONAL_SCHEMA_VERSION } from './types.ts';

test('fixture adapter returns strictly fixture-labelled envelopes with required edge cases', async () => {
  const adapter = createProvisionalFixtureAdapter();
  assert.equal(adapter.dataSource, 'fixture');

  const devicesEnv = await adapter.listDevices();
  const parsedDevices = parseCollectionEnvelope(devicesEnv, parseDevice, 'fixture');
  assert.equal(parsedDevices.data_source, 'fixture');
  assert.equal(parsedDevices.contract_status, 'provisional');
  assert.equal(parsedDevices.schema_version, PROVISIONAL_SCHEMA_VERSION);

  // Includes null firmware and omitted optional MAC
  const nullFwDevice = parsedDevices.items.find((d) => d.firmware === null);
  assert.ok(nullFwDevice, 'expected at least one device with firmware === null');
  assert.equal(nullFwDevice.mac, undefined);

  // Scan includes partial coverage and explicit limitations
  const scanEnv = await adapter.getScan('scan-fixture-001');
  const parsedScanEnv = parseSingleEnvelope(
    scanEnv,
    (data) => {
      const obj = data as Record<string, unknown>;
      return {
        scan: parseScan(obj.scan),
        devices: (obj.devices as unknown[]).map((d, i) => parseDevice(d, `devices[${i}]`)),
        observations: (obj.observations as unknown[]).map((o, i) =>
          parseObservation(o, `observations[${i}]`)
        ),
        findings: (obj.findings as unknown[]).map((f, i) => parseFinding(f, `findings[${i}]`)),
      };
    },
    'fixture'
  );

  assert.equal(parsedScanEnv.data.scan.scan_status, 'partial');
  assert.ok(
    parsedScanEnv.data.scan.completed_checks.length <
      parsedScanEnv.data.scan.planned_checks.length,
    'expected partial coverage where completed_checks < planned_checks'
  );
  assert.ok(parsedScanEnv.data.scan.limitations.length > 0);

  // Includes unknown observation outcome
  const unknownObs = parsedScanEnv.data.observations.find((o) => o.outcome === 'unknown');
  assert.ok(unknownObs, 'expected an observation with outcome="unknown"');

  // Includes labelled benign configuration example and zero invented CVE IDs
  const findingsEnv = await adapter.listFindings();
  const parsedFindings = parseCollectionEnvelope(findingsEnv, parseFinding, 'fixture');
  const benign = parsedFindings.items.find(
    (f) => f.classification_label === 'benign_configuration'
  );
  assert.ok(benign, 'expected a labelled benign configuration finding');
  assert.equal(benign.type, 'configuration');
  assert.equal(benign.severity, 'info');
  assert.equal(benign.remediation_id, null);

  for (const finding of parsedFindings.items) {
    for (const ref of finding.source_refs) {
      assert.equal(
        /^CVE-\d{4}-\d+$/i.test(ref),
        false,
        `fixture must not contain invented CVE identifier (${ref})`
      );
    }
  }

  // Includes resolved, still_present, and inconclusive verification examples
  const verificationsEnv = await adapter.getVerificationHistory();
  const parsedVerifications = parseCollectionEnvelope(
    verificationsEnv,
    parseVerification,
    'fixture'
  );
  const verdicts = new Set(parsedVerifications.items.map((v) => v.verdict));
  assert.deepEqual(verdicts, new Set(['resolved', 'still_present', 'inconclusive']));
});

test('parsers reject missing fields, invalid enums, and invalid timestamps', () => {
  assert.throws(
    () =>
      parseDevice({
        device_id: 'd1',
        observed_at: 'not-a-timestamp',
        ip: '192.168.43.10',
        vendor: null,
        model: null,
        firmware: null,
        identity_confidence: 0.5,
        evidence_refs: [],
      }),
    ContractParseError
  );

  assert.throws(
    () =>
      parseObservation({
        observation_id: 'o1',
        device_id: 'd1',
        check_id: 'chk.1',
        observed_at: '2026-12-11T15:00:00Z',
        outcome: 'maybe',
        evidence_refs: [],
      }),
    ContractParseError
  );

  assert.throws(
    () =>
      parseFinding({
        finding_id: 'f1',
        device_id: 'd1',
        check_id: 'chk.1',
        type: 'applicable_cve',
        severity: 'high',
        confidence: 0.8,
        evidence_refs: ['ev-1'],
        source_refs: [],
        remediation_id: null,
        status: 'invalid_status',
      }),
    ContractParseError
  );

  assert.throws(
    () =>
      parseVerification({
        original_finding_id: 'f1',
        before_scan_id: 's1',
        after_scan_id: 's2',
        same_device_confirmed: 'yes',
        check_outcome: 'observed',
        device_function_outcome: 'healthy',
        verdict: 'resolved',
        evidence_refs: ['ev-1'],
      }),
    ContractParseError
  );
});

test('discriminated source guards forbid silent source mixing', async () => {
  const adapter = createProvisionalFixtureAdapter();
  const devicesEnv = await adapter.listDevices();
  const findingsEnv = await adapter.listFindings();

  assert.equal(assertConsistentSource([devicesEnv, findingsEnv], 'fixture'), 'fixture');

  assert.throws(
    () =>
      assertConsistentSource([
        { data_source: 'fixture' },
        { data_source: 'live' },
      ]),
    ContractParseError
  );

  assert.throws(
    () => parseCollectionEnvelope(devicesEnv, parseDevice, 'live'),
    ContractParseError
  );

  assert.throws(
    () =>
      parseCollectionEnvelope(
        {
          ...devicesEnv,
          items: [
            {
              ...devicesEnv.items[0],
              data_source: 'historical',
            },
          ],
        },
        parseDevice
      ),
    ContractParseError
  );
});

test('parseApiErrorBody validates provisional error envelope and rejects malformed errors', () => {
  const parsed = parseApiErrorBody({
    schema_version: PROVISIONAL_SCHEMA_VERSION,
    timestamp: '2026-12-11T15:30:00.000Z',
    request_id: 'req-123',
    error: {
      code: 'UNAUTHORIZED_SCOPE',
      message: 'Public IP ranges are rejected by scan policy.',
      retryable: false,
      details: { requested_scope: '8.8.8.0/24' },
    },
  });

  assert.equal(parsed.error.code, 'UNAUTHORIZED_SCOPE');
  assert.equal(parsed.error.retryable, false);

  assert.throws(
    () =>
      parseApiErrorBody({
        schema_version: PROVISIONAL_SCHEMA_VERSION,
        timestamp: '2026-12-11T15:30:00.000Z',
        error: { message: 'Missing code', retryable: 'no' },
      }),
    ContractParseError
  );

  assert.throws(
    () =>
      parseScan({
        scan_id: 's1',
        timestamp: '2026-12-11T15:30:00.000Z',
        authorized_scope: '192.168.43.0/24',
        scan_status: 'unknown_status',
        planned_checks: ['chk.1'],
        completed_checks: [],
        limitations: [],
      }),
    ContractParseError
  );
});

test('fixture adapter createScan, verifyFinding, and getEvidenceByIds preserve fixture label', async () => {
  const adapter = createProvisionalFixtureAdapter();

  const scanRes = await adapter.createScan({ authorized_scope: '192.168.43.0/24' });
  const parsedScanRes = parseSingleEnvelope(
    scanRes,
    (data) => {
      const obj = data as Record<string, unknown>;
      return { scan: parseScan(obj.scan) };
    },
    'fixture'
  );
  assert.equal(parsedScanRes.data_source, 'fixture');
  assert.equal(parsedScanRes.data.scan.authorized_scope, '192.168.43.0/24');

  const verifyRes = await adapter.verifyFinding('fnd-cam-fw-advisory-01');
  const parsedVerify = parseSingleEnvelope(
    verifyRes,
    (data) => {
      const obj = data as Record<string, unknown>;
      return { verification: parseVerification(obj.verification) };
    },
    'fixture'
  );
  assert.equal(parsedVerify.data_source, 'fixture');
  assert.equal(parsedVerify.data.verification.verdict, 'still_present');

  const evidenceRes = await adapter.getEvidenceByIds(['ev-hub-tls-benign-01']);
  assert.equal(evidenceRes.data_source, 'fixture');
  assert.equal(evidenceRes.items.length, 1);
  assert.match(evidenceRes.items[0].summary, /Benign configuration/i);
});
