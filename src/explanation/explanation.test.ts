import assert from 'node:assert/strict';
import test from 'node:test';
import { createProvisionalFixtureAdapter } from '../contract/fixtureAdapter.ts';
import type { ProvisionalFinding } from '../contract/types.ts';
import {
  OFFLINE_EXPLAINER_MODEL_ID,
  buildGroundedPromptContext,
  generateOfflineExplanation,
  validateExplanationGrounding,
  type ExplanationContext,
} from './index.ts';

async function loadFixtureScanBundle() {
  const adapter = createProvisionalFixtureAdapter();
  const scanRes = await adapter.getScan('scan-fixture-001');
  const allRefs = Array.from(
    new Set([
      ...scanRes.data.findings.flatMap((f) => f.evidence_refs),
      ...scanRes.data.observations.flatMap((o) => o.evidence_refs),
    ])
  );
  const evRes = await adapter.getEvidenceByIds(allRefs);
  return {
    dataSource: scanRes.data_source,
    devices: scanRes.data.devices,
    observations: scanRes.data.observations,
    findings: scanRes.data.findings,
    evidence: evRes.items,
  };
}

test('offline explainer generates deterministic, grounded explanation for open advisory finding without inventing CVEs', async () => {
  const bundle = await loadFixtureScanBundle();
  const device = bundle.devices.find((d) => d.device_id === 'dev-cam-01')!;
  const finding = bundle.findings.find((f) => f.finding_id === 'fnd-cam-fw-advisory-01')!;
  const observation = bundle.observations.find(
    (o) => o.device_id === device.device_id && o.check_id === finding.check_id
  )!;

  const ctx: ExplanationContext = {
    data_source: bundle.dataSource,
    device,
    finding,
    observation,
    evidence_items: bundle.evidence,
    remediation: {
      remediation_id: 'rem-update-fw-1.2.0',
      action: 'update_fw',
      target_value: '1.2.0',
      requires_human_approval: true,
      description: 'Update SentinelCam firmware to 1.2.0',
    },
  };

  const first = generateOfflineExplanation(ctx);
  const second = generateOfflineExplanation(ctx);

  assert.deepEqual(first, second);
  assert.equal(first.mode, 'deterministic_offline');
  assert.equal(first.data_source, 'fixture');
  assert.equal(first.explanation.model_id, OFFLINE_EXPLAINER_MODEL_ID);
  assert.equal(first.grounding.valid, true);
  assert.equal(first.grounding.invented_cve_detected, false);
  assert.deepEqual(first.explanation.grounded_evidence_refs, ['ev-cam-banner-01']);
  assert.deepEqual(first.missing_evidence_refs, []);
  assert.equal(first.requires_human_approval, true);
  assert.equal(/\bCVE-\d{4}-\d+\b/i.test(first.explanation.summary), false);
});

test('offline explainer handles labelled benign configuration with zero remediation required', async () => {
  const bundle = await loadFixtureScanBundle();
  const device = bundle.devices.find((d) => d.device_id === 'dev-hub-02')!;
  const finding = bundle.findings.find((f) => f.finding_id === 'fnd-hub-tls-benign-01')!;

  const result = generateOfflineExplanation({
    data_source: bundle.dataSource,
    device,
    finding,
    evidence_items: bundle.evidence,
  });

  assert.equal(result.grounding.valid, true);
  assert.equal(result.requires_human_approval, false);
  assert.match(result.explanation.summary, /benign configuration/i);
  assert.deepEqual(result.explanation.grounded_evidence_refs, ['ev-hub-tls-benign-01']);
});

test('offline explainer discloses uncertainty for null firmware, unknown outcome, and inconclusive status', async () => {
  const bundle = await loadFixtureScanBundle();
  const device = bundle.devices.find((d) => d.device_id === 'dev-plug-03')!;
  const finding = bundle.findings.find((f) => f.finding_id === 'fnd-plug-unknown-fw-01')!;
  const observation = bundle.observations.find(
    (o) => o.device_id === device.device_id && o.check_id === finding.check_id
  )!;

  const result = generateOfflineExplanation({
    data_source: bundle.dataSource,
    device,
    finding,
    observation,
    evidence_items: bundle.evidence,
  });

  assert.equal(result.grounding.valid, true);
  assert.equal(result.grounding.uncertainty_disclosed, true);
  assert.equal(result.requires_human_approval, false);
  assert.ok(result.uncertainty_notes.length >= 3);
  assert.match(result.explanation.summary, /unknown firmware/i);
  assert.match(result.explanation.risk_if_ignored, /must not be treated as safe/i);
});

test('offline explainer detects missing evidence_refs and excludes them from grounded citations', async () => {
  const bundle = await loadFixtureScanBundle();
  const device = bundle.devices.find((d) => d.device_id === 'dev-cam-01')!;
  const baseFinding = bundle.findings.find((f) => f.finding_id === 'fnd-cam-fw-advisory-01')!;

  const findingWithMissingRef: ProvisionalFinding = {
    ...baseFinding,
    evidence_refs: ['ev-cam-banner-01', 'ev-missing-999'],
  };

  const result = generateOfflineExplanation({
    data_source: bundle.dataSource,
    device,
    finding: findingWithMissingRef,
    evidence_items: bundle.evidence,
  });

  assert.equal(result.grounding.valid, true);
  assert.deepEqual(result.missing_evidence_refs, ['ev-missing-999']);
  assert.deepEqual(result.explanation.grounded_evidence_refs, ['ev-cam-banner-01']);
  assert.match(result.explanation.summary, /ev-missing-999/);
});

test('validateExplanationGrounding rejects invented CVEs, missing refs, unverified firmware claims, and omitted uncertainty', async () => {
  const bundle = await loadFixtureScanBundle();
  const nullFwDevice = bundle.devices.find((d) => d.device_id === 'dev-plug-03')!;
  const inconclusiveFinding = bundle.findings.find(
    (f) => f.finding_id === 'fnd-plug-unknown-fw-01'
  )!;

  const badExplanation = {
    finding_id: inconclusiveFinding.finding_id,
    summary:
      'Device runs firmware 1.0.0 and is vulnerable to CVE-2099-12345. Everything is confirmed.',
    risk_if_ignored: 'Immediate compromise.',
    grounded_evidence_refs: ['ev-does-not-exist'],
    model_id: 'test-bad-model',
    generated_at: '2026-12-11T15:30:00.000Z',
  };

  const validation = validateExplanationGrounding(badExplanation, {
    data_source: 'fixture',
    device: nullFwDevice,
    finding: inconclusiveFinding,
    evidence_items: bundle.evidence,
  });

  assert.equal(validation.valid, false);
  assert.equal(validation.invented_cve_detected, true);
  assert.equal(validation.uncertainty_disclosed, false);
  assert.deepEqual(validation.uncited_or_missing_refs, ['ev-does-not-exist']);
  assert.ok(validation.reasons.length >= 4);
});

test('buildGroundedPromptContext isolates resolved evidence and lists missing refs explicitly', async () => {
  const bundle = await loadFixtureScanBundle();
  const device = bundle.devices.find((d) => d.device_id === 'dev-plug-03')!;
  const finding = bundle.findings.find((f) => f.finding_id === 'fnd-plug-unknown-fw-01')!;
  const observation = bundle.observations.find(
    (o) => o.device_id === device.device_id && o.check_id === finding.check_id
  )!;

  const promptCtx = buildGroundedPromptContext({
    data_source: 'fixture',
    device,
    finding: {
      ...finding,
      evidence_refs: [...finding.evidence_refs, 'ev-not-loaded'],
    },
    observation,
    evidence_items: bundle.evidence,
  });

  assert.equal(promptCtx.data_source, 'fixture');
  assert.equal(promptCtx.device.firmware, null);
  assert.equal(promptCtx.observation_outcome, 'unknown');
  assert.deepEqual(promptCtx.missing_evidence_refs, ['ev-not-loaded']);
  assert.equal(promptCtx.resolved_evidence.length, 1);
  assert.equal(promptCtx.resolved_evidence[0].evidence_id, 'ev-plug-suppressed-banner-01');
});
