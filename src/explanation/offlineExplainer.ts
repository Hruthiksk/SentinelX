import type { ProvisionalEvidenceItem, ProvisionalExplanation } from '../contract/types.ts';
import {
  detectUncertaintyFactors,
  resolveGroundedEvidence,
  validateExplanationGrounding,
} from './grounding.ts';
import {
  OFFLINE_EXPLAINER_MODEL_ID,
  type ExplanationContext,
  type GroundedExplanationResult,
  type GroundedPromptInput,
} from './types.ts';

function sanitizeDisplayText(raw: string): string {
  return raw
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .replace(/[<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function formatDeviceLabel(ctx: ExplanationContext): string {
  const { vendor, model, ip, device_id, firmware } = ctx.device;
  const identity =
    model && vendor
      ? `${sanitizeDisplayText(vendor)} ${sanitizeDisplayText(model)}`
      : model
      ? sanitizeDisplayText(model)
      : vendor
      ? `${sanitizeDisplayText(vendor)} device`
      : `unidentified device (${sanitizeDisplayText(device_id)})`;
  const fwText =
    firmware !== null ? `firmware ${sanitizeDisplayText(firmware)}` : 'unknown firmware';
  return `${identity} at ${sanitizeDisplayText(ip)} (${fwText})`;
}

function formatEvidenceCitations(resolvedEvidence: ReadonlyArray<ProvisionalEvidenceItem>): string {
  if (resolvedEvidence.length === 0) {
    return 'No supporting evidence items were resolved.';
  }
  const snippets = resolvedEvidence.map(
    (ev) => `[${ev.evidence_id}] ${sanitizeDisplayText(ev.summary)}`
  );
  return `Verified evidence: ${snippets.join(' ')}`;
}

function determineDeterministicTimestamp(
  ctx: ExplanationContext,
  resolvedEvidence: ReadonlyArray<ProvisionalEvidenceItem>
): string {
  const candidates = [
    ctx.device.observed_at,
    ...(ctx.observation ? [ctx.observation.observed_at] : []),
    ...resolvedEvidence.map((e) => e.captured_at),
  ]
    .map((ts) => ({ ts, ms: Date.parse(ts) }))
    .filter((entry) => !Number.isNaN(entry.ms))
    .sort((a, b) => b.ms - a.ms);

  return candidates[0]?.ts ?? ctx.device.observed_at;
}

/**
 * Builds a sanitized, evidence-only input object suitable for future approved AI adapters.
 * Missing evidence_refs are excluded from `resolved_evidence` and listed explicitly.
 */
export function buildGroundedPromptContext(ctx: ExplanationContext): GroundedPromptInput {
  const { resolvedEvidence, missingEvidenceRefs } = resolveGroundedEvidence(
    ctx.finding,
    ctx.evidence_items,
    ctx.observation
  );
  const uncertaintyNotes = detectUncertaintyFactors(
    ctx,
    resolvedEvidence,
    missingEvidenceRefs
  );

  return {
    data_source: ctx.data_source,
    device: {
      device_id: ctx.device.device_id,
      ip: ctx.device.ip,
      vendor: ctx.device.vendor,
      model: ctx.device.model,
      firmware: ctx.device.firmware,
      identity_confidence: ctx.device.identity_confidence,
    },
    finding: {
      finding_id: ctx.finding.finding_id,
      check_id: ctx.finding.check_id,
      type: ctx.finding.type,
      severity: ctx.finding.severity,
      status: ctx.finding.status,
      source_refs: [...ctx.finding.source_refs],
      remediation_id: ctx.finding.remediation_id,
      ...(ctx.finding.classification_label
        ? { classification_label: ctx.finding.classification_label }
        : {}),
    },
    observation_outcome: ctx.observation?.outcome ?? null,
    resolved_evidence: resolvedEvidence.map((ev) => ({
      evidence_id: ev.evidence_id,
      kind: ev.kind,
      summary: sanitizeDisplayText(ev.summary),
      sanitized_excerpt: sanitizeDisplayText(ev.sanitized_excerpt),
    })),
    missing_evidence_refs: missingEvidenceRefs,
    uncertainty_notes: uncertaintyNotes,
    remediation: ctx.remediation ?? null,
  };
}

/**
 * Generates a deterministic, offline, evidence-grounded explanation matching `ProvisionalExplanation`.
 * Never invents CVEs, device firmware versions, or risk scores.
 */
export function generateOfflineExplanation(ctx: ExplanationContext): GroundedExplanationResult {
  const { resolvedEvidence, missingEvidenceRefs } = resolveGroundedEvidence(
    ctx.finding,
    ctx.evidence_items,
    ctx.observation
  );
  const uncertaintyNotes = detectUncertaintyFactors(
    ctx,
    resolvedEvidence,
    missingEvidenceRefs
  );

  const deviceLabel = formatDeviceLabel(ctx);
  const evidenceText = formatEvidenceCitations(resolvedEvidence);
  const isBenignConfig =
    ctx.finding.classification_label === 'benign_configuration' ||
    (ctx.finding.type === 'configuration' &&
      ctx.finding.severity === 'info' &&
      ctx.finding.status === 'resolved' &&
      ctx.finding.remediation_id === null);

  let summaryParts: string[];
  let riskIfIgnored: string;
  let requiresHumanApproval = false;

  if (isBenignConfig) {
    summaryParts = [
      `Benign configuration check (${ctx.finding.check_id}) on ${deviceLabel} shows expected secure posture with no remediation required.`,
      evidenceText,
    ];
    riskIfIgnored =
      'No immediate risk from this check: configuration meets baseline policy, though routine periodic verification remains recommended.';
  } else if (
    ctx.finding.status === 'inconclusive' ||
    ctx.observation?.outcome === 'unknown' ||
    ctx.observation?.outcome === 'error' ||
    missingEvidenceRefs.length > 0 ||
    resolvedEvidence.length === 0
  ) {
    summaryParts = [
      `Check ${ctx.finding.check_id} (${ctx.finding.type}, severity ${ctx.finding.severity}) on ${deviceLabel} cannot be fully verified (status: ${ctx.finding.status}).`,
      evidenceText,
    ];
    if (uncertaintyNotes.length > 0) {
      summaryParts.push(`Uncertainty: ${uncertaintyNotes.join(' ')}`);
    }
    riskIfIgnored =
      'Unverified or incomplete scan coverage must not be treated as safe; manual inspection or an authenticated follow-up check is required before trusting this device.';
  } else if (ctx.finding.status === 'resolved') {
    summaryParts = [
      `Previously observed ${ctx.finding.type} finding (${ctx.finding.check_id}, severity ${ctx.finding.severity}) on ${deviceLabel} is currently marked resolved.`,
      evidenceText,
    ];
    if (uncertaintyNotes.length > 0) {
      summaryParts.push(`Uncertainty: ${uncertaintyNotes.join(' ')}`);
    }
    riskIfIgnored =
      'Resolved items pose low immediate risk if the verified state persists, provided configuration drift does not reintroduce the issue.';
  } else {
    const sourceTag =
      ctx.finding.source_refs.length > 0
        ? ` Reference(s): ${ctx.finding.source_refs.join(', ')}.`
        : '';
    summaryParts = [
      `Open ${ctx.finding.severity} ${ctx.finding.type} finding (${ctx.finding.check_id}) detected on ${deviceLabel}.${sourceTag}`,
      evidenceText,
    ];
    if (uncertaintyNotes.length > 0) {
      summaryParts.push(`Uncertainty: ${uncertaintyNotes.join(' ')}`);
    }
    if (ctx.remediation) {
      summaryParts.push(
        `Candidate remediation (${ctx.remediation.remediation_id}: ${ctx.remediation.action}=${ctx.remediation.target_value}) requires explicit operator approval before execution.`
      );
      requiresHumanApproval = true;
    } else if (ctx.finding.remediation_id) {
      summaryParts.push(
        `Linked remediation ID "${ctx.finding.remediation_id}" requires explicit operator approval before execution.`
      );
      requiresHumanApproval = true;
    }

    riskIfIgnored =
      ctx.finding.severity === 'critical' || ctx.finding.severity === 'high'
        ? `Leaving this ${ctx.finding.severity} finding unaddressed exposes the local device and connected network segment to unauthorized access or control tampering.`
        : `Leaving this ${ctx.finding.severity} finding unaddressed preserves unnecessary attack surface on the local network.`;
  }

  const explanation: ProvisionalExplanation = {
    finding_id: ctx.finding.finding_id,
    summary: summaryParts.join(' '),
    risk_if_ignored: riskIfIgnored,
    grounded_evidence_refs: resolvedEvidence.map((ev) => ev.evidence_id),
    model_id: OFFLINE_EXPLAINER_MODEL_ID,
    generated_at: determineDeterministicTimestamp(ctx, resolvedEvidence),
  };

  const grounding = validateExplanationGrounding(explanation, ctx);

  return {
    explanation,
    data_source: ctx.data_source,
    mode: 'deterministic_offline',
    grounding,
    uncertainty_notes: uncertaintyNotes,
    missing_evidence_refs: missingEvidenceRefs,
    requires_human_approval: requiresHumanApproval,
  };
}
