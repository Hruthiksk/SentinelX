import type {
  ProvisionalEvidenceItem,
  ProvisionalExplanation,
  ProvisionalFinding,
  ProvisionalObservation,
} from '../contract/types.ts';
import type { ExplanationContext, GroundingValidationResult } from './types.ts';

const CVE_PATTERN = /\bCVE-\d{4}-\d{4,}\b/gi;
const UNCERTAINTY_MARKER_PATTERN =
  /\b(unknown|missing|unavailable|inconclusive|cannot verify|cannot be verified|cannot be confirmed|suppressed|incomplete|unverified|no supporting evidence)\b/i;

export function extractCveIds(text: string): string[] {
  const matches = text.match(CVE_PATTERN);
  if (!matches) return [];
  return Array.from(new Set(matches.map((m) => m.toUpperCase())));
}

export function collectAllowedCveIds(
  finding: ProvisionalFinding,
  resolvedEvidence: ReadonlyArray<ProvisionalEvidenceItem>
): Set<string> {
  const allowed = new Set<string>();

  for (const ref of finding.source_refs) {
    for (const cve of extractCveIds(ref)) {
      allowed.add(cve);
    }
  }

  for (const ev of resolvedEvidence) {
    for (const cve of extractCveIds(`${ev.summary} ${ev.sanitized_excerpt}`)) {
      allowed.add(cve);
    }
  }

  return allowed;
}

export function resolveGroundedEvidence(
  finding: ProvisionalFinding,
  evidenceItems: ReadonlyArray<ProvisionalEvidenceItem>,
  observation?: ProvisionalObservation | null
): {
  expectedRefs: string[];
  resolvedEvidence: ProvisionalEvidenceItem[];
  missingEvidenceRefs: string[];
} {
  const expectedRefs = Array.from(
    new Set([...finding.evidence_refs, ...(observation ? observation.evidence_refs : [])])
  );
  const byId = new Map(evidenceItems.map((item) => [item.evidence_id, item]));

  const resolvedEvidence: ProvisionalEvidenceItem[] = [];
  const missingEvidenceRefs: string[] = [];

  for (const refId of expectedRefs) {
    const item = byId.get(refId);
    if (item) {
      resolvedEvidence.push(item);
    } else {
      missingEvidenceRefs.push(refId);
    }
  }

  return {
    expectedRefs,
    resolvedEvidence,
    missingEvidenceRefs,
  };
}

function isLowIdentityConfidence(confidence: number): boolean {
  // Provisional contract leaves 0..1 vs 0..100 open; normalize safely for both scales.
  if (confidence <= 1) return confidence < 0.7;
  return confidence < 70;
}

export function detectUncertaintyFactors(
  ctx: ExplanationContext,
  resolvedEvidence: ReadonlyArray<ProvisionalEvidenceItem>,
  missingEvidenceRefs: ReadonlyArray<string>
): string[] {
  const notes: string[] = [];

  if (ctx.device.firmware === null) {
    notes.push(
      'Firmware version is unknown (null); version-specific vulnerability applicability cannot be confirmed.'
    );
  }

  if (ctx.device.vendor === null || ctx.device.model === null) {
    notes.push('Device vendor or model identity is incomplete.');
  }

  if (isLowIdentityConfidence(ctx.device.identity_confidence)) {
    notes.push('Device identity confidence is low; treat identity-dependent checks with caution.');
  }

  if (ctx.observation?.outcome === 'unknown') {
    notes.push(
      `Check "${ctx.observation.check_id}" returned outcome=unknown and must not be interpreted as safe.`
    );
  } else if (ctx.observation?.outcome === 'error') {
    notes.push(
      `Check "${ctx.observation.check_id}" returned outcome=error; device probe did not complete reliably.`
    );
  }

  if (ctx.finding.status === 'inconclusive') {
    notes.push('Finding status is inconclusive due to insufficient or unverified evidence.');
  }

  if (missingEvidenceRefs.length > 0) {
    notes.push(
      `Missing evidence record(s) for referenced ID(s): ${missingEvidenceRefs.join(', ')}.`
    );
  }

  if (resolvedEvidence.length === 0) {
    notes.push('No supporting evidence items were resolved for this finding.');
  }

  return notes;
}

export function validateExplanationGrounding(
  explanation: ProvisionalExplanation,
  ctx: ExplanationContext
): GroundingValidationResult {
  const reasons: string[] = [];
  const { expectedRefs, resolvedEvidence, missingEvidenceRefs } = resolveGroundedEvidence(
    ctx.finding,
    ctx.evidence_items,
    ctx.observation
  );
  const resolvedIdSet = new Set(resolvedEvidence.map((e) => e.evidence_id));
  const expectedIdSet = new Set(expectedRefs);

  if (explanation.finding_id !== ctx.finding.finding_id) {
    reasons.push(
      `Explanation finding_id "${explanation.finding_id}" does not match "${ctx.finding.finding_id}".`
    );
  }

  const uncitedOrMissing: string[] = [];
  for (const ref of explanation.grounded_evidence_refs) {
    if (!expectedIdSet.has(ref) || !resolvedIdSet.has(ref)) {
      uncitedOrMissing.push(ref);
    }
  }
  if (uncitedOrMissing.length > 0) {
    reasons.push(
      `Explanation cites ungrounded or missing evidence_refs: ${uncitedOrMissing.join(', ')}.`
    );
  }

  // Prevent inventing CVE IDs absent from verified source_refs / resolved evidence.
  const allowedCves = collectAllowedCveIds(ctx.finding, resolvedEvidence);
  const mentionedCves = extractCveIds(
    `${explanation.summary} ${explanation.risk_if_ignored}`
  );
  const inventedCves = mentionedCves.filter((cve) => !allowedCves.has(cve));
  const inventedCveDetected = inventedCves.length > 0;
  if (inventedCveDetected) {
    reasons.push(
      `Explanation references unverified/invented CVE identifier(s): ${inventedCves.join(', ')}.`
    );
  }

  const uncertaintyFactors = detectUncertaintyFactors(
    ctx,
    resolvedEvidence,
    missingEvidenceRefs
  );
  const combinedText = `${explanation.summary} ${explanation.risk_if_ignored}`;
  const uncertaintyDisclosed =
    uncertaintyFactors.length === 0 || UNCERTAINTY_MARKER_PATTERN.test(combinedText);

  if (uncertaintyFactors.length > 0 && !uncertaintyDisclosed) {
    reasons.push(
      'Explanation fails to disclose uncertainty despite unknown firmware, inconclusive status, or missing evidence.'
    );
  }

  // When firmware is null, disallow claiming an unverified firmware version string (e.g. "firmware 1.2.3").
  if (ctx.device.firmware === null) {
    const fwVersionClaim = /\bfirmware\s+v?\d+\.\d+(?:\.\d+)?\b/i.exec(combinedText);
    if (fwVersionClaim) {
      reasons.push(
        `Explanation claims concrete "${fwVersionClaim[0]}" even though device firmware is null.`
      );
    }
  }

  return {
    valid: reasons.length === 0,
    reasons,
    cited_evidence_refs: [...explanation.grounded_evidence_refs],
    uncited_or_missing_refs: uncitedOrMissing,
    uncertainty_disclosed: uncertaintyDisclosed,
    invented_cve_detected: inventedCveDetected,
  };
}
